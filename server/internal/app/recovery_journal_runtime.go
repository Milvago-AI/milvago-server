package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	RoleRecoveryJournal        = "recovery-journal"
	RoleRecoveryJournalMigrate = "recovery-journal-migrate"
)

func loadRecoveryJournalProcessConfig(role string) (Config, error) {
	if (role != RoleRecoveryJournal && role != RoleRecoveryJournalMigrate) || env("EDITION", Edition) != Edition {
		return Config{}, errors.New("invalid recovery journal process configuration")
	}
	c := Config{Role: role}
	if role == RoleRecoveryJournalMigrate {
		var err error
		c.MigrationURL, err = recoveryJournalDatabaseURL("RECOVERY_JOURNAL_MIGRATION_DATABASE_URL")
		if err != nil {
			return Config{}, err
		}
		c.RuntimeRole = os.Getenv("RECOVERY_JOURNAL_RUNTIME_ROLE")
		if c.MigrationURL == "" || c.RuntimeRole == "" {
			return Config{}, errors.New("recovery journal migration database and runtime role are required")
		}
	} else {
		var err error
		c.DatabaseURL, err = recoveryJournalDatabaseURL("RECOVERY_JOURNAL_DATABASE_URL")
		if err != nil {
			return Config{}, err
		}
		if c.DatabaseURL == "" {
			return Config{}, errors.New("recovery journal runtime database is required")
		}
	}
	return c, nil
}

func recoveryJournalDatabaseURL(name string) (string, error) {
	value, file := os.Getenv(name), os.Getenv(name+"_FILE")
	if value != "" && file != "" {
		return "", errors.New("recovery journal database configuration is ambiguous")
	}
	if file != "" {
		wire, err := readRecoveryJournalConfigFile(name + "_FILE")
		if err != nil {
			return "", errors.New("recovery journal database secret is unavailable")
		}
		defer clear(wire)
		value = strings.TrimSpace(string(wire))
	}
	if len(value) > 8192 {
		return "", errors.New("recovery journal database configuration is too large")
	}
	return value, nil
}

func readRecoveryJournalConfigFile(name string) ([]byte, error) {
	path := os.Getenv(name)
	if path == "" {
		return nil, errRecoveryJournalEvidence
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errRecoveryJournalEvidence
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > recoveryJournalWireLimit {
		return nil, errRecoveryJournalEvidence
	}
	wire, err := io.ReadAll(io.LimitReader(file, recoveryJournalWireLimit+1))
	if err != nil || len(wire) < 1 || len(wire) > recoveryJournalWireLimit {
		return nil, errRecoveryJournalEvidence
	}
	return wire, nil
}

func loadRecoveryJournalPublicKeys() (map[string]ed25519.PublicKey, error) {
	wire, err := readRecoveryJournalConfigFile("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE")
	if err != nil {
		return nil, err
	}
	var encoded map[string]string
	if decodeRecoveryJournalJSON(bytes.TrimSpace(wire), &encoded) != nil || len(encoded) < 1 || len(encoded) > recoveryJournalKeyLimit {
		return nil, errRecoveryJournalEvidence
	}
	keys := make(map[string]ed25519.PublicKey, len(encoded))
	for id, value := range encoded {
		if !recoveryJournalHex(id, 32) || !recoveryJournalHex(value, 64) {
			return nil, errRecoveryJournalEvidence
		}
		key, err := hex.DecodeString(value)
		if err != nil {
			return nil, errRecoveryJournalEvidence
		}
		keys[id] = ed25519.PublicKey(key)
	}
	return keys, nil
}

func loadRecoveryJournalTLS(certificateName, keyName, rootsName string) (tls.Certificate, *x509.CertPool, error) {
	certificate, err := readRecoveryJournalConfigFile(certificateName)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	key, err := readRecoveryJournalConfigFile(keyName)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		return tls.Certificate{}, nil, errRecoveryJournalEvidence
	}
	ca, err := readRecoveryJournalConfigFile(rootsName)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return tls.Certificate{}, nil, errRecoveryJournalEvidence
	}
	return pair, roots, nil
}

// This process loads neither application encryption/session keys nor OIDC state.
// Migration is a separate explicit role; serving never creates or repairs storage.
func RunRecoveryJournal(ctx context.Context, c Config, logger *slog.Logger) error {
	role := c.ProcessRole()
	if (role != RoleRecoveryJournal && role != RoleRecoveryJournalMigrate) || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || c.Listen != "" ||
		(role == RoleRecoveryJournal && (c.DatabaseURL == "" || c.MigrationURL != "")) || (role == RoleRecoveryJournalMigrate && (c.MigrationURL == "" || c.DatabaseURL != "" || c.RuntimeRole == "")) {
		return errors.New("invalid isolated recovery journal configuration")
	}
	instance := os.Getenv("RECOVERY_JOURNAL_INSTANCE")
	if !recoveryJournalHex(instance, 32) {
		return errors.New("recovery journal instance is required")
	}
	dsn, maximum := c.DatabaseURL, int32(4)
	if role == RoleRecoveryJournalMigrate {
		dsn, maximum = c.MigrationURL, 1
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid recovery journal database configuration")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = maximum, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-" + role
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("could not open recovery journal storage")
	}
	defer pool.Close()
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if role == RoleRecoveryJournalMigrate {
		if err = initializeRecoveryJournalStorage(startup, pool, instance, c.RuntimeRole); err != nil {
			return errors.New("recovery journal migration refused its storage contract")
		}
		return nil
	}
	keys, err := loadRecoveryJournalPublicKeys()
	if err != nil {
		return errors.New("recovery journal public signing keys are invalid")
	}
	seedHex, err := readRecoveryJournalConfigFile("RECOVERY_JOURNAL_SIGNING_SEED_FILE")
	if err != nil {
		return errors.New("recovery journal private signing seed is unavailable")
	}
	defer clear(seedHex)
	seed, err := hex.DecodeString(string(bytes.TrimSpace(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return errors.New("recovery journal private signing seed is invalid")
	}
	private := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(private)
	store := &recoveryJournalStore{pool: pool, instance: instance, signingKey: os.Getenv("RECOVERY_JOURNAL_SIGNING_KEY_ID"), privateKey: private, publicKeys: keys}
	tx, err := store.begin(startup)
	if err != nil {
		return errors.New("recovery journal storage is not ready")
	}
	rollbackReadmodelWork(tx)
	pair, roots, err := loadRecoveryJournalTLS("RECOVERY_JOURNAL_TLS_CERT_FILE", "RECOVERY_JOURNAL_TLS_KEY_FILE", "RECOVERY_JOURNAL_CLIENT_CA_FILE")
	if err != nil {
		return errors.New("recovery journal mutual TLS configuration is invalid")
	}
	server, err := newRecoveryJournalHTTPServer(store, pair, roots, strings.Split(os.Getenv("RECOVERY_JOURNAL_CLIENT_SPKI_PINS"), ","))
	if err != nil {
		return errors.New("recovery journal client authorization is invalid")
	}
	address := os.Getenv("RECOVERY_JOURNAL_LISTEN_ADDR")
	if _, _, err := net.SplitHostPort(address); err != nil {
		return errors.New("recovery journal listen address is required")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return errors.New("recovery journal listener is unavailable")
	}
	cancel()
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("Recovery journal ready")
	return serveRecoveryJournal(ctx, server, listener)
}

func serveRecoveryJournal(ctx context.Context, server *http.Server, listener net.Listener) error {
	bounded := &recoveryJournalListener{Listener: listener, slots: make(chan struct{}, 16), done: make(chan struct{})}
	defer bounded.Close()
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(bounded, "", "") }()
	select {
	case err := <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("recovery journal listener stopped")
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		_ = server.Close()
		return errors.New("recovery journal shutdown deadline exceeded")
	}
	if err := <-served; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("recovery journal listener stopped during shutdown")
	}
	return nil
}

type recoveryJournalListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (listener *recoveryJournalListener) Accept() (net.Conn, error) {
	select {
	case listener.slots <- struct{}{}:
	case <-listener.done:
		return nil, net.ErrClosed
	}
	conn, err := listener.Listener.Accept()
	if err != nil {
		<-listener.slots
		return nil, err
	}
	return &recoveryJournalConnection{Conn: conn, release: func() { <-listener.slots }}, nil
}

func (listener *recoveryJournalListener) Close() error {
	listener.once.Do(func() { close(listener.done) })
	return listener.Listener.Close()
}

type recoveryJournalConnection struct {
	net.Conn
	release func()
	once    sync.Once
}

func (connection *recoveryJournalConnection) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(connection.release)
	return err
}
