package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const RoleRecoveryIntents = "recovery-intents"

func loadRecoveryJournalSenderConfig() (Config, error) {
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("invalid recovery sender edition")
	}
	dsn, err := recoveryJournalDatabaseURL("RECOVERY_INTENTS_DATABASE_URL")
	if err != nil || dsn == "" {
		return Config{}, errors.New("dedicated recovery sender database is required")
	}
	return Config{Role: RoleRecoveryIntents, MigrationURL: dsn}, nil
}

func loadRecoveryJournalEncryptionKeys() (map[string][]byte, error) {
	wire, err := readRecoveryJournalConfigFile("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE")
	if err != nil {
		return nil, err
	}
	defer clear(wire)
	var encoded map[string]string
	if decodeRecoveryJournalJSON(bytes.TrimSpace(wire), &encoded) != nil || len(encoded) < 1 || len(encoded) > recoveryJournalKeyLimit {
		return nil, errRecoveryJournalEvidence
	}
	keys := make(map[string][]byte, len(encoded))
	for id, value := range encoded {
		if !recoveryJournalHex(id, 32) || !recoveryJournalHex(value, 64) {
			for _, key := range keys {
				clear(key)
			}
			return nil, errRecoveryJournalEvidence
		}
		key, err := hex.DecodeString(value)
		if err != nil {
			for _, key := range keys {
				clear(key)
			}
			return nil, errRecoveryJournalEvidence
		}
		keys[id] = key
	}
	return keys, nil
}

// Only pinned public signing keys and the client TLS identity are loaded here.
// Ciphertext is opaque: the sender has neither encryption/decryption material
// nor a signing seed with which to forge an authenticated restrictive fact.
func RunRecoveryIntentSender(ctx context.Context, c Config, logger *slog.Logger) error {
	if c.ProcessRole() != RoleRecoveryIntents || c.MigrationURL == "" || c.DatabaseURL != "" || c.Listen != "" || c.Issuer != "" ||
		c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 {
		return errors.New("invalid isolated recovery sender configuration")
	}
	instance, signingKey := os.Getenv("RECOVERY_JOURNAL_INSTANCE"), os.Getenv("RECOVERY_JOURNAL_SIGNING_KEY_ID")
	if !recoveryJournalHex(instance, 32) || !recoveryJournalHex(signingKey, 32) {
		return errors.New("recovery sender instance and key identifiers are required")
	}
	public, err := loadRecoveryJournalPublicKeys()
	if err != nil {
		return errors.New("recovery sender public signing keys are invalid")
	}
	pair, roots, err := loadRecoveryJournalTLS("RECOVERY_JOURNAL_CLIENT_CERT_FILE", "RECOVERY_JOURNAL_CLIENT_KEY_FILE", "RECOVERY_JOURNAL_SERVER_CA_FILE")
	if err != nil {
		return errors.New("recovery sender client TLS configuration is invalid")
	}
	client, err := newRecoveryJournalClient(os.Getenv("RECOVERY_JOURNAL_ENDPOINT"), instance, signingKey, public, pair, roots)
	if err != nil {
		return errors.New("recovery sender authority configuration is invalid")
	}
	defer client.http.CloseIdleConnections()
	cfg, err := pgxpool.ParseConfig(c.MigrationURL)
	if err != nil {
		return errors.New("recovery sender database configuration is invalid")
	}
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	if cfg.ConnConfig.ConnectTimeout == 0 || cfg.ConnConfig.ConnectTimeout > 5*time.Second {
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "milvago-recovery-intents"
	for name, limit := range map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"} {
		if cfg.ConnConfig.RuntimeParams[name] == "" {
			cfg.ConnConfig.RuntimeParams[name] = limit
		}
	}
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("could not initialize recovery sender connection")
	}
	defer pool.Close()
	store := &recoveryJournalIntentStore{pool: pool, instance: instance, client: client, sender: true}
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	tx, err := store.begin(startup)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("recovery sender storage is not ready")
	}
	rollbackReadmodelWork(tx)
	cancel()
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("Recovery intent sender ready")
	return runRecoveryJournalIntentSender(ctx, store, logger)
}
