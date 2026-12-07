package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryJournalRuntimeConfigLoadsOnlyItsDedicatedRole(t *testing.T) {
	for _, key := range []string{"DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_ISSUER", "OIDC_CLIENT_SECRET", "SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY"} {
		t.Setenv(key, "invalid-unrelated-application-configuration")
	}
	t.Setenv("EDITION", Edition)
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL", "postgres://synthetic-runtime@127.0.0.1/synthetic-journal")
	t.Setenv("RECOVERY_JOURNAL_MIGRATION_DATABASE_URL", "postgres://synthetic-owner@127.0.0.1/synthetic-journal")
	t.Setenv("RECOVERY_JOURNAL_RUNTIME_ROLE", "synthetic_runtime")
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL_FILE", "")
	t.Setenv("RECOVERY_JOURNAL_MIGRATION_DATABASE_URL_FILE", "")
	for _, role := range []string{RoleRecoveryJournal, RoleRecoveryJournalMigrate} {
		t.Setenv("MILVAGO_ROLE", role)
		c, err := LoadConfig()
		if err != nil || c.ProcessRole() != role || c.ServesAPI() || c.RunsMigrations() || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || c.Listen != "" {
			t.Fatal("journal role loaded application authority", role, err)
		}
		if err := validateProcessRole(role); err != nil {
			t.Fatal(err)
		}
		if role == RoleRecoveryJournal && (c.DatabaseURL == "" || c.MigrationURL != "") {
			t.Fatal("serving role loaded migration authority")
		}
		if role == RoleRecoveryJournalMigrate && (c.MigrationURL == "" || c.DatabaseURL != "" || c.RuntimeRole != "synthetic_runtime") {
			t.Fatal("journal migration did not isolate its owner connection")
		}
	}
	t.Setenv("RECOVERY_JOURNAL_MIGRATION_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("journal migration fell back to the application database")
	}
	t.Setenv("MILVAGO_ROLE", RoleRecoveryJournal)
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("journal serving fell back to the application database")
	}
}

func TestRecoveryJournalRuntimeDatabaseSecretHasNoFallbackOrAmbiguity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-dsn")
	const address = "postgres://synthetic-runtime@127.0.0.1/synthetic-journal"
	if err := os.WriteFile(path, []byte(address+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL", "")
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL_FILE", path)
	if actual, err := recoveryJournalDatabaseURL("RECOVERY_JOURNAL_DATABASE_URL"); err != nil || actual != address {
		t.Fatal("database secret did not load its exact isolated address", err)
	}
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL", address)
	if _, err := recoveryJournalDatabaseURL("RECOVERY_JOURNAL_DATABASE_URL"); err == nil {
		t.Fatal("two competing database secret sources were accepted")
	}
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL", "")
	t.Setenv("RECOVERY_JOURNAL_DATABASE_URL_FILE", path+"-missing")
	if _, err := recoveryJournalDatabaseURL("RECOVERY_JOURNAL_DATABASE_URL"); err == nil {
		t.Fatal("missing dedicated secret fell back to another database")
	}
}

func TestRecoveryJournalRuntimeRejectsUnboundedOrAmbiguousKeyFiles(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "synthetic-key-file")
	t.Setenv("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", path)
	if _, err := loadRecoveryJournalPublicKeys(); err == nil {
		t.Fatal("missing public key file was accepted")
	}
	id := strings.Repeat("1", 32)
	for _, content := range []string{
		"", strings.Repeat("x", recoveryJournalWireLimit+1), `{}`, `null`,
		`{"` + id + `":"` + strings.Repeat("2", 64) + `","` + id + `":"` + strings.Repeat("3", 64) + `"}`,
		`{"` + id + `":"not-a-key"}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRecoveryJournalPublicKeys(); err == nil {
			t.Fatal("invalid or ambiguous public key file was accepted")
		}
	}
	t.Setenv("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", directory)
	if _, err := loadRecoveryJournalPublicKeys(); err == nil {
		t.Fatal("directory was accepted as a key file")
	}
}

type recoveryJournalReadyWriter struct {
	ready  chan struct{}
	marker string
}

func (writer recoveryJournalReadyWriter) Write(wire []byte) (int, error) {
	marker := writer.marker
	if marker == "" {
		marker = "Recovery journal ready"
	}
	if bytes.Contains(wire, []byte(marker)) {
		select {
		case writer.ready <- struct{}{}:
		default:
		}
	}
	return len(wire), nil
}

func TestRecoveryJournalRuntimeStartsRestrictedAndDrainsWithoutApplicationKeys(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	tlsFixture := newRecoveryJournalTLSFixture(t)
	directory := t.TempDir()
	file := func(name string, content []byte) {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, path)
	}
	keys, err := json.Marshal(map[string]string{f.store.signingKey: hex.EncodeToString(f.store.publicKeys[f.store.signingKey])})
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", keys)
	file("RECOVERY_JOURNAL_SIGNING_SEED_FILE", []byte(hex.EncodeToString(f.store.privateKey.Seed())))
	file("RECOVERY_JOURNAL_TLS_CERT_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.server.Certificate[0]}))
	private, err := x509.MarshalPKCS8PrivateKey(tlsFixture.server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_TLS_KEY_FILE", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	clear(private)
	// The client leaf is a valid trust anchor for this isolated runtime startup.
	file("RECOVERY_JOURNAL_CLIENT_CA_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.client.Certificate[0]}))
	t.Setenv("RECOVERY_JOURNAL_INSTANCE", f.store.instance)
	t.Setenv("RECOVERY_JOURNAL_SIGNING_KEY_ID", f.store.signingKey)
	t.Setenv("RECOVERY_JOURNAL_CLIENT_SPKI_PINS", tlsFixture.clientPin)
	t.Setenv("RECOVERY_JOURNAL_LISTEN_ADDR", "127.0.0.1:0")
	address, err := url.Parse(os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	address.User = url.UserPassword(f.runtimeRole, "fixture-journal-runtime")
	address.Path = "/" + f.runtime.Config().ConnConfig.Database
	c := Config{Role: RoleRecoveryJournal, DatabaseURL: address.String()}
	ready := make(chan struct{}, 1)
	logger := slog.New(slog.NewTextHandler(recoveryJournalReadyWriter{ready: ready}, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunRecoveryJournal(ctx, c, logger) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("isolated journal failed to start", err)
	case <-time.After(10 * time.Second):
		t.Fatal("isolated journal startup exceeded its fixture deadline")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("isolated journal did not drain", err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("isolated journal did not join its serving goroutine")
	}
	c.SigningKey = ed25519.PrivateKey(bytes.Repeat([]byte{1}, 64))
	if err := RunRecoveryJournal(context.Background(), c, logger); err == nil {
		t.Fatal("journal runtime accepted unrelated application signing authority")
	}
}

func TestRecoveryJournalRuntimeMigrationNeedsNoSigningOrApplicationKeys(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	t.Setenv("RECOVERY_JOURNAL_INSTANCE", f.store.instance)
	t.Setenv("RECOVERY_JOURNAL_SIGNING_SEED_FILE", filepath.Join(t.TempDir(), "deliberately-missing"))
	address, err := url.Parse(os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	address.User = url.UserPassword(f.owner.Config().ConnConfig.User, "fixture-journal-owner")
	address.Path = "/" + f.owner.Config().ConnConfig.Database
	c := Config{Role: RoleRecoveryJournalMigrate, MigrationURL: address.String(), RuntimeRole: f.runtimeRole}
	if err := RunRecoveryJournal(context.Background(), c, nil); err != nil {
		t.Fatal("dedicated migration required unrelated runtime keys", err)
	}
	if record, err := f.store.append(context.Background(), f.event(t, strings.Repeat("2", 32))); err != nil || record.Sequence != 1 {
		t.Fatal("dedicated migration changed journal identity or append authority", err)
	}
}

func TestRecoveryJournalRuntimeHistoricalKeyRingIsBoundedBeyondThreeYearsWeeklyRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-public-key-ring")
	t.Setenv("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", path)
	encoded := make(map[string]string)
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for n := 1; n <= recoveryJournalKeyLimit; n++ {
		encoded[fmt.Sprintf("%032x", n)] = hex.EncodeToString(public)
	}
	write := func() {
		t.Helper()
		wire, err := json.Marshal(encoded)
		if err != nil || len(wire) > recoveryJournalWireLimit {
			t.Fatal("bounded historical key ring exceeded its file budget", err)
		}
		if err := os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if keys, err := loadRecoveryJournalPublicKeys(); err != nil || len(keys) != recoveryJournalKeyLimit {
		t.Fatal("supported historical signing keys were discarded", err)
	}
	encoded[fmt.Sprintf("%032x", recoveryJournalKeyLimit+1)] = hex.EncodeToString(public)
	write()
	if _, err := loadRecoveryJournalPublicKeys(); err == nil {
		t.Fatal("oversized key ring bypassed its bounded configuration limit")
	}
}
