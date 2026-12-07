package app

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryJournalSenderRuntimeConfigExcludesApplicationAndJournalSigningSecrets(t *testing.T) {
	t.Setenv("EDITION", Edition)
	t.Setenv("MILVAGO_ROLE", RoleRecoveryIntents)
	t.Setenv("RECOVERY_INTENTS_DATABASE_URL", "postgres://synthetic-sender@127.0.0.1/synthetic")
	t.Setenv("RECOVERY_INTENTS_DATABASE_URL_FILE", "")
	for _, name := range []string{"DATABASE_URL", "MIGRATION_DATABASE_URL", "OIDC_ISSUER", "OIDC_CLIENT_SECRET", "SESSION_KEY", "CONTENT_KEYS", "POLICY_SIGNING_KEY", "RECOVERY_JOURNAL_SIGNING_SEED_FILE", "RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "RECOVERY_JOURNAL_ENCRYPTION_KEY_ID"} {
		t.Setenv(name, "deliberately-invalid-unrelated-secret")
	}
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != RoleRecoveryIntents || c.MigrationURL == "" || c.DatabaseURL != "" || c.ServesAPI() || c.RunsMigrations() ||
		c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || c.Listen != "" {
		t.Fatal("sender loaded unrelated application or private signing authority", err)
	}
	if err := validateProcessRole(c.ProcessRole()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECOVERY_INTENTS_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("sender fell back to application database credentials")
	}
}

func TestRecoveryJournalSenderRuntimeUsesDedicatedFilesAndDeliversBeforeShutdown(t *testing.T) {
	p, staged, journal, fact := newRecoveryJournalIntentFixture(t, false)
	_, senderURL := newRestrictedRecoverySenderFixture(t, p)
	ctx := context.Background()
	if _, err := staged.stage(ctx, strings.Repeat("2", 32), "revoke_identity", fact); err != nil {
		t.Fatal(err)
	}
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, journal.store, tlsFixture)
	directory := t.TempDir()
	file := func(name string, content []byte) {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, path)
	}
	public, err := json.Marshal(map[string]string{journal.store.signingKey: hex.EncodeToString(journal.store.publicKeys[journal.store.signingKey])})
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", public)
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", filepath.Join(directory, "missing-not-needed"))
	file("RECOVERY_JOURNAL_CLIENT_CERT_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.client.Certificate[0]}))
	private, err := x509.MarshalPKCS8PrivateKey(tlsFixture.client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_CLIENT_KEY_FILE", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	clear(private)
	file("RECOVERY_JOURNAL_SERVER_CA_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.ca}))
	t.Setenv("RECOVERY_JOURNAL_INSTANCE", staged.instance)
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEY_ID", "invalid-not-needed")
	t.Setenv("RECOVERY_JOURNAL_SIGNING_KEY_ID", journal.store.signingKey)
	t.Setenv("RECOVERY_JOURNAL_ENDPOINT", service.URL)
	t.Setenv("RECOVERY_JOURNAL_SIGNING_SEED_FILE", filepath.Join(directory, "not-present-not-needed"))
	c := Config{Role: RoleRecoveryIntents, MigrationURL: senderURL}
	running, cancel := context.WithCancel(ctx)
	defer cancel()
	ready, done := make(chan struct{}, 1), make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(recoveryJournalReadyWriter{ready: ready, marker: "Recovery intent sender ready"}, nil))
	go func() { done <- RunRecoveryIntentSender(running, c, logger) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("dedicated sender did not start", err)
	case <-time.After(8 * time.Second):
		t.Fatal("dedicated sender startup exceeded its fixture deadline")
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		tx, err := staged.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var saved bool
		err = tx.QueryRow(ctx, `SELECT record IS NOT NULL FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2`, staged.instance, strings.Repeat("2", 32)).Scan(&saved)
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
		if saved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dedicated sender did not persist its authenticated external receipt")
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dedicated sender did not join before closing storage")
	}
}
