package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func recoveryMembershipBindTestBinary(t *testing.T) string {
	t.Helper()
	path := os.Getenv("RECOVERY_MEMBERSHIP_BIND_TEST_BINARY")
	if path == "" {
		t.Skip("requires the separately built membership-bind CLI fixture binary")
	}
	info, err := os.Stat(path)
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 || info.Mode().Perm()&0111 == 0 {
		t.Fatal("invalid separately built membership-bind CLI fixture binary")
	}
	return path
}

func recoveryMembershipBindBinaryDigest(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(file, (128<<20)+1))
	if err != nil || n < 1 || n > 128<<20 {
		t.Fatal("could not hash the bounded native CLI binary", err)
	}
	return fmt.Sprintf("%x", digest.Sum(nil))
}

func recoveryMembershipBindFixtureEnvironment(t *testing.T, p *projectionFixture, store *recoveryJournalIntentStore, journal *recoveryJournalStorageFixture) []string {
	t.Helper()
	tlsFixture := newRecoveryJournalTLSFixture(t)
	service := startRecoveryJournalHTTPFixture(t, journal.store, tlsFixture)
	directory := t.TempDir()
	environment := []string{"MILVAGO_ROLE=recovery-membership-bind", "EDITION=" + Edition,
		"RECOVERY_JOURNAL_INSTANCE=" + store.instance, "RECOVERY_JOURNAL_ENDPOINT=" + service.URL,
		"RECOVERY_JOURNAL_SIGNING_KEY_ID=" + journal.store.signingKey, "RECOVERY_JOURNAL_ENCRYPTION_KEY_ID=" + store.keyID,
		"RECOVERY_MEMBERSHIP_ORGANIZATION_ID=" + p.org,
		"DATABASE_URL=invalid-unrelated-api-dsn", "MIGRATION_DATABASE_URL=invalid-unrelated-migration-dsn",
		"OIDC_ISSUER=invalid-unrelated-issuer", "OIDC_CLIENT_SECRET=invalid-unrelated-api-secret", "SESSION_KEY=invalid-unrelated-session",
		"CONTENT_KEYS=invalid-unrelated-content", "POLICY_SIGNING_KEY=invalid-unrelated-signing-key",
		"LISTEN_ADDR=invalid-unrelated-listener", "RECOVERY_JOURNAL_SIGNING_SEED_FILE=" + filepath.Join(directory, "not-present-not-needed")}
	file := func(name string, wire []byte) {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		environment = append(environment, name+"="+path)
	}
	file("RECOVERY_MEMBERSHIP_BIND_DATABASE_URL_FILE", []byte(p.admin.Config().ConnString()))
	public, err := json.Marshal(map[string]string{journal.store.signingKey: hex.EncodeToString(journal.store.publicKeys[journal.store.signingKey])})
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_PUBLIC_KEYS_FILE", public)
	keys, err := json.Marshal(map[string]string{store.keyID: hex.EncodeToString(journal.master)})
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", keys)
	clear(keys)
	file("RECOVERY_JOURNAL_CLIENT_CERT_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.client.Certificate[0]}))
	private, err := x509.MarshalPKCS8PrivateKey(tlsFixture.client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	file("RECOVERY_JOURNAL_CLIENT_KEY_FILE", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	clear(private)
	file("RECOVERY_JOURNAL_SERVER_CA_FILE", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsFixture.ca}))
	return environment
}

func TestRecoveryMembershipBindCLIBindsProfileAndLeavesGateClosed(t *testing.T) {
	binary := recoveryMembershipBindTestBinary(t)
	digest := recoveryMembershipBindBinaryDigest(t, binary)
	t.Logf("MEMBERSHIP-BIND-CLI-SHA256 %s", digest)
	p, store, journal := newRecoveryMembershipBootstrapFixture(t)
	expected := recoveryMembershipProfileFact(t, p)
	environment := recoveryMembershipBindFixtureEnvironment(t, p, store, journal)
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		command := exec.CommandContext(ctx, binary)
		command.Env = environment
		output, err := command.CombinedOutput()
		cancel()
		if err != nil || len(output) > 65536 || !bytes.Contains(output, []byte("Membership profile binding completed")) || bytes.Contains(output, []byte("Milvago listening")) {
			t.Fatal("membership binding CLI failed or started application traffic", err, string(output))
		}
	}
	if recoveryMembershipBindBinaryDigest(t, binary) != digest {
		t.Fatal("the native CLI binary changed during execution")
	}
	tx, err := store.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var receipt []byte
	var fenced bool
	var cursor, bindings, intents int
	if err := tx.QueryRow(context.Background(), `SELECT i.record,c.blocked AND c.identity_verified_at IS NULL AND c.head IS NULL,c.sequence,
 (SELECT count(*) FROM public.recovery_membership_binding),(SELECT count(*) FROM public.recovery_journal_intents)
 FROM public.recovery_journal_intents i CROSS JOIN public.recovery_journal_checkpoint c WHERE c.singleton`).Scan(&receipt, &fenced, &cursor, &bindings, &intents); err != nil || !fenced || cursor != 0 || bindings != 0 || intents != 1 {
		t.Fatal("native bootstrap CLI did not leave a single receipt and a closed unreplayed gate", fenced, cursor, bindings, intents, err)
	}
	var record recoveryJournalRecord
	if decodeRecoveryJournalJSON(receipt, &record) != nil || record.Sequence != 1 || record.Envelope.Kind != "membership_profile" {
		t.Fatal("native CLI did not save a canonical membership-profile receipt")
	}
	if _, err := verifyRecoveryJournalRecord(journal.store.publicKeys[record.SigningKey], record.SigningKey, store.instance, 1, recoveryJournalRootHash, record); err != nil {
		t.Fatal("native CLI persisted an unauthenticated receipt", err)
	}
	fact, err := openRecoveryJournalFact(journal.master, record.Envelope)
	if err != nil || fact != expected {
		t.Fatal("native CLI bound another generation profile", err)
	}
}
