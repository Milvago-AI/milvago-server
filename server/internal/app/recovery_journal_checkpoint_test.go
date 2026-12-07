package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newRecoveryJournalCheckpointFixture(t *testing.T) (*projectionFixture, *recoveryJournalPostgresTarget, recoveryJournalRecord, recoveryJournalFact, ed25519.PrivateKey, string) {
	t.Helper()
	p := newProjectionFixture(t)
	return recoveryJournalCheckpointOnFixture(t, p)
}

func recoveryJournalCheckpointOnFixture(t *testing.T, p *projectionFixture) (*projectionFixture, *recoveryJournalPostgresTarget, recoveryJournalRecord, recoveryJournalFact, ed25519.PrivateKey, string) {
	t.Helper()
	ctx := context.Background()
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	instance, signingKey := strings.Repeat("1", 32), strings.Repeat("4", 32)
	for range 2 {
		if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, instance); err != nil {
			t.Fatal("application checkpoint could not initialize or resume", err)
		}
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.recovery_membership_binding;
 DROP FUNCTION public.refuse_recovery_membership_binding_change(); DROP TABLE public.recovery_journal_checkpoint`); err != nil {
			t.Error(err)
		}
	})
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	target := &recoveryJournalPostgresTarget{pool: p.admin, instance: instance, boot: strings.Repeat("5", 32), signingKey: signingKey,
		publicKeys: map[string]ed25519.PublicKey{signingKey: private.Public().(ed25519.PublicKey)}}
	fact := recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "device", Target: p.device}
	event := recoveryJournalTestEvent()
	event.Kind = "revoke_identity"
	sealed, err := sealRecoveryJournalFact(bytes.Repeat([]byte{23}, 32), event, fact)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: sealed, SigningKey: signingKey, Sequence: 1, Previous: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[signingKey], signingKey, instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	return p, target, record, fact, private, digest
}

func recoveryJournalFixtureDeviceStatus(t *testing.T, p *projectionFixture) string {
	t.Helper()
	tx, err := tenantTx(context.Background(), p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var status string
	if err := tx.QueryRow(context.Background(), `SELECT status FROM public.devices WHERE organization_id=$1 AND id=$2`, p.org, p.device).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestRecoveryJournalCheckpointAtomicFactRollbackAndFreshIdentityGate(t *testing.T) {
	p, target, record, fact, private, digest := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil || cursor.Sequence != 0 || cursor.Hash != recoveryJournalRootHash {
		t.Fatal("application recovery did not start from its closed durable root", err)
	}
	failCommit := true
	target.applyFact = func(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
		if err := applyRecoveryJournalCredentialRevocation(ctx, tx, record, fact); err != nil {
			return err
		}
		if failCommit {
			return errors.New("synthetic failure after the fact write, before checkpoint publication")
		}
		return nil
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("injected fact/checkpoint transaction failure was ignored")
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "approved" {
		t.Fatal("failed transaction left a fact without its checkpoint")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("failed transaction advanced its durable checkpoint", err)
	}
	failCommit = false
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "revoked" {
		t.Fatal("successful atomic fact commit omitted its revocation")
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("stale checkpoint was accepted for a second fact application")
	}
	cursor = recoveryJournalReplayCursor{Sequence: 1, Hash: digest}
	head, err := signRecoveryJournalHead(private, target.signingKey, target.instance, 1, digest, strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := target.finishRecovery(ctx, cursor, head); err == nil {
		t.Fatal("missing current identity adapter opened the recovery gate")
	}
	target.identity = func(context.Context) error { return nil } // Synthetic authority for this transaction test only.
	if err := target.finishRecovery(ctx, cursor, head); err == nil {
		t.Fatal("missing durable identity reconciliation proof opened the gate")
	}
	if err := target.reconcileCurrentIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := target.finishRecovery(ctx, cursor, head); err != nil {
		t.Fatal("exact signed head and current identity proof did not finish", err)
	}
	if _, err := target.cursor(ctx, mustRecoveryCheckpointTransaction(t, target)); err == nil {
		t.Fatal("open gate still exposed an apply-ready checkpoint")
	}
}

func mustRecoveryCheckpointTransaction(t *testing.T, target *recoveryJournalPostgresTarget) pgx.Tx {
	t.Helper()
	tx, err := target.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollbackReadmodelWork(tx) })
	return tx
}

func TestRecoveryJournalCheckpointNewBootAndPrivilegeDriftFenceStaleWorker(t *testing.T) {
	p, target, record, fact, _, digest := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	target.applyFact = func(context.Context, pgx.Tx, recoveryJournalRecord, recoveryJournalFact) error { calls++; return nil }
	next := *target
	next.boot = strings.Repeat("6", 32)
	target.identity = func(context.Context) error {
		_, err := next.beginRecovery(ctx)
		return err
	}
	if err := target.reconcileCurrentIdentity(ctx); err == nil {
		t.Fatal("new boot did not invalidate an in-flight identity attestation")
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil || calls != 0 {
		t.Fatal("old recovery boot invoked a fact adapter after losing its fence", err)
	}
	if _, err := p.a.db.Exec(ctx, `SELECT * FROM public.recovery_journal_checkpoint`); err == nil {
		t.Fatal("application runtime read the private recovery checkpoint")
	}
	if _, err := p.admin.Exec(ctx, `GRANT SELECT ON public.recovery_journal_checkpoint TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := next.beginRecovery(ctx); err == nil {
		t.Fatal("checkpoint authority accepted an unintended runtime grant")
	}
	if _, err := p.admin.Exec(ctx, `REVOKE SELECT ON public.recovery_journal_checkpoint FROM `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := next.beginRecovery(ctx); err != nil {
		t.Fatal("repaired checkpoint grant did not preserve the durable cursor", err)
	}
}
