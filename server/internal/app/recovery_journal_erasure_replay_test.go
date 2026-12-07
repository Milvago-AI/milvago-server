package app

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryJournalErasureReplayStagesOnceAndRefusesRelease(t *testing.T) {
	p, store := newHistoricalErasureFixture(t)
	_, target, revocation, revokeFact, private, revokeHash := recoveryJournalCheckpointOnFixture(t, p)
	ctx := context.Background()
	page := seedHistoricalErasureResult(t, p, store, 33)
	if _, err := store.readPage(ctx, page); err != nil {
		t.Fatal("missing restored historical control", err)
	}
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalCredentialRevocation
	event := recoveryJournalTestEvent()
	event.EventID = recoveryJournalSubjectErasureID(p.org, p.subject)
	key := bytes.Repeat([]byte{33}, 32)
	target.erasureKeys = map[string][]byte{event.KeyID: key}
	fact := recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "subject", Target: p.subject}
	signed := func(event recoveryJournalEnvelope) (recoveryJournalRecord, string) {
		t.Helper()
		sealed, err := sealRecoveryJournalFact(key, event, fact)
		if err != nil {
			t.Fatal(err)
		}
		record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: sealed, SigningKey: target.signingKey, Sequence: 1, Previous: cursor.Hash})
		if err != nil {
			t.Fatal(err)
		}
		digest, err := verifyRecoveryJournalRecord(target.publicKeys[target.signingKey], target.signingKey, target.instance, 1, cursor.Hash, record)
		if err != nil {
			t.Fatal(err)
		}
		return record, digest
	}
	record, digest := signed(event)
	apply := func() error { return target.applyRecovery(ctx, cursor, record, digest, fact) }
	state := func(wantPending bool) string {
		t.Helper()
		tx, err := target.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		got, pending, err := target.lockedState(ctx, tx)
		if err != nil || got != cursor || (pending != nil) != wantPending {
			t.Fatal("staging changed the wrong checkpoint state", got, err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
			t.Fatal(err)
		}
		var job string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT job_id::text FROM public.conversation_erasure_jobs
 WHERE organization_id=$1 AND subject_id=$2 AND phase='shadow' AND revision=1),'')`, p.org, p.subject).Scan(&job); err != nil || (job != "") != wantPending {
			t.Fatal("erasure hold did not commit with its pending checkpoint", err)
		}
		return job
	}
	wrongSubject := fact
	wrongSubject.Target = p.device
	if err := target.applyRecovery(ctx, cursor, record, digest, wrongSubject); !errors.Is(err, errRecoveryJournalEvidence) {
		t.Fatal("signed ciphertext did not bind its subject", err)
	}
	wrongEvent := event
	wrongEvent.EventID = strings.Repeat("f", 32)
	wrongRecord, wrongHash := signed(wrongEvent)
	if err := target.applyRecovery(ctx, cursor, wrongRecord, wrongHash, fact); !errors.Is(err, errRecoveryJournalEvidence) {
		t.Fatal("signed record did not bind its stable operation ID", err)
	}
	// The owner fixture intentionally has one pooled connection. Use a
	// separate PostgreSQL session to contend on the database lock itself.
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	held, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(held)
	if _, err := held.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+barrierKeySQL+`)`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := apply(); !errors.Is(err, errRecoveryJournalFactPending) {
		t.Fatal("contended privacy guard was bypassed", err)
	}
	rollbackReadmodelWork(held)
	state(false)
	if _, err := store.readPage(ctx, page); err != nil {
		t.Fatal("rejected staging mutated the restored artifact", err)
	}
	if err := apply(); !errors.Is(err, errRecoveryJournalErasureStaged) {
		t.Fatal("verified restrictive record did not stage", err)
	}
	job := state(true)
	if raw, err := store.readPage(ctx, page); err == nil || raw != nil {
		t.Fatal("staging left restored history readable", err)
	}
	next := *target
	next.boot = strings.Repeat("6", 32)
	if got, err := next.beginRecovery(ctx); err != nil || got != cursor {
		t.Fatal("new offline boot did not resume the incomplete cursor", got, err)
	}
	if err := apply(); err == nil {
		t.Fatal("stale worker resumed a newer boot")
	}
	target = &next
	if err := apply(); !errors.Is(err, errRecoveryJournalErasureStaged) || state(true) != job {
		t.Fatal("resuming changed the pending job", err)
	}
	if err := target.applyRecovery(ctx, cursor, revocation, revokeHash, revokeFact); !errors.Is(err, errRecoveryJournalEvidence) {
		t.Fatal("a different signed record replaced the pending fact", err)
	}
	if status := recoveryJournalFixtureDeviceStatus(t, p); status != "approved" {
		t.Fatal("pending erasure allowed another record to mutate the device")
	}
	called := false
	target.identity = func(context.Context) error { called = true; return nil }
	if err := target.reconcileCurrentIdentity(ctx); !errors.Is(err, errRecoveryJournalFactPending) || called {
		t.Fatal("pending erasure allowed identity reconciliation", err)
	}
	head, err := signRecoveryJournalHead(private, target.signingKey, target.instance, cursor.Sequence, cursor.Hash, strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := target.finishRecovery(ctx, cursor, head); err == nil {
		t.Fatal("a signed head from before the staged decision opened the gate")
	}
	state(true)
	t.Log("erasure_staged_once=true restored_history_unreadable=true cursor_unchanged=true new_boot_resumes=true release_refused=true")
	otherFixture := *p.observabilityFixture
	otherFixture.org = historicalTestID(222)
	other, created, request := historicalTestRequest(t, &otherFixture, 223)
	if err := store.create(ctx, other, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	if pass, err := target.cleanupErasureHistory(ctx, cursor, record, digest, nil); !errors.Is(err, errHistoricalArtifactEvidence) || pass != (recoveryErasureHistoryPass{}) {
		t.Fatal("partial history storage configuration produced a progress proof", pass, err)
	}
	old := *target
	old.boot = strings.Repeat("5", 32)
	if pass, err := old.cleanupErasureHistory(ctx, cursor, record, digest, store); !errors.Is(err, errRecoveryJournalEvidence) || pass != (recoveryErasureHistoryPass{}) {
		t.Fatal("stale boot removed history", pass, err)
	}
	held, err = holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(held)
	if _, err := held.Exec(ctx, `LOCK TABLE ONLY public.historical_pages IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if pass, err := target.cleanupErasureHistory(ctx, cursor, record, digest, store); err == nil || pass != (recoveryErasureHistoryPass{}) {
		t.Fatal("concurrent schema maintenance did not defer offline cleanup", pass, err)
	}
	rollbackReadmodelWork(held)
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.historical_pages_unexpected_child () INHERITS (public.historical_pages)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := target.cleanupErasureHistory(ctx, cursor, record, digest, store); !errors.Is(err, errHistoricalArtifactEvidence) || pass != (recoveryErasureHistoryPass{}) {
		t.Fatal("inherited storage escaped the exact artifact scope", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.historical_pages_unexpected_child`); err != nil {
		t.Fatal(err)
	}
	countPages := func() int {
		t.Helper()
		tx, err := store.begin(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2`, p.org, page.Job).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for i, want := range []struct{ Pages, Reservations int }{{1, 2}, {0, 2}, {0, 1}, {0, 1}} {
		pass, err := target.cleanupErasureHistory(ctx, cursor, record, digest, store)
		if err != nil || pass.Worked != (i < 3) || pass.Exhausted != (i == 3) {
			t.Fatal("cleanup did not make bounded committed progress", i, pass, err)
		}
		count := countPages()
		jobs, budget := historicalBudget(t, store, p.org)
		if count != want.Pages || jobs != want.Reservations || budget != int64(jobs)<<20 {
			t.Fatal("cleanup lost its page cap or released quota early", i, count, jobs, budget)
		}
	}
	if _, err := store.claim(ctx, other.Organization, historicalTestID(224)); err != nil {
		t.Fatal("staged erasure changed unrelated history", err)
	}
	if err := target.finishRecovery(ctx, cursor, head); err == nil || state(true) != job {
		t.Fatal("draining historical artifacts was treated as complete subject erasure")
	}
	t.Log("recovery_history_batches=32+1 quota_released_after_parts_check=true other_tenant_unchanged=true cursor_held_after_drain=true")
}

func TestRecoveryJournalErasureReplayCheckpointUpgradesAndRejectsPendingConstraintDrift(t *testing.T) {
	p, target, _, _, _, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.recovery_checkpoint_unexpected_child () INHERITS (public.recovery_journal_checkpoint)`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.beginRecovery(ctx); err == nil {
		t.Fatal("an unexpected child invalidated the singleton checkpoint contract")
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.recovery_checkpoint_unexpected_child`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP COLUMN pending_erasure_hash`); err != nil {
		t.Fatal(err)
	}
	if _, err := target.beginRecovery(ctx); err == nil {
		t.Fatal("unmigrated checkpoint was used for replay")
	}
	if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, target.instance); err != nil {
		t.Fatal("offline singleton migration did not preserve the existing checkpoint", err)
	}
	if got, err := target.beginRecovery(ctx); err != nil || got.Sequence != 0 || got.Hash != recoveryJournalRootHash {
		t.Fatal("migration changed the previous checkpoint", got, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint
 DROP CONSTRAINT recovery_checkpoint_pending_erasure, ADD CONSTRAINT recovery_checkpoint_pending_erasure CHECK(true)`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, target.instance); err == nil {
		t.Fatal("offline migration accepted a weakened pending check")
	}
}
