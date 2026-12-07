package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type recoveryPhysicalErasureFixture struct {
	history *historicalJobStore
	page    historicalArtifactContext
}

func newRecoveryPhysicalErasureFixture(t *testing.T) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator, recoveryPhysicalErasureFixture) {
	t.Helper()
	p, history := newHistoricalErasureFixture(t)
	_, _, _, fact, _, _ := recoveryJournalCheckpointOnFixture(t, p)
	p, store, _, fact := recoveryJournalIntentOnFixture(t, p, fact, false)
	p, store, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	page := seedHistoricalErasureResult(t, p, history, 33)
	return p, store, creator, recoveryPhysicalErasureFixture{history: history, page: page}
}

func assertPhysicalErasureReplayAndCrash(t *testing.T, ctx context.Context, p *projectionFixture, fixture recoveryPhysicalErasureFixture,
	target *recoveryJournalPostgresTarget, replay *recoveryJournalReplay, first recoveryJournalReplayPass, firstErr error,
	proof *recoveryBootProof, waitPhase func(string), assertServing func(bool)) {
	t.Helper()
	if !errors.Is(firstErr, errRecoveryJournalErasureStaged) || first.Ready || first.Applied != 1 || first.Cursor.Sequence != 1 {
		t.Fatal("physical erasure replay skipped the revocation or incomplete decision", first, firstErr)
	}
	inspect := func() string {
		t.Helper()
		tx, err := target.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		cursor, pending, err := target.lockedState(ctx, tx)
		if err != nil || cursor != first.Cursor || len(pending) != 32 {
			t.Fatal("physical erasure lost the pending durable record", cursor, err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
			t.Fatal(err)
		}
		var job string
		if err = tx.QueryRow(ctx, `SELECT job_id::text FROM ONLY public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&job); err != nil {
			t.Fatal(err)
		}
		return job
	}
	job := inspect()
	assertServing(false)
	if data, err := fixture.history.readPage(ctx, fixture.page); err == nil || data != nil {
		t.Fatal("replayed erasure disclosed restored historical data", err)
	}
	current := ownedRecoveryKeycloakFixture(t, strings.Repeat("a", 64))
	if err := current.verify(ctx); err != nil {
		t.Fatal("current owned Keycloak evidence was unavailable", err)
	}
	target.identity = current.verify
	pass, err := replay.batch(ctx, 1)
	if !errors.Is(err, errRecoveryJournalErasureStaged) || pass.Ready || pass.Applied != 0 || pass.Cursor != first.Cursor || inspect() != job {
		t.Fatal("current Keycloak bypassed an incomplete physical erasure", pass, err)
	}
	assertServing(false)
	var oldStart time.Time
	if err := p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&oldStart); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.milvago_recovery_test_control SET phase='erasure_staged_restart' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	waitPhase("erasure_crash_ready")
	p.admin.Reset()
	p.a.db.Reset()
	var newStart time.Time
	if err := p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&newStart); err != nil || oldStart.Equal(newStart) {
		t.Fatal("owned erasure crash did not restart PostgreSQL", err)
	}
	target.boot, proof.Boot = strings.Repeat("7", 32), strings.Repeat("7", 32)
	pass, err = replay.batch(ctx, 1)
	if !errors.Is(err, errRecoveryJournalErasureStaged) || pass.Ready || pass.Applied != 0 || pass.Cursor != first.Cursor || inspect() != job {
		t.Fatal("crash recovery changed the pending decision or allowed serving", pass, err)
	}
	assertServing(false)
	head, err := replay.source.head(ctx, first.Cursor.Sequence, first.Cursor.Hash)
	if err != nil || head.Sequence != 2 {
		t.Fatal("independent journal changed during the application crash", err)
	}
	records, err := replay.source.page(ctx, first.Cursor.Sequence, first.Cursor.Hash, head)
	if err != nil || len(records) != 1 {
		t.Fatal(err)
	}
	record := records[0]
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance,
		first.Cursor.Sequence+1, first.Cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		pass, err := target.cleanupErasureHistory(ctx, first.Cursor, record, digest, fixture.history)
		if err != nil || pass.Worked != (i < 3) || pass.Exhausted != (i == 3) {
			t.Fatal("post-crash history did not drain with its original checkpoint", i, pass, err)
		}
	}
	pass, err = replay.batch(ctx, 1)
	if !errors.Is(err, errRecoveryJournalErasureStaged) || pass.Ready || pass.Cursor != first.Cursor || inspect() != job {
		t.Fatal("historical cleanup falsely completed the whole erasure", pass, err)
	}
	assertServing(false)
	t.Log("physical_erasure_decision_restored=true separate_journal_preserved=true current_keycloak_cannot_bypass=true actual_postgres_immediate_restart=true pending_job_resumed=true history_drained=true gate_still_closed=true")
}
