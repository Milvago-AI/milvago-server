package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeHistoricalReplayFixture(t *testing.T, p *projectionFixture) *historicalJobStore {
	t.Helper()
	ctx := context.Background()
	limits := historicalJobLimits{Jobs: 4, OrganizationJobs: 3, ActorJobs: 2, Bytes: 8 << 20, OrganizationBytes: 6 << 20, ActorBytes: 4 << 20}
	s, err := initializeHistoricalJobs(ctx, p.admin, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalJobAPI(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHistoricalRecoveryRetentionReplayCancelsRestoredResultsAtomicallyWithFloorAndCursor(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	s := initializeHistoricalReplayFixture(t, p)
	scope := seedHistoricalErasureResult(t, p, s, 33)
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	floor := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Microsecond)
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", floor, cursor)
	target.applyFact = func(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
		if err := applyRecoveryJournalRetentionFloor(ctx, tx, record, fact); err != nil {
			return err
		}
		return errors.New("synthetic late floor/job/checkpoint rollback")
	}
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("late replay failure was acknowledged")
	}
	if got, err := s.readPage(ctx, scope); err != nil || len(got) == 0 {
		t.Fatal("rollback left restored results cancelled", err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 1 {
		t.Fatal("rollback advanced source floor")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("rollback advanced replay cursor", err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("restored ciphertext survived restrictive floor replay", err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 0 {
		t.Fatal("committed floor did not hide source")
	}
	jobs, size := historicalBudget(t, s, p.org)
	if jobs != 1 || size != 1<<20 {
		t.Fatal("replay released quota before ciphertext cleanup", jobs, size)
	}
	for index, wantDone := range []bool{false, true} {
		done, err := s.cleanup(ctx, p.org, scope.Job, scope.Actor, false)
		if err != nil || done != wantDone {
			t.Fatal("restored job cleanup was not bounded32+1", index, done, err)
		}
	}
	jobs, size = historicalBudget(t, s, p.org)
	if jobs != 0 || size != 0 {
		t.Fatal("final cleanup retained reservation", jobs, size)
	}
	again, err = target.beginRecovery(ctx)
	if err != nil || again.Sequence != record.Sequence || again.Hash != digest {
		t.Fatal("floor/job cancellation did not share checkpoint commit", err)
	}
}

func TestHistoricalRecoveryRetentionReplayRefusesWeakenedInvalidatorWithoutAdvancing(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	s := initializeHistoricalReplayFixture(t, p)
	scope := seedHistoricalErasureResult(t, p, s, 1)
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", time.Now().UTC().Add(-30*time.Second).Truncate(time.Microsecond), cursor)
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.invalidate_historical_jobs_for_erasure(uuid) SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("weakened history invalidator allowed floor replay acknowledgement")
	}
	if got, err := s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("weakened helper remained open for ordinary artifact reads")
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.invalidate_historical_jobs_for_erasure(uuid) SECURITY DEFINER`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err != nil || len(got) == 0 {
		t.Fatal("refused replay committed historical cancellation", err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 1 {
		t.Fatal("refused replay advanced floor")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("refused replay advanced checkpoint", err)
	}
}

func TestHistoricalRecoveryRetentionReplayBusyJobRefusesAndRetriesWithoutPartialFloor(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	s := initializeHistoricalReplayFixture(t, p)
	scope := seedHistoricalErasureResult(t, p, s, 1)
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", time.Now().UTC().Add(-30*time.Second).Truncate(time.Microsecond), cursor)
	config := p.admin.Config()
	config.MaxConns = 1
	config.MinConns = 0
	config.MinIdleConns = 0
	locker, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	locked, err := tenantTx(ctx, locker, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(locked)
	if err = boundStorageTransaction(ctx, locked); err != nil {
		t.Fatal(err)
	}
	if _, err = locked.Exec(ctx, `SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2 FOR UPDATE`, p.org, scope.Job); err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("busy historical result was ignored by restrictive replay")
	}
	if err = locked.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 1 {
		t.Fatal("busy-job refusal left an advanced source floor")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("busy-job refusal advanced cursor", err)
	}
	if got, err := s.readPage(ctx, scope); err != nil || len(got) == 0 {
		t.Fatal("busy-job refusal committed cancellation", err)
	}
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal("released historical job prevented exact replay retry", err)
	}
	if got, err := s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("successful retry retained old historical result", err)
	}
}

func TestHistoricalRecoveryIdentityFloorCancelsResultsAndRedactsLinksWithoutRemovingBusinessFact(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	_, target, _, _, private, _ := recoveryJournalCheckpointOnFixture(t, p)
	ctx := context.Background()
	s := initializeHistoricalReplayFixture(t, p)
	scope := seedHistoricalErasureResult(t, p, s, 1)
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "identity", time.Now().UTC().Add(-30*time.Second).Truncate(time.Microsecond), cursor)
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	if got, err := s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("identity floor replay retained an old historical disclosure", err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 1 {
		t.Fatal("identity restriction removed an otherwise retained business fact")
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if err = setIdentityRetentionContext(ctx, tx, 90, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var hidden bool
	if err = tx.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key='' FROM public.shadow_event_metadata WHERE id=$1`, p.event).Scan(&hidden); err != nil || !hidden {
		t.Fatal("restored identity links remained visible after history invalidation", hidden, err)
	}
	rollbackReadmodelWork(tx)
	var intact bool
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id=$3 FROM public.shadow_events WHERE organization_id=$1 AND id=$2`, p.org, p.event, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("logical identity floor unexpectedly deleted physical source links", intact, err)
	}
}
