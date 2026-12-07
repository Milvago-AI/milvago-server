package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func seedConversationErasureJobSource(t *testing.T, p *projectionFixture, at time.Time, count, offset int) {
	t.Helper()
	ctx := context.Background()
	prepareFixtureFactDay(t, p.admin, at)
	tx := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(tx)
	for n := 1; n <= count; n++ {
		seedGlobalSource(t, p, tx, n+offset, at.Add(time.Duration(n)*time.Minute), "prompt", "synthetic-job-link", "")
	}
	if _, err := tx.Exec(ctx, `UPDATE public.shadow_events SET collaborator_id=$3,user_key='synthetic-erasure-account'
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at>=$4 AND occurred_at<$4+interval '1 hour'`, p.org, p.device, p.subject, at); err != nil {
		t.Fatal(err)
	}
	publishGlobalSource(t, p, tx, at)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func newConversationErasureJobFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, projector := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	ready := false
	for n := 0; n < 128; n++ {
		pass, err := prepareConversationErasureSourceIndexBatch(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Ready {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("fixture source index did not become ready")
	}
	ready = false
	for range 32 {
		pass, err := prepareIdentityErasureWorkIndexBatch(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Ready {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("fixture erasure work index did not become ready")
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationErasureJobs(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalBackfill(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationErasureJobs(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("job migration is not repeatable", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.identity_erasure_repair_fences; DROP TABLE public.conversation_erasure_jobs; DROP INDEX IF EXISTS public.shadow_events_erasure,public.readmodel_work_erasure_age; DROP FUNCTION IF EXISTS public.require_identity_not_erasing(uuid,text); DROP FUNCTION public.conversation_global_source_floor(uuid),public.conversation_global_source_bounds(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, projector
}

func TestConversationErasureJobsInitializationRefusesMissingSourceIndex(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationErasureJobs(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("jobs activated before the bounded source index was ready")
	}
	rollbackReadmodelWork(tx)
	var installed bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.conversation_erasure_jobs') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("failed job activation retained partial storage", installed, err)
	}
}

func TestConversationErasureJobsConcurrentClaimsAndDuplicatePassHaveOneCommit(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 2)
	enqueueFixtureConversationErasure(t, p)
	cfg := p.admin.Config().Copy()
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	type claimResult struct {
		job     conversationErasureJob
		claimed bool
		err     error
	}
	claims := make(chan claimResult, 16)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for n := 0; n < 16; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			job, claimed, err := claimConversationErasureJob(ctx, pool, p.org, p.subject)
			claims <- claimResult{job, claimed, err}
		}()
	}
	close(start)
	workers.Wait()
	close(claims)
	var winner conversationErasureJob
	winners := 0
	for result := range claims {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.claimed {
			winners++
			winner = result.job
		}
	}
	if winners != 1 {
		t.Fatal("simultaneous workers did not acquire exactly one durable lease", winners)
	}
	type batchResult struct {
		pass conversationErasurePass
		job  conversationErasureJob
		err  error
	}
	batches := make(chan batchResult, 2)
	start = make(chan struct{})
	for n := 0; n < 2; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			pass, next, err := eraseConversationJobDayBatch(ctx, pool, winner, p.device, day, 1)
			batches <- batchResult{pass, next, err}
		}()
	}
	close(start)
	workers.Wait()
	close(batches)
	commits, rejected := 0, 0
	for result := range batches {
		if result.err == nil && result.pass.Facts == 1 && !result.pass.Waiting && result.job.Revision == winner.Revision+1 {
			commits++
			continue
		}
		if errors.Is(result.err, errConversationErasureLease) && result.pass.Facts == 0 {
			rejected++
			continue
		}
		t.Fatal("duplicate lease pass escaped atomic revision fencing", result.pass, result.err)
	}
	if commits != 1 || rejected != 1 {
		t.Fatal("duplicate pass did not have exactly one source commit", commits, rejected)
	}
	assertConversationErasureSource(t, p, day, 1, 1)
	var facts, passes, audits int
	if err = p.admin.QueryRow(ctx, `SELECT fact_count,pass_count,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.batch') FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&facts, &passes, &audits); err != nil || facts != 1 || passes != 1 || audits != 1 {
		t.Fatal("concurrent workers duplicated progress or audit", facts, passes, audits, err)
	}
}

func enqueueFixtureConversationErasure(t *testing.T, p *projectionFixture) string {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),pg_advisory_xact_lock(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
		t.Fatal(err)
	}
	id, err := enqueueConversationErasureJob(ctx, tx, p.org, p.subject)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := enqueueConversationErasureJob(ctx, tx, p.org, p.subject)
	if err != nil || repeated != id {
		t.Fatal("enqueue duplicated a privacy job", repeated, id, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestConversationErasureJobsLeaseFencesReplayAndCommitsProgressWithFacts(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 3)
	id := enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed || job.ID != id {
		t.Fatal("durable job was not claimed", claimed, err)
	}
	if _, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject); err != nil || claimed {
		t.Fatal("second worker stole a live lease", claimed, err)
	}
	stale := job
	pass, next, err := eraseConversationJobDayBatch(ctx, p.admin, job, p.device, day, 2)
	if err != nil || pass.Facts != 2 || pass.SourceExhausted || next.Revision != job.Revision+1 {
		t.Fatal("bounded job failed to checkpoint", pass, next.Revision, err)
	}
	assertConversationErasureSource(t, p, day, 1, 2)
	if _, _, err = eraseConversationJobDayBatch(ctx, p.admin, stale, p.device, day, 2); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("replayed checkpoint accepted a stale revision", err)
	}
	assertConversationErasureSource(t, p, day, 1, 2)
	if err = releaseConversationErasureJob(ctx, p.admin, stale); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("stale worker released a newer pass", err)
	}
	if err = releaseConversationErasureJob(ctx, p.admin, next); err != nil {
		t.Fatal(err)
	}
	resumed, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed || resumed.ID != id || resumed.Lease == job.Lease {
		t.Fatal("resume lost identity or reused a lease", claimed, err)
	}
	if _, _, err = eraseConversationJobDayBatch(ctx, p.admin, next, p.device, day, 2); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("replaced lease mutated source", err)
	}
	assertConversationErasureSource(t, p, day, 1, 2)
	pass, resumed, err = eraseConversationJobDayBatch(ctx, p.admin, resumed, p.device, day, 2)
	if err != nil || pass.Facts != 1 || !pass.SourceExhausted {
		t.Fatal("resumed job did not finish source day", pass, err)
	}
	pass, resumed, err = eraseConversationJobDayBatch(ctx, p.admin, resumed, p.device, day, 2)
	if err != nil || pass.Facts != 0 || !pass.SourceExhausted {
		t.Fatal("empty retry did not checkpoint", pass, err)
	}
	var facts, refs, passes, audits int64
	var phase string
	if err = p.admin.QueryRow(ctx, `SELECT fact_count,reference_count,pass_count,phase,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.batch')
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&facts, &refs, &passes, &phase, &audits); err != nil || facts != 3 || refs != 0 || passes != 3 || phase != "shadow" || audits != 2 {
		t.Fatal("job lost progress, audited a rolled-back batch or claimed identity completion", facts, refs, passes, phase, audits, err)
	}
	assertConversationErasureSource(t, p, day, 0, 3)
}

func TestConversationErasureJobsExpiredLeaseRollsBackSourceAndAllowsRecovery(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 1)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.conversation_erasure_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, _, err = eraseConversationJobDayBatch(ctx, p.admin, job, p.device, day, 1); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("expired worker committed deletion", err)
	}
	assertConversationErasureSource(t, p, day, 1, 0)
	resumed, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed || resumed.Lease == job.Lease {
		t.Fatal("expired job was not recoverable", claimed, err)
	}
	pass, _, err := eraseConversationJobDayBatch(ctx, p.admin, resumed, p.device, day, 1)
	if err != nil || pass.Facts != 1 {
		t.Fatal(pass, err)
	}
	assertConversationErasureSource(t, p, day, 0, 1)
}

func TestConversationErasureJobsDenyUnpinnedEnqueueAndRestrictedCredentials(t *testing.T) {
	p, projector := newConversationErasureJobFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = enqueueConversationErasureJob(ctx, tx, p.org, p.subject); err == nil {
		t.Fatal("unpinned enqueue mutated a job")
	}
	rollbackReadmodelWork(tx)
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if _, _, err = claimConversationErasureJob(ctx, pool, p.org, p.subject); err == nil {
			t.Fatal("restricted credentials claimed erasure")
		}
	}
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT(subject_id) ON public.conversation_erasure_jobs TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationErasureJobs(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("migration accepted a leaked identity column")
	}
	rollbackReadmodelWork(tx)
}

func TestConversationErasureJobsValidateBeforeOpeningDatabase(t *testing.T) {
	ctx := context.Background()
	id := "d7890000-0000-4000-8000-000000000001"
	for _, bad := range []string{"", "<img src=x>", id + "'", "image/png;base64,AA=="} {
		if _, _, err := claimConversationErasureJob(ctx, nil, bad, id); err == nil {
			t.Fatal("invalid organization reached database")
		}
		if _, _, err := claimConversationErasureJob(ctx, nil, id, bad); err == nil {
			t.Fatal("invalid subject reached database")
		}
	}
	if _, _, err := eraseConversationJobDayBatch(ctx, nil, conversationErasureJob{}, id, time.Now(), 1); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("invalid job reached database", err)
	}
	if err := releaseConversationErasureJob(ctx, nil, conversationErasureJob{}); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("invalid release reached database", err)
	}
}

func TestConversationErasureJobsEnumerateOneDeviceDayIncludingZeroAndPreserveNextDay(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	zero := *p
	zero.device = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,$3,'Synthetic erasure zero device','test','test','approved')`, p.org, zero.device, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 2)
	seedConversationErasureSource(t, &zero, day.Add(8*time.Hour), 2)
	seedConversationErasureJobSource(t, p, day.Add(32*time.Hour), 2, 100)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	for n := 0; n < 4; n++ {
		var pass conversationErasurePass
		pass, job, err = eraseConversationJobNextDeviceDayBatch(ctx, p.admin, job, day, 1)
		if err != nil || pass.Facts != 1 || pass.References != 0 || pass.Waiting || pass.SourceExhausted != (n == 3) {
			t.Fatal("day enumerator skipped another device or exceeded its batch", n, pass, err)
		}
	}
	assertConversationErasureSource(t, p, day, 0, 2)
	assertConversationErasureSource(t, &zero, day, 0, 2)
	assertConversationErasureSource(t, p, day.Add(24*time.Hour), 2, 2)
	pass, next, err := eraseConversationJobNextDeviceDayBatch(ctx, p.admin, job, day, 1)
	if err != nil || pass.Facts != 0 || !pass.SourceExhausted || next.Revision != job.Revision+1 {
		t.Fatal("empty day did not atomically checkpoint exhaustion", pass, err)
	}
	if _, _, err = eraseConversationJobNextDeviceDayBatch(ctx, p.admin, job, day, 1); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("empty-day checkpoint accepted stale progress", err)
	}
	var facts, passes int
	if err = p.admin.QueryRow(ctx, `SELECT fact_count,pass_count FROM public.conversation_erasure_jobs WHERE organization_id=$1`, p.org).Scan(&facts, &passes); err != nil || facts != 4 || passes != 5 {
		t.Fatal("enumerator checkpoint accounting changed", facts, passes, err)
	}
}

func TestConversationErasureJobsControllerResumesActualRemainingDaysWithoutClaimingIdentityCompletion(t *testing.T) {
	p, _ := newConversationErasureJobFixture(t)
	ctx := context.Background()
	var baseline int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject).Scan(&baseline); err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -60)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 2)
	seedConversationErasureJobSource(t, p, day.AddDate(0, 0, 59).Add(8*time.Hour), 2, 100)
	enqueueFixtureConversationErasure(t, p)
	for n := 0; n < baseline+4; n++ {
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Facts != 1 {
			t.Fatal("controller omitted a physically retained day or held its prior lease", n, pass, err)
		}
	}
	pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
	if err != nil || pass.Facts != 0 || !pass.SourceExhausted {
		t.Fatal("controller failed to observe source exhaustion", pass, err)
	}
	var phase string
	var facts, passes int
	if err = p.admin.QueryRow(ctx, `SELECT phase,fact_count,pass_count FROM public.conversation_erasure_jobs WHERE organization_id=$1`, p.org).Scan(&phase, &facts, &passes); err != nil || phase != "shadow" || facts != baseline+4 || passes != baseline+4 {
		t.Fatal("source-only worker asserted full identity erasure", phase, facts, passes, err)
	}
	assertConversationErasureSource(t, p, day, 0, 4)
	assertConversationErasureSource(t, p, day.AddDate(0, 0, 59), 0, 4)
}
