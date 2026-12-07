package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalTestID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func historicalTestQuery(created time.Time) historicalQuery {
	return historicalQuery{Version: 1, Family: "events", From: created.Add(-30 * 24 * time.Hour), Until: created}
}

func newHistoricalJobFixture(t *testing.T) (*observabilityFixture, *historicalJobStore, historicalJobLimits) {
	t.Helper()
	f := newObservabilityFixture(t)
	cfg := f.admin.Config()
	cfg.MaxConns = 4
	cfg.MinConns = 0
	cfg.MinIdleConns = 0
	installDatabaseDurabilityGuard(cfg.ConnConfig)
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	limits := historicalJobLimits{Jobs: 4, OrganizationJobs: 3, ActorJobs: 2, Bytes: 8 << 20, OrganizationBytes: 6 << 20, ActorBytes: 4 << 20}
	store, err := initializeHistoricalJobs(context.Background(), pool, limits)
	if err != nil {
		t.Fatal("private history initialization failed", err)
	}
	if _, err = initializeHistoricalJobs(context.Background(), pool, limits); err != nil {
		t.Fatal("private history initialization did not resume", err)
	}
	return f, store, limits
}

func historicalTestRequest(t *testing.T, f *observabilityFixture, id int) (historicalArtifactContext, time.Time, []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	scope := historicalArtifactContext{Version: 1, Organization: f.org, Actor: f.user, Job: historicalTestID(id), KeyID: strings.Repeat("2", 32), Authority: strings.Repeat("3", 64), Purpose: "request", ExpiresMicros: now.Add(24 * time.Hour).UnixMicro()}
	payload, err := json.Marshal(historicalTestQuery(now))
	if err != nil {
		t.Fatal(err)
	}
	request, err := sealHistoricalArtifact(now, bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	return scope, now, request
}

func historicalBudget(t *testing.T, s *historicalJobStore, org string) (int, int64) {
	t.Helper()
	tx, err := s.begin(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var jobs int
	var size int64
	if err = tx.QueryRow(context.Background(), `SELECT reserved_jobs,reserved_bytes FROM public.historical_budget WHERE singleton`).Scan(&jobs, &size); err != nil {
		t.Fatal(err)
	}
	return jobs, size
}

func TestHistoricalJobsWarnedCommitDoesNotAcknowledgeWorkerMutation(t *testing.T) {
	f, store, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 1975)
	if err := store.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	tx, err := store.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+1 WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("fixture did not change its job under the owner", changed.RowsAffected(), err)
	}
	if _, err = tx.Exec(ctx, `DO $f$ BEGIN RAISE WARNING 'synthetic-private-history-notice'; END $f$`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); !errors.Is(err, errDatabaseCommitUncertain) || strings.Contains(err.Error(), "synthetic-private-history-notice") {
		t.Fatal("owner transaction acknowledged an uncertain write or disclosed notice text", err)
	}
	_, _, _, used, _, state := historicalProgressState(t, store, historicalJob{Scope: scope})
	if used != int64(len(request)) || state != "queued" {
		t.Fatal("warned worker transaction did not roll back", used, state)
	}
}

func TestHistoricalJobsDurableRetryTenantIsolationAndRuntimeDenial(t *testing.T) {
	f, s, limits := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 1)
	for range 2 {
		if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
			t.Fatal(err)
		}
	}
	if count, size := historicalBudget(t, s, f.org); count != 1 || size != 1<<20 {
		t.Fatal("retry consumed quota twice", count, size)
	}
	changed := bytes.Clone(request)
	changed[0] ^= 1
	if err := s.create(ctx, scope, created, changed, 1<<20, historicalTestQuery(created)); err == nil {
		t.Fatal("immutable request was replaced")
	}
	changedScope := scope
	changedScope.Actor = historicalTestID(9)
	if err := s.create(ctx, changedScope, created, request, 1<<20, historicalTestQuery(created)); err == nil {
		t.Fatal("job ownership was replaced")
	}
	changedQuery := historicalTestQuery(created)
	changedQuery.Family = "audit"
	if err := s.create(ctx, scope, created, request, 1<<20, changedQuery); err == nil {
		t.Fatal("authorization metadata was replaced")
	}
	for _, statement := range []string{`SELECT request_cipher FROM public.historical_jobs`, `SELECT * FROM public.historical_pages`, `SELECT * FROM public.historical_budget`, `SELECT * FROM public.historical_tenants`, `TRUNCATE public.historical_jobs CASCADE`} {
		if _, err := f.a.db.Exec(ctx, statement); err == nil {
			t.Fatal("runtime obtained private historical authority", statement)
		}
	}
	for _, org := range []string{"", historicalTestID(77)} {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			t.Fatal(err)
		}
		var count int
		err = tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_jobs`).Scan(&count)
		rollbackReadmodelWork(tx)
		if err != nil || count != 0 {
			t.Fatal("owner RLS leaked a foreign or unscoped job", count, err)
		}
	}
	limits.ActorJobs++
	if _, err := initializeHistoricalJobs(ctx, s.pool, limits); err == nil {
		t.Fatal("restart silently changed durable quota")
	}
	if count, size := historicalBudget(t, s, f.org); count != 1 || size != 1<<20 {
		t.Fatal("failed restart changed reservations", count, size)
	}
}

func TestHistoricalJobsConcurrentAdmissionCannotExceedActorQuota(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	type input struct {
		scope   historicalArtifactContext
		created time.Time
		request []byte
	}
	inputs := make([]input, 8)
	for i := range inputs {
		inputs[i].scope, inputs[i].created, inputs[i].request = historicalTestRequest(t, f, 10+i)
	}
	var group sync.WaitGroup
	results := make(chan error, 8)
	for _, in := range inputs {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- s.create(ctx, in.scope, in.created, in.request, 1<<20, historicalTestQuery(in.created))
		}()
	}
	group.Wait()
	close(results)
	accepted, refused := 0, 0
	for err := range results {
		if err == nil {
			accepted++
		} else if errors.Is(err, errHistoricalJobQuota) {
			refused++
		} else {
			t.Fatal("unexpected admission failure", err)
		}
	}
	if accepted != 2 || refused != 6 {
		t.Fatal("concurrent actor quota did not serialize", accepted, refused)
	}
	if count, size := historicalBudget(t, s, f.org); count != 2 || size != 2<<20 {
		t.Fatal("durable budget differs from accepted jobs", count, size)
	}
}

func TestHistoricalJobsLeaseTakeoverRejectsStaleWorkersAndResumesCiphertext(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 30)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(31)
	job, err := s.claim(ctx, f.org, lease)
	if err != nil || job.Scope != scope || job.Attempts != 1 || !bytes.Equal(job.Request, request) {
		t.Fatal("claim changed durable request", job.Attempts, err)
	}
	if _, err = s.claim(ctx, f.org, historicalTestID(32)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("second worker claimed an active job", err)
	}
	if err = s.renew(ctx, f.org, scope.Job, lease); err != nil {
		t.Fatal("active lease renewal failed", err)
	}
	resultScope := scope
	resultScope.Purpose = "result"
	result := bytes.Repeat([]byte{44}, 70)
	cursor := bytes.Repeat([]byte{45}, 40)
	if err = s.appendPage(ctx, resultScope, lease, result, cursor, false); err != nil {
		t.Fatal(err)
	}
	if err = s.appendPage(ctx, resultScope, lease, result, cursor, false); err != nil {
		t.Fatal("lost response retry was not idempotent", err)
	}
	tx, err := s.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.renew(ctx, f.org, scope.Job, lease); err == nil {
		t.Fatal("expired worker renewed its old lease")
	}
	newLease := historicalTestID(33)
	resumed, err := s.claim(ctx, f.org, newLease)
	if err != nil || resumed.Pages != 1 || resumed.Attempts != 2 || !bytes.Equal(resumed.Cursor, cursor) {
		t.Fatal("takeover lost its exact durable cursor", err)
	}
	resultScope.Index = 1
	if err = s.appendPage(ctx, resultScope, lease, result, nil, true); err == nil {
		t.Fatal("stale worker published after takeover")
	}
	if err = s.appendPage(ctx, resultScope, newLease, result, nil, true); err != nil {
		t.Fatal("new lease could not complete", err)
	}
	if err = s.appendPage(ctx, resultScope, newLease, result, nil, true); err != nil {
		t.Fatal("lost completion acknowledgement was not retryable", err)
	}
	result[0] ^= 1
	if err = s.appendPage(ctx, resultScope, newLease, result, nil, true); err == nil {
		t.Fatal("completed result was rewritten")
	}
	if _, err = s.claim(ctx, f.org, historicalTestID(34)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("complete job was claimed", err)
	}
}

func TestHistoricalJobsBoundedCancellationRetainsQuotaUntilFinalDeletion(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 40)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(41)
	if _, err := s.claim(ctx, f.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	for i := range 33 {
		scope.Index = uint32(i)
		if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{46}, 40), bytes.Repeat([]byte{47}, 40), false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.cleanup(ctx, f.org, scope.Job, historicalTestID(99), true); err == nil {
		t.Fatal("foreign actor cancelled a job")
	}
	if _, err := s.cleanup(ctx, f.org, scope.Job, f.user, false); err == nil {
		t.Fatal("unexpired active job was collected")
	}
	done, err := s.cleanup(ctx, f.org, scope.Job, f.user, true)
	if err != nil || done {
		t.Fatal("cleanup exceeded its32-page batch", done, err)
	}
	if count, size := historicalBudget(t, s, f.org); count != 1 || size != 1<<20 {
		t.Fatal("partial cleanup released reservation", count, size)
	}
	tx, err := s.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	var pages int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job).Scan(&pages)
	rollbackReadmodelWork(tx)
	if err != nil || pages != 1 {
		t.Fatal("cleanup batch did not delete exactly32 pages", pages, err)
	}
	scope.Index = 33
	if err = s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{46}, 40), nil, true); err == nil {
		t.Fatal("cancelled worker published")
	}
	done, err = s.cleanup(ctx, f.org, scope.Job, f.user, false)
	if err != nil || !done {
		t.Fatal("cleanup did not finish", done, err)
	}
	if count, size := historicalBudget(t, s, f.org); count != 0 || size != 0 {
		t.Fatal("final cleanup leaked quota", count, size)
	}
}

func TestHistoricalJobsRejectSchemaWeakeningAndMissingBudgetWithoutRepair(t *testing.T) {
	f, s, limits := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 50)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE public.historical_jobs NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.claim(ctx, f.org, historicalTestID(51)); err == nil {
		t.Fatal("worker ignored weakened RLS")
	}
	if _, err := initializeHistoricalJobs(ctx, s.pool, limits); err == nil {
		t.Fatal("restart silently repaired weakened RLS")
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE public.historical_jobs FORCE ROW LEVEL SECURITY; DROP INDEX public.historical_jobs_actor`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.claim(ctx, f.org, historicalTestID(51)); err == nil {
		t.Fatal("worker ignored missing quota index")
	}
	if _, err := f.admin.Exec(ctx, `CREATE INDEX historical_jobs_actor ON public.historical_jobs(organization_id,actor_id,job_id) INCLUDE(reserved_bytes); DELETE FROM public.historical_budget`); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeHistoricalJobs(ctx, s.pool, limits); err == nil {
		t.Fatal("restart recreated a zero budget over existing jobs")
	}
}

func TestHistoricalJobsQuotaAndPageLimitsLeaveNoPartialResult(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 60)
	if err := s.create(ctx, scope, created, request, int64(len(request)+40), historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	lease := historicalTestID(61)
	if _, err := s.claim(ctx, f.org, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{49}, 41), nil, true); !errors.Is(err, errHistoricalJobQuota) {
		t.Fatal("result exceeded reserved bytes", err)
	}
	badScope := scope
	badScope.Authority = strings.Repeat("9", 64)
	if err := s.appendPage(ctx, badScope, lease, bytes.Repeat([]byte{49}, 40), nil, true); err == nil {
		t.Fatal("result changed authority")
	}
	if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{49}, 1048605), nil, true); err == nil {
		t.Fatal("oversized result was accepted")
	}
	if err := s.appendPage(ctx, scope, lease, bytes.Repeat([]byte{49}, 40), nil, true); err != nil {
		t.Fatal("failed writes left partial bytes or page", err)
	}
	if done, err := s.cleanup(ctx, f.org, scope.Job, f.user, true); err != nil || !done {
		t.Fatal("completed job cleanup failed", done, err)
	}
}

func TestHistoricalJobsCompletedPageRequiresExactContextAndExpiryCollectsOrphans(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 70)
	// This directory entry deliberately has no organizations row. Its TTL must
	// remain discoverable after an application organization has been removed.
	scope.Organization = historicalTestID(71)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	orgs, err := s.maintenanceTenants(ctx, "")
	if err != nil || len(orgs) != 1 || orgs[0] != scope.Organization {
		t.Fatal("orphaned job was not discoverable", orgs, err)
	}
	if next, err := s.maintenanceTenants(ctx, scope.Organization); err != nil || len(next) != 0 {
		t.Fatal("directory cursor repeated a tenant", next, err)
	}
	lease := historicalTestID(72)
	if _, err = s.claim(ctx, scope.Organization, lease); err != nil {
		t.Fatal(err)
	}
	scope.Purpose = "result"
	result, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, []byte(`{"rows":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.readPage(ctx, scope); err == nil {
		t.Fatal("partial job exposed a result")
	}
	if err = s.appendPage(ctx, scope, lease, result, nil, true); err != nil {
		t.Fatal(err)
	}
	got, err := s.readPage(ctx, scope)
	if err != nil || !bytes.Equal(got, result) {
		t.Fatal("completed page did not retain exact ciphertext", err)
	}
	plaintext, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, got)
	if err != nil || string(plaintext) != `{"rows":[]}` {
		t.Fatal("completed page did not authenticate", err)
	}
	clear(plaintext)
	for dimension := range 7 {
		bad := scope
		switch dimension {
		case 0:
			bad.Organization = historicalTestID(73)
		case 1:
			bad.Actor = historicalTestID(73)
		case 2:
			bad.Job = historicalTestID(73)
		case 3:
			bad.KeyID = strings.Repeat("9", 32)
		case 4:
			bad.Authority = strings.Repeat("9", 64)
		case 5:
			bad.ExpiresMicros--
		case 6:
			bad.Index = 1
		}
		if got, err = s.readPage(ctx, bad); err == nil || got != nil {
			t.Fatal("page lookup accepted another context", dimension, err)
		}
	}
	if candidates, err := s.cleanupCandidates(ctx, scope.Organization); err != nil || len(candidates) != 0 {
		t.Fatal("completed unexpired job became collectible", candidates, err)
	}
	tx, err := s.begin(ctx, scope.Organization)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET created_at=created_at-interval '25 hours',expires_at=expires_at-interval '25 hours',query_from=query_from-interval '25 hours',query_until=query_until-interval '25 hours' WHERE organization_id=$1 AND job_id=$2`, scope.Organization, scope.Job); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err = s.readPage(ctx, scope); err == nil || got != nil {
		t.Fatal("database expiry was ignored", err)
	}
	candidates, err := s.cleanupCandidates(ctx, scope.Organization)
	if err != nil || len(candidates) != 1 || candidates[0].Job != scope.Job || candidates[0].Actor != f.user {
		t.Fatal("expired orphan was not scheduled", candidates, err)
	}
	if done, err := s.cleanup(ctx, scope.Organization, scope.Job, f.user, false); err != nil || !done {
		t.Fatal("expired orphan collection failed", done, err)
	}
	if orgs, err = s.maintenanceTenants(ctx, ""); err != nil || len(orgs) != 0 {
		t.Fatal("empty orphan directory entry leaked", orgs, err)
	}
	if count, size := historicalBudget(t, s, f.org); count != 0 || size != 0 {
		t.Fatal("orphan cleanup leaked quota", count, size)
	}
}

func TestHistoricalJobsOrganizationAndGlobalQuotasAreIndependent(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	for i := range 5 {
		scope, created, request := historicalTestRequest(t, f, 80+i)
		switch i {
		case 2:
			scope.Actor = historicalTestID(90)
		case 3:
			scope.Actor = historicalTestID(91)
		case 4:
			scope.Organization = historicalTestID(92)
		}
		err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created))
		if i == 3 {
			if !errors.Is(err, errHistoricalJobQuota) {
				t.Fatal("organization job quota was exceeded", err)
			}
		} else if err != nil {
			t.Fatal("independent tenant/actor quota rejected valid admission", i, err)
		}
	}
	scope, created, request := historicalTestRequest(t, f, 95)
	scope.Organization = historicalTestID(96)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); !errors.Is(err, errHistoricalJobQuota) {
		t.Fatal("global job quota was exceeded", err)
	}
	if count, size := historicalBudget(t, s, f.org); count != 4 || size != 4<<20 {
		t.Fatal("global budget did not count all tenants", count, size)
	}
}
