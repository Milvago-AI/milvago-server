package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalExecutionRetainsOneLeaseAcrossBatchesAndDoesNotClaimOtherFamilies(t *testing.T) {
	p, store, query := historicalAuditFixture(t)
	ctx := context.Background()
	historicalAuditWorkerSeed(t, p, query, 257)
	other, created, cipher := historicalTestRequest(t, p.observabilityFixture, 701)
	if err := store.create(ctx, other, created, cipher, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	scope, _ := historicalAuditPrepare(t, p, query)
	worker := &historicalExecutor{store: store, keys: historicalAuditWorkerRing(t), role: p.a.config.RuntimeRole}
	after := ""
	for iteration := 0; iteration < 12; iteration++ {
		next, worked, err := worker.pass(ctx, after)
		if err != nil || !worked {
			t.Fatal("worker stalled between bounded source batches", iteration, worked, err)
		}
		after = next
		var state string
		var attempts, pages int
		if err := p.admin.QueryRow(ctx, `SELECT state,attempts,page_count FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job).Scan(&state, &attempts, &pages); err != nil {
			t.Fatal(err)
		}
		if attempts != 1 {
			t.Fatal("a resumed batch reclaimed instead of retaining its live lease", attempts)
		}
		if state == "complete" {
			if pages != 3 || len(worker.active) != 0 {
				t.Fatal("complete execution lost pages or retained its scheduling cache", pages, len(worker.active))
			}
			break
		}
		cached := worker.active[p.org]
		if len(cached.Request) != 0 || len(cached.Cursor) != 0 || cached.Scope.Job != scope.Job {
			t.Fatal("scheduler retained payloads or replaced its accepted job")
		}
		if iteration == 11 {
			t.Fatal("worker did not complete its finite source")
		}
	}
	var state string
	var attempts int
	if err := p.admin.QueryRow(ctx, `SELECT state,attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, other.Job).Scan(&state, &attempts); err != nil || state != "queued" || attempts != 0 {
		t.Fatal("Audit-only executor consumed an unsupported family's job", state, attempts, err)
	}
}

func TestHistoricalExecutionOnlyClaimsEnabledMetadataCapabilities(t *testing.T) {
	for index, capability := range []historicalQuerySummary{{Family: "dlp", Identity: true}, {Family: "health"}} {
		t.Run([]string{"identity", "health"}[index], func(t *testing.T) {
			f, store, _ := newHistoricalJobFixture(t)
			ctx := context.Background()
			var ignored []historicalArtifactContext
			{
				scope, created, cipher := historicalTestRequest(t, f, 890+index)
				query := historicalTestQuery(created)
				query.Family, query.Content, query.Identity = capability.Family, capability.Content, capability.Identity
				if err := store.create(ctx, scope, created, cipher, 1<<20, query); err != nil {
					t.Fatal(err)
				}
				ignored = append(ignored, scope)
			}
			scope, created, cipher := historicalTestRequest(t, f, 895)
			if err := store.create(ctx, scope, created, cipher, 1<<20, historicalTestQuery(created)); err != nil {
				t.Fatal(err)
			}
			if _, err := store.claimForExecution(ctx, f.org, historicalTestID(896), historicalFamilies{}); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("default worker claimed an event capability", err)
			}
			claimed, err := store.claimForExecution(ctx, f.org, historicalTestID(897), historicalFamilies{events: true})
			if err != nil || claimed.Scope.Job != scope.Job || claimed.Query.Content || claimed.Query.Identity {
				t.Fatal("metadata worker claimed unsupported disclosure", claimed.Query, err)
			}
			if _, err = store.claimForExecution(ctx, f.org, historicalTestID(898), historicalFamilies{events: true}); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("unsupported jobs entered the metadata execution queue", err)
			}
			tx, err := store.begin(ctx, f.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			for _, scope := range ignored {
				var state string
				var attempts int
				if err = tx.QueryRow(ctx, `SELECT state,attempts FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, f.org, scope.Job).Scan(&state, &attempts); err != nil || state != "queued" || attempts != 0 {
					t.Fatal("unsupported job was consumed or retried", state, attempts, err)
				}
			}
		})
	}
}

func TestHistoricalExecutionTerminalArtifactFailureAuditsOnceAndKeepsQuotaUntilGC(t *testing.T) {
	p, store, query := historicalAuditFixture(t)
	ctx := context.Background()
	scope, _ := historicalAuditPrepare(t, p, query)
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET request_cipher=set_byte(request_cipher,0,get_byte(request_cipher,0)#1) WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job); err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: historicalAuditWorkerRing(t), role: p.a.config.RuntimeRole}
	if _, worked, err := worker.pass(ctx, ""); !errors.Is(err, errHistoricalArtifactEvidence) || !worked {
		t.Fatal("invalid artifact did not produce an explicit terminal transition", worked, err)
	}
	var state string
	var audits int
	if err := p.admin.QueryRow(ctx, `SELECT state,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='history.failed' AND target=$2::text)
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2::uuid`, p.org, scope.Job).Scan(&state, &audits); err != nil || state != "failed" || audits != 1 {
		t.Fatal("terminal failure lost atomic state or audit", state, audits, err)
	}
	if _, worked, err := worker.pass(ctx, ""); err != nil || worked {
		t.Fatal("failed job was claimed and audited again", worked, err)
	}
	if count, bytes := historicalBudget(t, store, p.org); count != 1 || bytes != 1<<20 {
		t.Fatal("failure returned storage before physical cleanup", count, bytes)
	}
	if done, err := store.cleanup(ctx, p.org, scope.Job, scope.Actor, false); err != nil || !done {
		t.Fatal("failed artifact could not complete bounded GC", err)
	}
	if count, bytes := historicalBudget(t, store, p.org); count != 0 || bytes != 0 {
		t.Fatal("failure GC did not release its exact reservation", count, bytes)
	}
}

func TestHistoricalExecutionFailureAuditRollsBackAndOldLeaseCannotFailReplacement(t *testing.T) {
	p, store, query := historicalAuditFixture(t)
	ctx := context.Background()
	historicalAuditPrepare(t, p, query)
	job, err := store.claimFamily(ctx, p.org, historicalTestID(711), "audit")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS reject_execution_fixture_audit ON public.audit; DROP FUNCTION IF EXISTS public.reject_execution_fixture_audit()`)
	})
	if _, err = p.admin.Exec(ctx, `CREATE FUNCTION public.reject_execution_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='history.failed' THEN RAISE EXCEPTION 'synthetic worker failure audit'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_execution_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_execution_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	if failed, err := store.failClaim(ctx, job); err == nil || failed {
		t.Fatal("failed mandatory audit acknowledged a terminal transition", failed, err)
	}
	var state string
	if err = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&state); err != nil || state != "running" {
		t.Fatal("failure audit rollback changed the accepted job", state, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER reject_execution_fixture_audit ON public.audit; DROP FUNCTION public.reject_execution_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	replacement, err := store.claimFamily(ctx, p.org, historicalTestID(712), "audit")
	if err != nil {
		t.Fatal(err)
	}
	if failed, err := store.failClaim(ctx, job); err != nil || failed {
		t.Fatal("replaced lease failed its successor", failed, err)
	}
	if failed, err := store.failClaim(ctx, replacement); err != nil || !failed {
		t.Fatal("current lease could not make its atomic terminal transition", failed, err)
	}
}

func TestHistoricalExecutionUntrustedSourceCannotDriveFailureAudit(t *testing.T) {
	p, store, query := historicalAuditFixture(t)
	ctx := context.Background()
	scope, _ := historicalAuditPrepare(t, p, query)
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.register_audit_fact() SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: historicalAuditWorkerRing(t), role: p.a.config.RuntimeRole}
	if _, worked, err := worker.pass(ctx, ""); err == nil || worked {
		t.Fatal("weakened source advanced or failed a job through an unchecked audit producer", worked, err)
	}
	var state, lease string
	var leaseUntil time.Time
	var attempts, pages, failures int
	if err := p.admin.QueryRow(ctx, `SELECT state,lease_id::text,lease_until,attempts,page_count,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='history.failed')
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job).Scan(&state, &lease, &leaseUntil, &attempts, &pages, &failures); err != nil || state != "running" || attempts != 1 || pages != 0 || failures != 0 {
		t.Fatal("unchecked source changed failure custody", state, attempts, pages, failures, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.register_audit_fact() SET search_path=pg_catalog`); err != nil {
		t.Fatal(err)
	}
	// A source repair permits the current lease to resume; this test's empty
	// range must complete without fabricating a result page.
	worker.active[p.org] = historicalJob{Scope: scope, Lease: lease, LeaseUntil: leaseUntil, Query: historicalQuerySummary{Family: query.Family}}
	for range 4 {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("repaired source did not resume its current valid lease", worked, err)
		}
		if err := p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
	}
	if err := p.admin.QueryRow(ctx, `SELECT state,page_count FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job).Scan(&state, &pages); err != nil || state != "complete" || pages != 0 {
		t.Fatal("empty repaired source fabricated an output page", state, pages, err)
	}
}
