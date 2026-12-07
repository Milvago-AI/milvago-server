package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalCoverageFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalCoverage(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.certify_conversation_global_coverage(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func completeGlobalCalendarFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,enumeration,completed)
 SELECT $1,'conversation_global_v3',(d.day AT TIME ZONE 'UTC')::date,'device_hours_routes_v1',true
 FROM public.conversation_global_source_bounds($1) b
 CROSS JOIN LATERAL generate_series(b.covered_from,b.covered_to-interval '24 hours',interval '24 hours') d(day)
 ON CONFLICT(organization_id,model,day) DO UPDATE SET enumeration=excluded.enumeration,completed=true`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalCoverageRequiresV3CalendarAndInitialPublicationFence(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-coverage-first", "")
	ready, err := certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || ready {
		t.Fatal("empty v3 calendar was certified", ready, err)
	}
	completeGlobalCalendarFixture(t, p)
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_backfills SET enumeration='device_hours_v3' WHERE organization_id=$1 AND model='conversation_global_v3' AND day=$2`, p.org, day); err != nil {
		t.Fatal(err)
	}
	ready, err = certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || ready {
		t.Fatal("old v3 enumeration certified routing state", ready, err)
	}
	completeGlobalCalendarFixture(t, p)
	ready, err = certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || ready {
		t.Fatal("initial marker was certified before global publication", ready, err)
	}
	var before, after time.Time
	if err = p.admin.QueryRow(ctx, `SELECT barrier_at FROM public.readmodel_conversation_global_bootstrap WHERE organization_id=$1`, p.org).Scan(&before); err != nil {
		t.Fatal("false certification did not commit its persistent fence", err)
	}
	seedConversationWorkerSource(t, p, at.Add(2*time.Minute), 2, "synthetic-coverage-first", "")
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	// A new hour after the fixed fence remains dirty. A gap in ingestion is not
	// required for certification; its reader must still overlay that dirty hour.
	seedConversationWorkerSource(t, p, at.Add(time.Hour+time.Minute), 3, "synthetic-coverage-later", "")
	ready, err = certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || !ready {
		t.Fatal("continuous newer ingestion prevented initial certification", ready, err)
	}
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT barrier_at,(SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1) FROM public.readmodel_conversation_global_bootstrap WHERE organization_id=$1`, p.org).Scan(&after, &pending); err != nil || !before.Equal(after) || pending != 1 {
		t.Fatal("poll moved its publication fence or discarded newer dirty work", before, after, pending, err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 {
		t.Fatal(pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalCoverageEnumeratesFutureOwnerOverflowAndPreservesGraceFloor(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	oldDay := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097)
	futureDay := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 20)
	seedConversationWorkerSource(t, p, oldDay.Add(8*time.Hour+time.Minute), 1, "synthetic-calendar-link", "")
	seedConversationWorkerSource(t, p, futureDay.Add(8*time.Hour+time.Minute), 2, "synthetic-calendar-link", "synthetic-future-conversation")
	day, err := nextConversationGlobalBackfillDay(ctx, pool, p.org)
	if err != nil || !day.Equal(futureDay) {
		t.Fatal("selector hid future retained overflow from normalization", day, err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, futureDay, 64)
	if err != nil || !pass.Completed {
		t.Fatal("future physical source was restricted by wire admission bounds", pass, err)
	}
	pass, err = conversationGlobalBackfillBatch(ctx, pool, p.org, oldDay, 64)
	if err != nil || !pass.Completed {
		t.Fatal("old physical source was not enumerated", pass, err)
	}
	completeGlobalCalendarFixture(t, p)
	ready, err := certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || ready {
		t.Fatal("calendar completion hid unpublished old/future facts", ready, err)
	}
	for n := 0; n < 2; n++ {
		published, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
		if err != nil || published.Published != 1 {
			t.Fatal("date-bounded worker lost old/future overflow publication", n, published, err)
		}
	}
	ready, err = certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || !ready {
		t.Fatal(ready, err)
	}
	var from, to time.Time
	if err = p.admin.QueryRow(ctx, `SELECT covered_from,covered_to FROM public.readmodel_conversation_global_coverage WHERE organization_id=$1`, p.org).Scan(&from, &to); err != nil || !from.Equal(oldDay) || !to.Equal(futureDay.Add(24*time.Hour)) {
		t.Fatal("coverage slid past grace data or omitted future normalization", from, to, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalCoverageBarrierLookupDoesNotWalkFreshQueue(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	completeGlobalCalendarFixture(t, p)
	ready, err := certifyConversationGlobalCoverage(ctx, pool, p.org)
	if err != nil || !ready {
		t.Fatal(ready, err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,queued_at,dirty_models)
 SELECT $1,$2,true,'shadow',date_trunc('hour',statement_timestamp(),'UTC')+(1000+n)*interval '1 hour',b.barrier_at+interval '1 second',2
 FROM public.readmodel_conversation_global_bootstrap b CROSS JOIN generate_series(1,20000) n WHERE b.organization_id=$1`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	reads := func() int64 {
		t.Helper()
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_work%'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := reads()
	start := time.Now()
	if err = tx.QueryRow(ctx, `SELECT public.certify_conversation_global_coverage($1)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("fresh queue blocked a completed initial fence", ready, err)
	}
	work := reads() - before
	if work > 128 {
		t.Fatal("certification walked newer dirty queue rows", work)
	}
	t.Logf("global_certification_newer_markers=20000 read_tuples=%d elapsed=%s logical_queue_not_fleet_capacity=true", work, time.Since(start))
}

func TestConversationGlobalCoverageRefusesMissingScopeAndExcessPrivileges(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT public.certify_conversation_global_coverage($1)`, p.org)
		rollbackReadmodelWork(tx)
		code := "42501"
		if principal == pool {
			code = "55000"
		}
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("coverage accepted missing authority", code, err)
		}
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.certify_conversation_global_coverage(uuid) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalCoverage(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("coverage initializer certified unexpected execution authority")
	}
}
