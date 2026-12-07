package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalDirtyFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	prepareConversationGlobalFixtureWorkIndex(t, p)
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalDirtyDays(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.conversation_global_dirty_days(uuid,uuid),public.conversation_global_dirty_hours(uuid,uuid); DROP INDEX IF EXISTS public.readmodel_work_conversation_device`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func prepareConversationGlobalFixtureWorkIndex(t *testing.T, p *projectionFixture) {
	t.Helper()
	for attempt := 0; attempt < 17; attempt++ {
		pass, err := prepareConversationGlobalWorkIndexBatch(context.Background(), p.admin)
		if err != nil || pass.Waiting || pass.Repaired {
			t.Fatal("dirty fixture index upgrade did not make progress", pass, err)
		}
		if pass.Ready {
			return
		}
	}
	t.Fatal("dirty fixture index upgrade exceeded sixteen leaves and readiness check")
}

func TestConversationGlobalDirtyDaysSeekCompleteDaysAndRejectOverbound(t *testing.T) {
	p, _ := newConversationGlobalDirtyFixture(t)
	ctx := context.Background()
	tx := beginConversationRawStateWork(t, p)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -31)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE;
 DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT $1,$2,true,'shadow',$3::timestamptz-(n+2400)*interval '1 hour',1 FROM generate_series(1,20000)n;
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT $1,$2,true,'shadow',$3::timestamptz+n*interval '1 hour',2 FROM generate_series(0,767)n`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	reads := func(source bool) int64 {
		t.Helper()
		pattern := "readmodel_work%"
		if source {
			pattern = "shadow_events%"
		}
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE $1`, pattern).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before, sourceBefore := reads(false), reads(true)
	started := time.Now()
	var days []time.Time
	if err := tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_days($1,$2)`, p.org, p.device).Scan(&days); err != nil || len(days) != 32 {
		t.Fatal("dirty enumeration did not preserve 32 complete days", len(days), err)
	}
	elapsed := time.Since(started)
	for n, found := range days {
		if !found.Equal(day.Add(time.Duration(n) * 24 * time.Hour)) {
			t.Fatal("dirty day is unordered or not a complete UTC day", n, found)
		}
	}
	if work := reads(false) - before; work > 256 {
		t.Fatal("dirty enumeration scanned unrelated models or all hourly markers", work)
	} else {
		t.Logf("dirty_days=32 queued_hours=768 unrelated_markers=20000 metadata_read_tuples=%d elapsed=%s", work, elapsed)
	}
	if reads(true) != sourceBefore {
		t.Fatal("dirty enumeration read source facts")
	}
	var hours []time.Time
	if err := tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_hours($1,$2)`, p.org, p.device).Scan(&hours); err != nil || len(hours) != 768 || !hours[0].Equal(day) || !hours[767].Equal(day.Add(767*time.Hour)) {
		t.Fatal("hourly replacement did not preserve the complete dirty-day input", len(hours), err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 VALUES($1,$2,true,'shadow',$3,2); SAVEPOINT overbound_dirty`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, day.Add(32*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	err := tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_days($1,$2)`, p.org, p.device).Scan(&days)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" {
		t.Fatal("33 dirty days were silently truncated or accepted", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT overbound_dirty; RELEASE SAVEPOINT overbound_dirty`); err != nil {
		t.Fatal(err)
	}
}

func TestConversationGlobalDirtyDaysUseTheCurrentRetirementSide(t *testing.T) {
	p, _ := newConversationGlobalDirtyFixture(t)
	ctx := context.Background()
	tx := beginConversationRawStateWork(t, p)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE;
 DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT $1,$2,true,'shadow',$3::timestamptz+n*interval '24 hours',2 FROM generate_series(0,32)n;
 INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,1,'preparing',$3);
 SAVEPOINT preparing_dirty`, pgx.QueryExecModeSimpleProtocol, p.org, p.device, day); err != nil {
		t.Fatal(err)
	}
	var days []time.Time
	err := tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_days($1,$2)`, p.org, p.device).Scan(&days)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "54000" {
		t.Fatal("preparing hid a still-retained dirty source day", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT preparing_dirty; RELEASE SAVEPOINT preparing_dirty;
 UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_days($1,$2)`, p.org, p.device).Scan(&days); err != nil || len(days) != 32 || !days[0].Equal(day.Add(24*time.Hour)) {
		t.Fatal("committed exclusion was subtracted twice or consumed the overlay budget", len(days), err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	prepareFixtureFactDay(t, p.admin, day)
	tx, err = tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	err = tx.QueryRow(ctx, `SELECT public.conversation_global_dirty_days($1,$2)`, p.org, p.device).Scan(&days)
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("committed dirty read accepted a source day that still exists", err)
	}
}

func TestConversationGlobalDirtyDaysRequireScopePinIsolationAndPrivateExecution(t *testing.T) {
	p, _ := newConversationGlobalDirtyFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	expect := func(query, code string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT dirty_guard`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, query, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("dirty reader accepted an invalid scope or snapshot", code, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT dirty_guard; RELEASE SAVEPOINT dirty_guard`); err != nil {
			t.Fatal(err)
		}
	}
	query := `SELECT public.conversation_global_dirty_days($1,$2)`
	expect(query, "55000", p.org, p.device)
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	expect(query, "42501", "4c410000-0000-4000-8000-000000000999", p.device)
	expect(query, "42501", p.org, "4c410000-0000-4000-8000-000000000999")
	if _, err = tx.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1;
 INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 VALUES($1,$2,true,'shadow','infinity'::timestamptz,2)`, pgx.QueryExecModeSimpleProtocol, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	expect(query, "55000", p.org, p.device)
	expect(`SET LOCAL ROLE milvago_runtime; SELECT public.conversation_global_dirty_days($1,$2)`, "42501", p.org, p.device)
	expect(`SET LOCAL ROLE milvago_projector; SELECT public.conversation_global_dirty_days($1,$2)`, "42501", p.org, p.device)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = p.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true); LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`, pgx.QueryExecModeSimpleProtocol, p.org); err != nil {
		t.Fatal(err)
	}
	expect(query, "55000", p.org, p.device)
}
