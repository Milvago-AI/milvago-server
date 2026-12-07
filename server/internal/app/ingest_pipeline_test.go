package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestIngestPipelineContractReadinessAndRepair(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	assertReady := func(expected bool) {
		t.Helper()
		var current, old bool
		if err := f.a.db.QueryRow(ctx, `SELECT public.ingest_pipeline_ready($1),public.ingest_pipeline_ready($2)`, runtimeSchemaVersion, runtimeSchemaVersion-1).Scan(&current, &old); err != nil || current != expected || old {
			t.Fatal("ingestion readiness accepted a different contract", current, old, expected, err)
		}
		w := httptest.NewRecorder()
		f.a.ready(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		status := http.StatusServiceUnavailable
		if expected {
			status = http.StatusOK
		}
		if w.Code != status {
			t.Fatal("HTTP readiness disagreed with ingestion storage", w.Code, status)
		}
		if !expected {
			if pool, err := OpenRuntimeDatabase(ctx, f.a.config); err == nil {
				pool.Close()
				t.Fatal("serving startup accepted an unsafe ingestion function")
			}
		}
	}
	repair := func() {
		t.Helper()
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err = initializeIngestPipeline(ctx, tx, pgx.Identifier{f.a.config.RuntimeRole}.Sanitize()); err != nil {
			t.Fatal("pipeline migration could not repair its contract", err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertReady(true)
	for _, mutation := range []string{
		`ALTER FUNCTION ` + ingestPipelineSignature + ` SECURITY DEFINER`,
		`ALTER FUNCTION ` + ingestPipelineSignature + ` STRICT`,
		`ALTER FUNCTION ` + ingestPipelineSignature + ` SET plan_cache_mode=force_custom_plan`,
		`ALTER FUNCTION ` + ingestPipelineSignature + ` SET search_path=public`,
		`ALTER FUNCTION ` + ingestPipelineSignature + ` RESET ALL`,
		`GRANT EXECUTE ON FUNCTION ` + ingestPipelineSignature + ` TO PUBLIC`,
		strings.Replace(ingestPipelineDDL, "missing ingestion identity or time", "synthetic modified body", 1),
		`DROP FUNCTION ` + ingestPipelineSignature,
		`ALTER FUNCTION ` + ingestPipelinePresenceSignature + ` SECURITY DEFINER`,
		`ALTER FUNCTION ` + ingestPipelinePresenceSignature + ` STRICT`,
		`ALTER FUNCTION ` + ingestPipelinePresenceSignature + ` SET plan_cache_mode=force_custom_plan`,
		`ALTER FUNCTION ` + ingestPipelinePresenceSignature + ` SET search_path=public`,
		`ALTER FUNCTION ` + ingestPipelinePresenceSignature + ` RESET ALL`,
		`GRANT EXECUTE ON FUNCTION ` + ingestPipelinePresenceSignature + ` TO PUBLIC`,
		strings.Replace(ingestPipelinePresenceDDL, "missing ingestion device", "synthetic modified body", 1),
		`DROP FUNCTION ` + ingestPipelinePresenceSignature,
		`ALTER FUNCTION ` + ingestBatchWriterSignature + ` SECURITY DEFINER`,
		`GRANT EXECUTE ON FUNCTION ` + ingestBatchWriterSignature + ` TO PUBLIC`,
		`DROP FUNCTION ` + ingestBatchWriterSignature,
	} {
		if _, err := f.admin.Exec(ctx, mutation); err != nil {
			t.Fatal(err)
		}
		assertReady(false)
		repair()
		assertReady(true)
	}
	if _, err := f.admin.Exec(ctx, `CREATE FUNCTION public.ingest_pipeline_fact() RETURNS void LANGUAGE sql AS 'SELECT NULL::void'; REVOKE ALL ON FUNCTION public.ingest_pipeline_fact() FROM PUBLIC`); err != nil {
		t.Fatal(err)
	}
	assertReady(false)
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeIngestPipeline(ctx, tx, pgx.Identifier{f.a.config.RuntimeRole}.Sanitize()); err == nil {
		tx.Rollback(ctx)
		t.Fatal("migration accepted an ambiguous function overload")
	}
	tx.Rollback(ctx)
	if _, err = f.admin.Exec(ctx, `DROP FUNCTION public.ingest_pipeline_fact()`); err != nil {
		t.Fatal(err)
	}
	repair()
	assertReady(true)
	// A missing expected signature can produce SQL NULL. An otherwise matching
	// overload must not be ignored by bool_and while the presence function passes.
	wrongSignature := strings.Replace(ingestPipelineSignature, "(uuid,", "(text,", 1)
	wrongDDL := strings.Replace(ingestPipelineDDL, "ingest_pipeline_fact(uuid,", "ingest_pipeline_fact(text,", 1)
	if _, err = f.admin.Exec(ctx, `DROP FUNCTION `+ingestPipelineSignature+`; `+wrongDDL+`
 REVOKE ALL ON FUNCTION `+wrongSignature+` FROM PUBLIC; GRANT EXECUTE ON FUNCTION `+wrongSignature+` TO `+pgx.Identifier{f.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	assertReady(false)
	if _, err = f.admin.Exec(ctx, `DROP FUNCTION `+wrongSignature); err != nil {
		t.Fatal(err)
	}
	repair()
	assertReady(true)
}

func TestIngestPipelinePresenceKeepsScopeModeAndNoopWrites(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, ingestPipelinePresenceCallSQL, f.org, x.device); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err = tx.QueryRow(ctx, `SELECT ctid::text FROM devices WHERE id=$1`, x.device).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, err = tx.Exec(ctx, ingestPipelinePresenceCallSQL, f.org, x.device); err != nil {
			t.Fatal(err)
		}
	}
	var mode string
	if err = tx.QueryRow(ctx, `SHOW plan_cache_mode`).Scan(&mode); err != nil || mode != "force_custom_plan" {
		t.Fatal("presence plan setting escaped its function", mode, err)
	}
	if err = tx.QueryRow(ctx, `SELECT ctid::text FROM devices WHERE id=$1`, x.device).Scan(&after); err != nil || before != after {
		t.Fatal("fresh presence caused additional tuple versions", before, after, err)
	}
	if _, err = tx.Exec(ctx, `UPDATE devices SET last_seen=now()+interval '1 hour' WHERE id=$1`, x.device); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, ingestPipelinePresenceCallSQL, f.org, x.device); err != nil {
		t.Fatal(err)
	}
	var corrected bool
	if err = tx.QueryRow(ctx, `SELECT last_seen=now() FROM devices WHERE id=$1`, x.device).Scan(&corrected); err != nil || !corrected {
		t.Fatal("future presence remained pinned after a clock correction", corrected, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err = f.admin.QueryRow(ctx, `SELECT last_seen IS NULL FROM devices WHERE id=$1`, x.device).Scan(&absent); err != nil || !absent {
		t.Fatal("presence escaped the fact transaction rollback", absent, err)
	}
	for _, item := range []struct{ organization, argument, code string }{
		{"", f.org, "42501"},
		{f.org, "e7600000-0000-4000-8000-000000000001", "42501"},
		{f.org, f.org, "22023"},
	} {
		work, err := beginDatabaseTx(ctx, f.a.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = work.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, item.organization); err != nil {
			work.Rollback(ctx)
			t.Fatal(err)
		}
		_, err = work.Exec(ctx, ingestPipelinePresenceCallSQL, item.argument, nil)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != item.code {
			work.Rollback(ctx)
			t.Fatal("presence accepted invalid organization or missing device", err)
		}
		work.Rollback(ctx)
	}
}

func TestIngestPipelineRejectsMissingAndForeignContext(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	for _, item := range []struct {
		organization, argument, code string
	}{
		{"", f.org, "42501"},
		{f.org, "e7400000-0000-4000-8000-000000000001", "42501"},
		{f.org, f.org, "22023"},
	} {
		tx, err := beginDatabaseTx(ctx, f.a.db)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, item.organization); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		args := make([]any, strings.Count(ingestPipelineSignature, ",")+1)
		args[0] = item.argument
		_, err = tx.Exec(ctx, ingestPipelineCallSQL, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != item.code {
			tx.Rollback(ctx)
			t.Fatal("pipeline accepted invalid scope or missing identity", err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var readable bool
	if err := f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') FROM pg_proc WHERE oid=to_regprocedure($1)`, ingestPipelineSignature).Scan(&readable); err != nil || readable {
		t.Fatal("ingestion function acquired a public entry point", readable, err)
	}
}
