package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func historicalHealthEntryFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store, query := historicalHealthFixture(t)
	for range 2 {
		if err := initializeHistoricalHealthSourceEntry(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal("health readiness entry did not install or resume", err)
		}
	}
	return p, store, query
}

func historicalHealthRuntimeReady(t *testing.T, p *projectionFixture) error {
	t.Helper()
	tx, err := tenantTx(context.Background(), p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	return requireHistoricalHealthSourceEntry(context.Background(), tx, p.a.config.RuntimeRole)
}

func TestHistoricalHealthSourceEntryRuntimeGetsBooleanWithoutPrivateTableGrants(t *testing.T) {
	p, _, _ := historicalHealthEntryFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	denied := requireHistoricalHealthSource(ctx, tx, p.a.config.RuntimeRole)
	rollbackReadmodelWork(tx)
	var pgerr *pgconn.PgError
	if !errors.As(denied, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("owner source probe unexpectedly worked under API principal", denied)
	}
	if err := historicalHealthRuntimeReady(t, p); err != nil {
		t.Fatal("runtime could not read the boolean evidence", err)
	}
	var raw, callable bool
	if err := p.admin.QueryRow(ctx, `SELECT has_table_privilege($1,'public.ingest_registry','SELECT')
 OR has_table_privilege($1,'public.ingest_registry_h00','SELECT')
 OR has_table_privilege($1,'public.storage_backfills','SELECT'),
 has_function_privilege($1,'public.historical_health_source_ready()','EXECUTE')`, p.a.config.RuntimeRole).Scan(&raw, &callable); err != nil || raw || !callable {
		t.Fatal("boolean entry leaked private source authority", raw, callable, err)
	}
}

func TestHistoricalHealthSourceEntryValidatesActualExecutableDefinitionAndNeverRepairsIt(t *testing.T) {
	p, _, _ := historicalHealthEntryFixture(t)
	ctx := context.Background()
	var definition string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_functiondef('public.historical_health_source_ready()'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	checks := []struct{ weaken, repair string }{
		{`GRANT EXECUTE ON FUNCTION public.historical_health_source_ready() TO PUBLIC`, `REVOKE EXECUTE ON FUNCTION public.historical_health_source_ready() FROM PUBLIC`},
		{`ALTER FUNCTION public.historical_health_source_ready() SET search_path=pg_temp,pg_catalog`, `ALTER FUNCTION public.historical_health_source_ready() SET search_path=pg_catalog,pg_temp`},
		{`ALTER FUNCTION public.historical_health_source_ready() IMMUTABLE`, `ALTER FUNCTION public.historical_health_source_ready() VOLATILE`},
		{`ALTER FUNCTION public.historical_health_source_ready() SET jit=off`, `ALTER FUNCTION public.historical_health_source_ready() RESET jit`},
		{`CREATE FUNCTION public.historical_health_source_ready(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'`, `DROP FUNCTION public.historical_health_source_ready(integer)`},
		{`CREATE OR REPLACE FUNCTION public.historical_health_source_ready() RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET TimeZone='UTC' AS 'BEGIN RETURN true; END'`, definition},
	}
	for _, check := range checks {
		if _, err := p.admin.Exec(ctx, check.weaken); err != nil {
			t.Fatal(err)
		}
		readErr := historicalHealthRuntimeReady(t, p)
		initErr := initializeHistoricalHealthSourceEntry(ctx, p.admin, p.a.config.RuntimeRole)
		if readErr == nil || initErr == nil {
			t.Fatal("modified executable entry was accepted or silently repaired", readErr, initErr)
		}
		if err := historicalHealthRuntimeReady(t, p); err == nil {
			t.Fatal("failed migration changed unsafe executable evidence")
		}
		if _, err := p.admin.Exec(ctx, check.repair); err != nil {
			t.Fatal(err)
		}
		if err := historicalHealthRuntimeReady(t, p); err != nil {
			t.Fatal("repaired health entry did not resume", err)
		}
	}
}

func TestHistoricalHealthSourceEntryRechecksSourceContractsUnderTheApiPrincipal(t *testing.T) {
	p, _, query := historicalHealthEntryFixture(t)
	ctx := context.Background()
	leaf := pgx.Identifier{"milvago_storage", "detector_health_d" + query.From.Format("20060102")}.Sanitize()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE `+leaf+` DISABLE TRIGGER register_retained_ingest`); err != nil {
		t.Fatal(err)
	}
	if err := historicalHealthRuntimeReady(t, p); err == nil {
		t.Fatal("boolean entry cached an obsolete healthy source")
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE `+leaf+` ENABLE TRIGGER register_retained_ingest`); err != nil {
		t.Fatal(err)
	}
	if err := historicalHealthRuntimeReady(t, p); err != nil {
		t.Fatal("source repair was not observed", err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.identical_health_receipt(uuid,uuid,uuid,jsonb) SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if err := historicalHealthRuntimeReady(t, p); err == nil {
		t.Fatal("changed fingerprint checker was accepted")
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.identical_health_receipt(uuid,uuid,uuid,jsonb) SET search_path=pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if err := historicalHealthRuntimeReady(t, p); err != nil {
		t.Fatal("repaired fingerprint checker did not resume", err)
	}
	if _, err := p.admin.Exec(ctx, `DROP FUNCTION public.historical_health_source_ready()`); err != nil {
		t.Fatal(err)
	}
	if err := historicalHealthRuntimeReady(t, p); err == nil {
		t.Fatal("missing readiness entry was accepted")
	}
	if err := initializeHistoricalHealthSourceEntry(ctx, p.a.db, p.a.config.RuntimeRole); err == nil {
		t.Fatal("runtime installed a readiness definer")
	}
	if err := initializeHistoricalHealthSourceEntry(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal("explicit owner migration could not resume missing entry", err)
	}
}
