package app

import (
	"context"
	"testing"
	"time"
)

func configureProductionHealthFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	// The foundational fixture exercises all seven generic source queues. This
	// case models only delivered consumers; unsupported-producer tests stay separate.
	for _, table := range []string{"events", "discovery_events", "dlp_decisions", "shadow_content", "audit"} {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS queue_readmodel_change ON public.`+table); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHealthAggregateProtocolCoexistsWithProductionMigrationAndDatabaseRestart(t *testing.T) {
	p := newHealthHistoryFixture(t)
	// Full production adoption adds this job child beyond the narrower fixture.
	// Remove only that owned fixture table before its parent job cleanup runs.
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.identity_erasure_auxiliary_progress`); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	check, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := healthAggregateCatalogReady(ctx, check)
	rollbackReadmodelWork(check)
	if err != nil || !complete {
		t.Fatal("complete fixture did not satisfy native health protocol", complete, err)
	}
	configureProductionHealthFixture(t, p)
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at, `[{"provider":"synthetic-coexisting-health","navigations":3}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	for range 2 {
		if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal("complete health consumer prevented production protocol re-entry", err)
		}
		assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 3, 0, 0, 0, 0})
	}
	c := p.a.config
	c.ProjectorRole = "milvago_projector"
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.health_provider_observations_history`); err != nil {
		t.Fatal(err)
	}
	db, err := openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("database restart rejected the complete combined protocol", err)
	}
	db.Close()
	assertHealthReadCounters(t, p, 24, [7]int64{1, 1, 3, 0, 0, 0, 0})
	var safe bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT has_any_column_privilege('milvago_projector','public.health_provider_observations','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_any_column_privilege('milvago_runtime','public.health_provider_observations','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_function_privilege('milvago_projector','public.read_health_provider_totals(uuid,integer)','EXECUTE')
 AND NOT has_function_privilege('milvago_projector','public.read_health_provider_history(uuid,timestamptz,timestamptz)','EXECUTE')
 AND EXISTS(SELECT 1 FROM pg_index WHERE indexrelid=to_regclass('public.health_provider_observations_history') AND indisvalid AND indisready)`).Scan(&safe); err != nil || !safe {
		t.Fatal("combined migration broadened source/cache authority or lost online index", safe, err)
	}
}

func TestHealthAggregateProtocolPartialInstallationStillRefusesGlobalMigration(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	configureProductionHealthFixture(t, p)
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz) RENAME TO synthetic_missing_coexisting_history`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.synthetic_missing_coexisting_history(uuid,timestamptz,timestamptz) RENAME TO read_health_provider_history`); err != nil {
			t.Error(err)
		}
	}()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	ready, err := healthAggregateCatalogReady(ctx, tx)
	if err != nil || ready {
		t.Fatal("partial health cache was considered complete", ready, err)
	}
	if err = publishProductionReadmodelProtocolTx(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("global migration accepted health source without complete consumer")
	}
}
