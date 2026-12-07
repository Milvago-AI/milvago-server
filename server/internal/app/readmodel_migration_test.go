package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestReadmodelWorkerRuntimeMigrationReadinessDetectsMissingMinimumIndex(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	p.a.config.ProjectorRole = "milvago_projector"
	assertReady := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		p.a.ready(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if w.Code != status {
			t.Fatal("readiness did not reflect the configured projection storage", w.Code, status)
		}
	}
	assertReady(http.StatusOK)
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.readmodel_conversation_correlations_minimum`); err != nil {
		t.Fatal(err)
	}
	assertReady(http.StatusServiceUnavailable)
	if _, err := p.admin.Exec(ctx, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion); err != nil {
		t.Fatal("index loss made the private readiness function fail instead of reporting unavailable", err)
	}
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("migration could not restore the required directory index", err)
	}
	assertReady(http.StatusOK)
}

func TestReadmodelWorkerRuntimeMigrationActivatesOnlyDeliveredConsumers(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	c := p.a.config
	c.ProjectorRole = "milvago_projector"
	db, err := openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("configured runtime migration did not initialize projections", err)
	}
	db.Close()
	var families []string
	if err = p.admin.QueryRow(ctx, `SELECT array_agg(DISTINCT encode(tgargs,'escape') ORDER BY encode(tgargs,'escape')) FROM pg_trigger
 WHERE tgname='queue_readmodel_change' AND tgparentid=0`).Scan(&families); err != nil || len(families) != 1 || families[0] != `shadow\000` {
		t.Fatal("migration activated a source without its delivered consumer", families, err)
	}
	var ready bool
	if err = p.a.db.QueryRow(ctx, `SELECT public.readmodel_projector_ready($1)`, runtimeSchemaVersion).Scan(&ready); err != nil || !ready {
		t.Fatal("serving principal cannot check configured readmodel readiness", ready, err)
	}
	seedPresenceReadmodel(t, p, time.Now().UTC().Add(-time.Hour), 1, "synthetic-migration.example.invalid", "observed", "presence")
	var pending int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family='shadow'`, p.org).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("activated source did not atomically invalidate its model", pending, err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO audit(organization_id,actor,action,target) VALUES($1,'system','synthetic.projection.check','organization')`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family<>'shadow'`, p.org).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("migration queued a family with no consumer", pending, err)
	}
	db, err = openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("configured projection migration was not restartable", err)
	}
	db.Close()
}

func TestReadmodelWorkerRuntimeMigrationRejectsOtherBinaryVersions(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.readmodel_projector_ready() RETURNS boolean LANGUAGE sql AS $f$ SELECT true $f$;
 REVOKE ALL ON FUNCTION public.readmodel_projector_ready() FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.readmodel_projector_ready() TO milvago_runtime,milvago_projector`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var current, old bool
	if err := p.a.db.QueryRow(ctx, `SELECT public.readmodel_projector_ready($1),public.readmodel_projector_ready($2)`, runtimeSchemaVersion, runtimeSchemaVersion-1).Scan(&current, &old); err != nil || !current || old {
		t.Fatal("readiness accepted another binary's storage contract", current, old, err)
	}
	var unsafe bool
	if err := p.admin.QueryRow(ctx, `SELECT has_function_privilege('milvago_runtime','public.readmodel_projector_ready()','EXECUTE') OR has_function_privilege('milvago_projector','public.readmodel_projector_ready()','EXECUTE')`).Scan(&unsafe); err != nil || unsafe {
		t.Fatal("legacy unversioned readiness remained usable", unsafe, err)
	}
}

func TestReadmodelWorkerRuntimeMigrationRollsBackPartialActivation(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	c := p.a.config
	c.ProjectorRole = "synthetic_missing_projector"
	if db, err := openDatabase(ctx, c, 1); err == nil {
		db.Close()
		t.Fatal("migration accepted a missing administrator-provisioned principal")
	}
	var clean bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass('public.readmodel_work') IS NULL AND to_regclass('public.readmodel_presence_buckets') IS NULL
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.shadow_events'::regclass AND tgname='queue_readmodel_change')`).Scan(&clean); err != nil || !clean {
		t.Fatal("failed projection activation left producers or partial storage", clean, err)
	}
	if db, err := OpenRuntimeDatabase(ctx, c); err == nil {
		db.Close()
		t.Fatal("serving process accepted an incomplete projection migration")
	}
	c.ProjectorRole = "milvago_projector"
	db, err := openDatabase(ctx, c, 1)
	if err != nil {
		t.Fatal("failed projection migration could not resume after principal repair", err)
	}
	db.Close()
}
