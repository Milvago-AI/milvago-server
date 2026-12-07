package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func flattenHealthStorageFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.detector_candidate_observations SET SCHEMA milvago_legacy;
ALTER TABLE public.detector_health SET SCHEMA milvago_legacy;
CREATE TABLE public.detector_health (LIKE milvago_legacy.detector_health INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.detector_health ADD PRIMARY KEY(organization_id,device_id,id);
ALTER TABLE public.detector_health ADD FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE;
CREATE TABLE public.detector_candidate_observations (LIKE milvago_legacy.detector_candidate_observations INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.detector_candidate_observations ADD PRIMARY KEY(organization_id,device_id,report_id,domain);
ALTER TABLE public.detector_candidate_observations ADD FOREIGN KEY(organization_id,device_id,report_id) REFERENCES public.detector_health(organization_id,device_id,id) ON DELETE CASCADE;
INSERT INTO public.detector_health SELECT * FROM milvago_legacy.detector_health;
INSERT INTO public.detector_candidate_observations SELECT * FROM milvago_legacy.detector_candidate_observations;
DROP TABLE milvago_legacy.detector_candidate_observations; DROP TABLE milvago_legacy.detector_health;
ALTER TABLE public.detector_health ENABLE ROW LEVEL SECURITY; ALTER TABLE public.detector_health FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.detector_health USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
UPDATE milvago_storage.temporal_backfills SET copied_rows=0,cursor_set=false,detail_key='',copy_complete=false,complete=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',event_id='00000000-0000-0000-0000-000000000000' WHERE relation IN ('detector_health','detector_candidate_observations');`); err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err = initializeSQLAccessIndexes(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = initializeInventoryProjection(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if err = initializeIngestRegistry(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if err = initializeBusinessRetention(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.detector_health TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHealthStorageGroupPreservesDomainCursorAndCascade(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	flattenHealthStorageFixture(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,received_at)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,jsonb_build_object('window_start',now()-interval '6 days','window_end',now()-interval '5 days',
 'candidates',(SELECT jsonb_agg(jsonb_build_object('domain','synthetic-'||c||'.invalid','count',c)) FROM generate_series(1,6)c)),now()-interval '5 days' FROM generate_series(0,1)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object('health',(SELECT jsonb_agg(to_jsonb(h) ORDER BY id) FROM detector_health h),'projection',(SELECT jsonb_agg(to_jsonb(c) ORDER BY report_id,domain) FROM detector_candidate_observations c))::text`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := read()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeHealthStorageGroup(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT INSERT,UPDATE,DELETE ON detector_health TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `DELETE FROM detector_health`)
	blocked.Rollback(ctx)
	var fence *pgconn.PgError
	if !errors.As(err, &fence) || fence.ConstraintName != "milvago_partition_ready" {
		t.Fatal("runtime bypassed health copy fence", err)
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "detector_health", role); err != nil {
		t.Fatal(err)
	}
	for {
		done, err := factStorageCopyBatch(ctx, p.admin, "detector_health", 1)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "detector_candidate_observations", role); err != nil {
		t.Fatal(err)
	}
	if done, err := factStorageCopyBatch(ctx, p.admin, "detector_candidate_observations", 2); err != nil || done {
		t.Fatal("domain cursor did not keep a partial report resumable", done, err)
	}
	if err = cutoverHealthStorageGroup(ctx, p.admin, role); err == nil {
		t.Fatal("partial health group became authoritative")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = factStorageCopyBatch(canceled, p.admin, "detector_candidate_observations", 2); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled projection copy did not stop", err)
	}
	if err = resumeHealthStorageGroup(ctx, p.admin, role, 1); err != nil {
		t.Fatal(err)
	}
	if after := read(); after != before {
		t.Fatal("health migration changed payload or lost domains sharing one report")
	}
	if err = resumeHealthStorageGroup(ctx, p.admin, role, 1); err != nil {
		t.Fatal("health migration restart changed copied data", err)
	}
	var copied int
	var ready, legacy bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT sum(copied_rows)::int FROM milvago_storage.temporal_backfills WHERE relation IN ('detector_health','detector_candidate_observations')),public.milvago_health_storage_ready(),to_regclass('milvago_legacy.detector_health') IS NOT NULL OR to_regclass('milvago_legacy.detector_candidate_observations') IS NOT NULL`).Scan(&copied, &ready, &legacy); err != nil || copied != 14 || !ready || legacy {
		t.Fatal("health group checkpoint or archive is inconsistent", copied, ready, legacy, err)
	}
	_, err = p.admin.Exec(ctx, `INSERT INTO detector_candidate_observations SELECT organization_id,device_id,report_id,domain,observations,window_end,received_at+interval '1 day' FROM detector_candidate_observations LIMIT 1`)
	var foreignKey *pgconn.PgError
	if !errors.As(err, &foreignKey) || foreignKey.Code != "23503" {
		t.Fatal("projection lost its complete health reference", err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM detector_health WHERE id='00000000-0000-0000-0000-000000000000'`); err != nil {
		t.Fatal(err)
	}
	var remaining, receipts int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_candidate_observations),(SELECT count(*) FROM ingest_registry WHERE family='health')`).Scan(&remaining, &receipts); err != nil || remaining != 6 || receipts != 2 {
		t.Fatal("health deletion did not cascade or removed its receipt", remaining, receipts, err)
	}
}

func TestHealthStorageRuntimeLeavesAndReadiness(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, table := range healthStorageTables {
		var unsafe bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass($1) AND (NOT c.relforcerowsecurity OR NOT c.relrowsecurity OR EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid) OR has_table_privilege($2,c.oid,'SELECT,INSERT,UPDATE,DELETE')))`, "public."+table, p.a.config.RuntimeRole).Scan(&unsafe); err != nil || unsafe {
			t.Fatal("runtime can bypass health parent security", table, unsafe, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE milvago_storage.detector_candidate_observations_d`+time.Now().UTC().Format("20060102")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_health_reference(organization_id uuid,device_id uuid,report_id uuid,received_at timestamptz,
 FOREIGN KEY(organization_id,device_id,report_id,received_at) REFERENCES public.detector_health(organization_id,device_id,id,received_at))`); err != nil {
		t.Fatal(err)
	}
	day := pgx.Identifier{"milvago_storage", "detector_health_d" + time.Now().UTC().Format("20060102")}.Sanitize()
	_, err := p.admin.Exec(ctx, `DROP TABLE `+day)
	var dependency *pgconn.PgError
	if !errors.As(err, &dependency) || dependency.Code != "2BP01" {
		t.Fatal("foreign-key dependency did not protect direct partition removal", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.detector_health DETACH PARTITION `+day+`; DROP TABLE `+day); err != nil {
		t.Fatal("empty referenced partition could not be detached safely", err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("runtime accepted a missing health projection day")
	}
	if err := maintainFuturePartitions(ctx, p.admin, time.Now()); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err != nil {
		t.Fatal("health preparation failed to repair readiness", err)
	} else {
		pool.Close()
	}
}
