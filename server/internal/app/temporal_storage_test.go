package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// General API fixtures use the same partitioned schema and an abbreviated
// empty history horizon. Dedicated tests exercise the full production horizon.
func openFixtureDatabase(ctx context.Context, c Config) (*pgxpool.Pool, error) {
	return openDatabase(ctx, c, 1)
}

func prepareFixtureFactDay(t *testing.T, admin *pgxpool.Pool, at time.Time) {
	t.Helper()
	for _, table := range []string{"shadow_events", "shadow_content"} {
		if err := prepareFactStorageDay(context.Background(), admin, table, at); err != nil {
			t.Fatal("prepare synthetic historical fact day", err)
		}
	}
}

func TestTemporalStorageCopyResumesBeforeAtomicCutover(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	// Emulate the schema of an existing installation, including its source FK,
	// policies and indexes. No retained production table is used by this fixture.
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.temporal_flat_fixture (LIKE public.discovery_events INCLUDING DEFAULTS INCLUDING CONSTRAINTS);
DROP TABLE public.discovery_events;
ALTER TABLE public.temporal_flat_fixture RENAME TO discovery_events;
ALTER TABLE public.discovery_events ADD PRIMARY KEY(organization_id,id);
ALTER TABLE public.discovery_events ADD FOREIGN KEY(organization_id,device_id) REFERENCES devices(organization_id,id) ON DELETE CASCADE;
DELETE FROM milvago_storage.temporal_backfills WHERE relation='discovery_events'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, discoveryMigration); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, businessRetentionSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,id,scope,entity_id,kind,occurred_at,expires_at)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,'endpoint','host/'||n,'identified',now()-n*interval '10 days',now()+interval '1 hour' FROM generate_series(0,5)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	readBytes := func() string {
		t.Helper()
		var data []byte
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.discovery_events e`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		var canonical any
		if err := json.Unmarshal(data, &canonical); err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := readBytes()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeTemporalStorage(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = prepareTemporalCopy(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	// A leftover or inherited write grant must not defeat the offline fence.
	if _, err = p.admin.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.discovery_events TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind) VALUES($1,$2,'endpoint','host/forbidden-copy-write','identified')`, p.org, p.device)
	blocked.Rollback(ctx)
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || databaseError.ConstraintName != "milvago_partition_ready" {
		t.Fatal("a write grant defeated the migration fence", err)
	}
	if done, err := temporalCopyBatch(ctx, p.admin, 2); err != nil || done {
		t.Fatal("first batch did not retain an incomplete checkpoint", done, err)
	}
	if err = cutoverTemporalStorage(ctx, p.admin, role); err == nil {
		t.Fatal("incomplete history became the live table")
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("runtime accepted an incomplete temporal copy")
	}
	var copied int
	if err = p.admin.QueryRow(ctx, `SELECT copied_rows FROM milvago_storage.temporal_backfills WHERE relation='discovery_events'`).Scan(&copied); err != nil || copied != 2 {
		t.Fatal("copy checkpoint was not committed", copied, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = temporalCopyBatch(canceled, p.admin, 2); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled copy did not stop", err)
	}
	for {
		done, err := temporalCopyBatch(ctx, p.admin, 2)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
	}
	if err = analyzeCopiedTemporalStorage(ctx, p.admin); err != nil {
		t.Fatal("copied history statistics were not prepared", err)
	}
	if err = cutoverTemporalStorage(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	if after := readBytes(); before != after {
		t.Fatal("copy changed, lost or duplicated retained history")
	}
	var estimated float64
	if err = p.admin.QueryRow(ctx, `SELECT reltuples FROM pg_class WHERE oid='public.discovery_events'::regclass`).Scan(&estimated); err != nil || estimated != 6 {
		t.Fatal("cutover published uninitialized parent statistics", estimated, err)
	}
	pool, err := OpenRuntimeDatabase(ctx, p.a.config)
	if err != nil {
		t.Fatal("completed storage remained unavailable", err)
	}
	pool.Close()
	var sourceRemains bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('milvago_legacy.discovery_events') IS NOT NULL`).Scan(&sourceRemains); err != nil || sourceRemains {
		t.Fatal("a detached source copy escaped future retention", sourceRemains, err)
	}
}

func TestTemporalStorageDailyIsolation(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	var key string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_partkeydef('public.discovery_events'::regclass)`).Scan(&key); err != nil || key != "RANGE (occurred_at)" {
		t.Fatal("history is not date partitioned", key, err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var id string
	if err = tx.QueryRow(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind) VALUES($1,$2,'endpoint','host/fixture','identified') RETURNING id`, p.org, p.device).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var leaf string
	if err = tx.QueryRow(ctx, `SELECT tableoid::regclass::text FROM discovery_events WHERE id=$1`, id).Scan(&leaf); err != nil || leaf != "milvago_storage.discovery_events_d"+time.Now().UTC().Format("20060102") {
		t.Fatal("new history missed its UTC daily leaf", leaf, err)
	}
	var access bool
	if err = p.admin.QueryRow(ctx, `SELECT has_schema_privilege($1,'milvago_storage','USAGE') OR has_table_privilege($1,$2,'SELECT,INSERT,UPDATE,DELETE')`, p.a.config.RuntimeRole, leaf).Scan(&access); err != nil || access {
		t.Fatal("runtime can access a physical partition", access, err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','70000000-0000-4000-8000-000000000099',true)`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM discovery_events`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partitioning bypassed tenant RLS", count, err)
	}
}

func TestTemporalStorageMissingDayRejectsUnpartitionedRuntimeData(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at) VALUES($1,$2,'endpoint','host/fixture','identified',now()-interval '400 days')`, p.org, p.device)
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || databaseError.ConstraintName != "milvago_partition_ready" {
		t.Fatal("missing day was not rejected by the storage boundary", err)
	}
	response := httptest.NewRecorder()
	p.a.fail(response, err)
	if response.Code != 503 || response.Header().Get("Retry-After") != "2" {
		t.Fatal("missing day did not preserve batch retry semantics", response.Code, response.Body.String())
	}
}

func TestTemporalStorageProductionHorizon(t *testing.T) {
	p := newProjectionFixture(t)
	flattenFactStorageFixture(t, p)
	flattenHealthStorageFixture(t, p)
	flattenLegacyStorageFixture(t, p)
	flattenAuditStorageFixture(t, p)
	flattenDLPStorageFixture(t, p)
	// This fixture creates thousands of relations. The next fixture's single
	// DROP SCHEMA must not need to lock all of them in one transaction. Tear down
	// one closed, dependency-ordered parent per commit in this disposable DB.
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		for _, table := range []string{"shadow_content", "dlp_decisions", "detector_candidate_observations", "discovery_events", "detector_health", "events", "audit", "shadow_events"} {
			if _, err := p.admin.Exec(cleanup, `DROP TABLE IF EXISTS `+pgx.Identifier{"public", table}.Sanitize()+` CASCADE`); err != nil {
				t.Errorf("production horizon fixture cleanup %s: %v", table, err)
			}
		}
	})
	// Preparation covers each family's admission window; retained rows prepare
	// any additional historical days during copy. Every storage transaction
	// keeps its short SQL/lock limits independently.
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	// Preparation follows the configured retention, so ask for the longest one.
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=$1`, maxDataRetentionDays); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	pool, err := OpenDatabase(ctx, p.a.config)
	if err != nil {
		t.Fatal("full production partition bootstrap failed", err)
	}
	pool.Close()
	total := assertProductionDailyHorizon(t, ctx, p.admin)
	var monthly int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent='public.audit'::regclass AND c.relname LIKE 'audit_m%'`).Scan(&monthly); err != nil || monthly < 41 {
		t.Fatal("audit did not prepare its full monthly horizon", monthly, err)
	}
	t.Logf("prepared %d UTC daily partitions in %s; no fleet-volume qualification implied", total, time.Since(started))
	t.Logf("prepared %d UTC monthly audit partitions", monthly)
	if os.Getenv("MILVAGO_PRODUCTION_READMODEL_HORIZON") == "1" {
		qualifyReadmodelHorizon(t, p)
	}
}

// Empty discovery and health histories only need the admission window.
// A surplus in one family must never hide a missing day in another.
func assertProductionDailyHorizon(t *testing.T, ctx context.Context, admin *pgxpool.Pool) int {
	t.Helper()
	var total int
	for _, table := range []string{"discovery_events", "shadow_events", "shadow_content", "detector_health", "detector_candidate_observations", "events", "dlp_decisions"} {
		var daily int
		minimum := 1103
		if table == "detector_health" || table == "detector_candidate_observations" {
			minimum = 9
		} else if table == "discovery_events" {
			minimum = 11
		}
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass($1) AND c.relispartition AND pg_get_expr(c.relpartbound,c.oid)<>'DEFAULT'`, "public."+table).Scan(&daily); err != nil || daily < minimum {
			t.Fatal("production did not prepare the complete admission horizon", table, daily, err)
		}
		total += daily
	}
	return total
}
