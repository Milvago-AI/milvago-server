package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Recreate a pre-partition installation inside this test's disposable database.
// Source rows, the old keys and both dependent foreign keys remain intact.
func flattenFactStorageFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	flattenDLPStorageFixture(t, p)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions DROP CONSTRAINT dlp_decisions_event_time_fk;
DROP TABLE public.dlp_event_links;
DROP VIEW IF EXISTS public.conversation_eligible_metadata;
DROP VIEW public.shadow_event_metadata;
ALTER TABLE public.shadow_content SET SCHEMA milvago_legacy;
ALTER TABLE public.shadow_events SET SCHEMA milvago_legacy;
CREATE TABLE public.shadow_events (LIKE milvago_legacy.shadow_events INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.shadow_events ADD PRIMARY KEY(organization_id,device_id,id);
ALTER TABLE public.shadow_events ADD FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id) ON DELETE CASCADE;
CREATE TABLE public.shadow_content (LIKE milvago_legacy.shadow_content INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.shadow_content ALTER COLUMN event_occurred_at DROP NOT NULL;
ALTER TABLE public.shadow_content ADD PRIMARY KEY(organization_id,device_id,event_id);
ALTER TABLE public.shadow_content ADD FOREIGN KEY(organization_id,device_id,event_id) REFERENCES public.shadow_events(organization_id,device_id,id) ON DELETE CASCADE;
INSERT INTO public.shadow_events SELECT * FROM milvago_legacy.shadow_events;
INSERT INTO public.shadow_content SELECT * FROM milvago_legacy.shadow_content;
DROP TABLE milvago_legacy.shadow_content; DROP TABLE milvago_legacy.shadow_events;
ALTER TABLE public.shadow_events ENABLE ROW LEVEL SECURITY; ALTER TABLE public.shadow_events FORCE ROW LEVEL SECURITY;
ALTER TABLE public.shadow_content ENABLE ROW LEVEL SECURITY; ALTER TABLE public.shadow_content FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.shadow_events USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
CREATE POLICY tenant ON public.shadow_content USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
UPDATE milvago_storage.temporal_backfills SET copied_rows=0,cursor_set=false,copy_complete=false,complete=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',event_id='00000000-0000-0000-0000-000000000000' WHERE relation IN ('shadow_events','shadow_content');`)
	if err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	for _, initialize := range []func(context.Context, pgx.Tx, string) error{initializeEventRegistry, initializeEventFactTime, initializeEventIdentityRetention} {
		if err = initialize(ctx, tx, role); err != nil {
			t.Fatal(err)
		}
	}
	if err = initializeConversationReadEligibility(ctx, tx, p.a.config.RuntimeRole, p.a.config.ProjectorRole); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.shadow_events,public.shadow_content TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestFactStorageGroupResumesAndCutsOverAtomically(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	flattenFactStorageFixture(t, p)
	if _, err := p.admin.Exec(ctx, `WITH inserted AS (INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,now()-n*interval '10 days','navigation','chatgpt.com','chrome','browser','observed',1,0,'normal' FROM generate_series(0,5)n RETURNING *)
 INSERT INTO shadow_content(event_occurred_at,organization_id,device_id,event_id,encrypted,expires_at)
 SELECT occurred_at,organization_id,device_id,id,'\x0102',now()+interval '1 hour' FROM inserted ON CONFLICT DO NOTHING`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	readBytes := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM shadow_events e),'content',(SELECT jsonb_agg(to_jsonb(c) ORDER BY event_id) FROM shadow_content c))::text`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := readBytes()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = initializeFactStorageGroup(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON shadow_events,shadow_content,dlp_decisions TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `DELETE FROM shadow_events WHERE id=$1`, p.event)
	blocked.Rollback(ctx)
	var fence *pgconn.PgError
	if !errors.As(err, &fence) || fence.ConstraintName != "milvago_partition_ready" {
		t.Fatal("runtime defeated the offline migration fence", err)
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "shadow_events", role); err != nil {
		t.Fatal(err)
	}
	if done, err := factStorageCopyBatch(ctx, p.admin, "shadow_events", 2); err != nil || done {
		t.Fatal("first copy did not retain its checkpoint", done, err)
	}
	if err = cutoverFactStorageGroup(ctx, p.admin, role); err == nil {
		t.Fatal("incomplete group became live")
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("runtime accepted incomplete group")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = factStorageCopyBatch(canceled, p.admin, "shadow_events", 2); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled copy did not stop", err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_fact_reference(organization_id uuid,device_id uuid,event_id uuid,
 FOREIGN KEY(organization_id,device_id,event_id) REFERENCES public.shadow_events(organization_id,device_id,id))`); err != nil {
		t.Fatal(err)
	}
	if err = resumeFactStorageGroup(ctx, p.admin, role, 1); err == nil {
		t.Fatal("cutover silently discarded an unknown dependent foreign key")
	}
	if readBytes() != before {
		t.Fatal("refused cutover changed its source")
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_fact_reference`); err != nil {
		t.Fatal(err)
	}
	if err = resumeFactStorageGroup(ctx, p.admin, role, 1); err != nil {
		t.Fatal(err)
	}
	if got := readBytes(); got != before {
		t.Fatal("cutover changed retained fact or content bytes")
	}
	if err = resumeFactStorageGroup(ctx, p.admin, role, 1); err != nil {
		t.Fatal("restart was not idempotent", err)
	}
	var copied int
	var ready, legacy bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT sum(copied_rows)::int FROM milvago_storage.temporal_backfills WHERE relation IN ('shadow_events','shadow_content')),public.milvago_fact_storage_ready(),to_regclass('milvago_legacy.shadow_events') IS NOT NULL OR to_regclass('milvago_legacy.shadow_content') IS NOT NULL`).Scan(&copied, &ready, &legacy); err != nil || !ready || legacy || copied < 12 {
		t.Fatal("incomplete cutover or retained legacy archive", copied, ready, legacy, err)
	}
}

func TestFactStorageRuntimeIsolationAndRecovery(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	var direct, callable bool
	if err := p.admin.QueryRow(ctx, `SELECT has_schema_privilege($1,'milvago_storage','USAGE'),has_function_privilege($1,'public.reject_unprepared_partition()','EXECUTE')`, p.a.config.RuntimeRole).Scan(&direct, &callable); err != nil || direct || callable {
		t.Fatal("runtime can bypass storage parent", direct, callable, err)
	}
	for _, table := range []string{"shadow_events", "shadow_content"} {
		var unsafe bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass($1) AND (NOT c.relforcerowsecurity OR NOT c.relrowsecurity OR EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid) OR has_table_privilege($2,c.oid,'SELECT,INSERT,UPDATE,DELETE')))`, "public."+table, p.a.config.RuntimeRole).Scan(&unsafe); err != nil || unsafe {
			t.Fatal("leaf bypasses parent security", table, unsafe, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE milvago_storage.shadow_content_d`+time.Now().UTC().Format("20060102")); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("missing content partition was ready")
	}
	if err := maintainFuturePartitions(ctx, p.admin, time.Now()); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err != nil {
		t.Fatal("worker failed to repair readiness", err)
	} else {
		pool.Close()
	}
}

func TestFactStorageUnpreparedAdmissionRollsBackAndRetries(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	if _, err := x.f.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, x.f.org); err != nil {
		t.Fatal(err)
	}
	event := x.events[0]
	event.OccurredAt = time.Now().UTC().AddDate(0, 0, -35)
	body, err := json.Marshal(map[string]any{"events": []V2Event{event}})
	if err != nil {
		t.Fatal(err)
	}
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v2/events", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+x.credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		x.f.a.Handler().ServeHTTP(w, r)
		return w
	}
	w := call()
	if w.Code != 503 || w.Header().Get("Retry-After") != "2" {
		t.Fatal("unprepared history did not preserve retry semantics", w.Code, w.Body.String())
	}
	var reserved, stored bool
	if err := x.f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3),EXISTS(SELECT 1 FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)`, x.f.org, x.device, event.ID).Scan(&reserved, &stored); err != nil || reserved || stored {
		t.Fatal("failed admission left an event reservation or fact", reserved, stored, err)
	}
	prepareFixtureFactDay(t, x.f.admin, event.OccurredAt)
	requireHTTP(t, call(), 200)
	var count int
	if err := x.f.admin.QueryRow(ctx, `SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, x.f.org, x.device, event.ID, event.OccurredAt).Scan(&count); err != nil || count != 1 {
		t.Fatal("retry after partition repair did not commit exactly one event", count, err)
	}
}
