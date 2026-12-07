package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func flattenLegacyStorageFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.events SET SCHEMA milvago_legacy;
CREATE TABLE public.events(LIKE milvago_legacy.events INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.events ADD PRIMARY KEY(organization_id,device_id,id);
ALTER TABLE public.events ADD FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id);
ALTER TABLE public.events ADD FOREIGN KEY(organization_id) REFERENCES public.organizations(id);
INSERT INTO public.events SELECT * FROM milvago_legacy.events;
DROP TABLE milvago_legacy.events;
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY; ALTER TABLE public.events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.events USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
UPDATE milvago_storage.temporal_backfills SET copied_rows=0,cursor_set=false,detail_key='',copy_complete=false,complete=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',event_id='00000000-0000-0000-0000-000000000000' WHERE relation='events'`); err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err = initializeIngestRegistry(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.events TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyStorageCopyPreservesReceiptsAndSourceBytes(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	flattenLegacyStorageFixture(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,now()-n*interval '10 days','synthetic.provider','observed','browser',n,'[]' FROM generate_series(0,5)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY id)::text FROM events e`).Scan(&data); err != nil {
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
	if err = initializeLegacyStorage(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT DELETE ON events TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `DELETE FROM events`)
	blocked.Rollback(ctx)
	var fence *pgconn.PgError
	if !errors.As(err, &fence) || fence.ConstraintName != "milvago_partition_ready" {
		t.Fatal("runtime defeated legacy migration fence", err)
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "events", role); err != nil {
		t.Fatal(err)
	}
	if done, err := factStorageCopyBatch(ctx, p.admin, "events", 2); err != nil || done {
		t.Fatal("legacy copy did not retain a partial checkpoint", done, err)
	}
	if err = cutoverLegacyStorage(ctx, p.admin, role); err == nil {
		t.Fatal("partial legacy copy became live")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = factStorageCopyBatch(canceled, p.admin, "events", 2); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled legacy copy did not stop", err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_legacy_reference(organization_id uuid,device_id uuid,event_id uuid,FOREIGN KEY(organization_id,device_id,event_id) REFERENCES public.events(organization_id,device_id,id))`); err != nil {
		t.Fatal(err)
	}
	if err = resumeLegacyStorage(ctx, p.admin, role, 1); err == nil {
		t.Fatal("legacy migration discarded an unknown foreign key")
	}
	if read() != before {
		t.Fatal("refused legacy cutover changed source bytes")
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_legacy_reference`); err != nil {
		t.Fatal(err)
	}
	if err = resumeLegacyStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal(err)
	}
	if read() != before {
		t.Fatal("legacy cutover changed source bytes")
	}
	if err = resumeLegacyStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal("legacy migration was not restartable", err)
	}
	var copied int
	var ready, archive bool
	if err = p.admin.QueryRow(ctx, `SELECT copied_rows::int,public.milvago_legacy_storage_ready(),to_regclass('milvago_legacy.events') IS NOT NULL FROM milvago_storage.temporal_backfills WHERE relation='events'`).Scan(&copied, &ready, &archive); err != nil || copied != 7 || !ready || archive {
		t.Fatal("legacy cutover checkpoint or archive is wrong", copied, ready, archive, err)
	}
}

func TestLegacyStorageReadinessAndRetirement(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := p.admin.Exec(ctx, `DROP TABLE milvago_storage.events_d`+now.Format("20060102")); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("missing legacy partition was ready")
	}
	if err := maintainFuturePartitions(ctx, p.admin, now); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err != nil {
		t.Fatal("legacy day repair did not restore readiness", err)
	} else {
		pool.Close()
	}
	old := now.AddDate(0, 0, -1096)
	day := time.Date(old.Year(), old.Month(), old.Day(), 0, 0, 0, 0, time.UTC)
	if err := prepareFactStorageDay(ctx, p.admin, "events", old); err != nil {
		t.Fatal(err)
	}
	id := "90000000-0000-4000-8000-000000000001"
	insert := `INSERT INTO events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels) VALUES($1,$2,$3,$4,'synthetic.provider','observed','browser',0,'[]') ON CONFLICT DO NOTHING`
	if _, err := p.admin.Exec(ctx, insert, p.org, p.device, id, old); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "events", day, now.AddDate(0, 0, -1095)); err != nil || !done {
		t.Fatal("legacy partition retirement failed", done, err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, p.device, id, now); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("legacy replay resurrected a physically retired fact", tag, err)
	}
	var receipts, audits int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM ingest_registry WHERE family='legacy' AND fact_id=$1),(SELECT count(*) FROM audit WHERE action='retention.partition.drop' AND target='events' AND (details->>'partitions')::int=1)`, id).Scan(&receipts, &audits); err != nil || receipts != 1 || audits != 1 {
		t.Fatal("legacy partition lost receipt or audit", receipts, audits, err)
	}
}
