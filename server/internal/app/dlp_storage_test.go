package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func flattenDLPStorageFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions SET SCHEMA milvago_legacy;
CREATE TABLE public.dlp_decisions(LIKE milvago_legacy.dlp_decisions INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.dlp_decisions ALTER COLUMN event_occurred_at DROP NOT NULL;
ALTER TABLE public.dlp_decisions ADD PRIMARY KEY(organization_id,id);
ALTER TABLE public.dlp_decisions ADD UNIQUE(organization_id,device_id,event_id,policy_fingerprint);
ALTER TABLE public.dlp_decisions ADD FOREIGN KEY(organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;
ALTER TABLE public.dlp_decisions ADD FOREIGN KEY(organization_id,policy_fingerprint) REFERENCES public.dlp_policy_snapshots(organization_id,fingerprint);
ALTER TABLE public.dlp_decisions ADD CONSTRAINT dlp_decisions_event_time_fk FOREIGN KEY(organization_id,device_id,event_id,event_occurred_at) REFERENCES public.shadow_events(organization_id,device_id,id,occurred_at) ON DELETE CASCADE;
INSERT INTO public.dlp_decisions SELECT * FROM milvago_legacy.dlp_decisions; DROP TABLE milvago_legacy.dlp_decisions;
ALTER TABLE public.dlp_decisions ENABLE ROW LEVEL SECURITY; ALTER TABLE public.dlp_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.dlp_decisions USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
CREATE TRIGGER bind_event_fact_time BEFORE INSERT OR UPDATE ON public.dlp_decisions FOR EACH ROW EXECUTE FUNCTION public.bind_event_fact_time('dlp');
UPDATE milvago_storage.temporal_backfills SET copied_rows=0,cursor_set=false,detail_key='',copy_complete=false,complete=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',event_id='00000000-0000-0000-0000-000000000000' WHERE relation='dlp_decisions'`); err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err = initializeDLPRegistry(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.dlp_decisions TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDLPStorageCopyKeepsHistoricalDatesAndBothUniqueKeys(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	flattenDLPStorageFixture(t, p)
	for n := 0; n < 6; n++ {
		prepareFixtureFactDay(t, p.admin, time.Now().UTC().AddDate(0, 0, -n*10))
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,now()-n*interval '10 days','navigation','chatgpt.com','chrome','browser','observed',1,0,'normal' FROM generate_series(0,5)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT organization_id,id,occurred_at+interval '1 hour','browser',repeat('a',64),device_id,id,'observe','prepared','[]',now()+interval '1 day' FROM shadow_events WHERE id IN (SELECT lpad(n::text,32,'0')::uuid FROM generate_series(0,5)n)`); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(d) ORDER BY id)::text FROM dlp_decisions d`).Scan(&data); err != nil {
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
	if err = initializeDLPStorage(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT UPDATE ON dlp_decisions TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `UPDATE dlp_decisions SET delivery='observed'`)
	blocked.Rollback(ctx)
	var fence *pgconn.PgError
	if !errors.As(err, &fence) || fence.ConstraintName != "milvago_partition_ready" {
		t.Fatal("runtime bypassed DLP migration fence", err)
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "dlp_decisions", role); err != nil {
		t.Fatal(err)
	}
	if done, err := factStorageCopyBatch(ctx, p.admin, "dlp_decisions", 2); err != nil || done {
		t.Fatal("DLP copy lost its partial checkpoint", done, err)
	}
	if err = cutoverDLPStorage(ctx, p.admin, role); err == nil {
		t.Fatal("partial DLP copy became authoritative")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = factStorageCopyBatch(canceled, p.admin, "dlp_decisions", 2); !errors.Is(err, context.Canceled) {
		t.Fatal("DLP copy ignored cancellation", err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_dlp_reference(organization_id uuid,id uuid,FOREIGN KEY(organization_id,id) REFERENCES public.dlp_decisions(organization_id,id))`); err != nil {
		t.Fatal(err)
	}
	if err = resumeDLPStorage(ctx, p.admin, role, 1); err == nil {
		t.Fatal("DLP cutover discarded unknown incoming reference")
	}
	if read() != before {
		t.Fatal("refused DLP cutover changed source bytes")
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_dlp_reference`); err != nil {
		t.Fatal(err)
	}
	if err = resumeDLPStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal(err)
	}
	if read() != before {
		t.Fatal("DLP cutover changed original decision or event timestamps")
	}
	if err = resumeDLPStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal("DLP migration was not restartable", err)
	}
	var copied int
	var ready, archive bool
	if err = p.admin.QueryRow(ctx, `SELECT copied_rows::int,public.milvago_dlp_storage_ready(),to_regclass('milvago_legacy.dlp_decisions') IS NOT NULL FROM milvago_storage.temporal_backfills WHERE relation='dlp_decisions'`).Scan(&copied, &ready, &archive); err != nil || copied != 6 || !ready || archive {
		t.Fatal("DLP cutover checkpoint or archive is inconsistent", copied, ready, archive, err)
	}
	var foreignKeys int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='public.dlp_decisions'::regclass AND contype='f' AND conparentid=0`).Scan(&foreignKeys); err != nil || foreignKeys != 3 {
		t.Fatal("DLP migration copied generated leaf references as logical foreign keys", foreignKeys, err)
	}
	if tag, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT organization_id,gen_random_uuid(),occurred_at+interval '2 days',channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at FROM dlp_decisions WHERE id='00000000-0000-0000-0000-000000000000' ON CONFLICT DO NOTHING`); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("partition date bypassed the event/policy unique key", tag, err)
	}
}

func TestDLPStorageReadinessAndRetiredDecisionReceipt(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := p.admin.Exec(ctx, `DROP TABLE milvago_storage.dlp_decisions_d`+now.Format("20060102")); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("missing DLP day was ready")
	}
	if err := maintainFuturePartitions(ctx, p.admin, now); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err != nil {
		t.Fatal("DLP preparation did not restore readiness", err)
	} else {
		pool.Close()
	}
	old := now.AddDate(0, 0, -1096)
	day := time.Date(old.Year(), old.Month(), old.Day(), 0, 0, 0, 0, time.UTC)
	if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	id := "d0000000-0000-4000-8000-000000000001"
	insert := `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) VALUES($1,$2,$3,'browser',repeat('a',64),'observe','unknown','[]',now()+interval '1 day') ON CONFLICT DO NOTHING`
	if _, err := p.admin.Exec(ctx, insert, p.org, id, old); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "dlp_decisions", day, now.AddDate(0, 0, -1095)); err != nil || !done {
		t.Fatal("DLP physical retirement failed", done, err)
	}
	if tag, err := p.admin.Exec(ctx, insert, p.org, id, now); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("retired DLP identity was recreated under another date", tag, err)
	}
	var receipts, audits int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM dlp_registry WHERE id=$1),(SELECT count(*) FROM audit WHERE action='retention.partition.drop' AND target='dlp_decisions')`, id).Scan(&receipts, &audits); err != nil || receipts != 1 || audits != 1 {
		t.Fatal("DLP retirement lost its identity receipt or audit", receipts, audits, err)
	}
}

func TestDLPDecisionLookupResumesAcrossHashPartitions(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := t.Context()
	const name = "dlp_link_decision"
	ready := func() {
		t.Helper()
		var valid bool
		if err := p.admin.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND i.indislive
 AND i.indrelid='public.dlp_event_links'::regclass
 AND pg_get_indexdef(i.indexrelid,1,true)='id' AND pg_get_indexdef(i.indexrelid,2,true)='organization_id'
 AND i.indnatts=2 AND i.indpred IS NULL
 AND (SELECT count(*)=16 AND count(DISTINCT l.indrelid)=16
      AND bool_and(l.indisvalid AND l.indisready AND l.indislive AND links.inhparent=i.indrelid)
      FROM pg_inherits h JOIN pg_index l ON l.indexrelid=h.inhrelid
      JOIN pg_inherits links ON links.inhrelid=l.indrelid WHERE h.inhparent=i.indexrelid)
 FROM pg_index i WHERE i.indexrelid=to_regclass('public.dlp_event_links_decision_lookup')`).Scan(&valid); err != nil || !valid {
			t.Fatal("DLP decision lookup does not cover all sixteen partitions", valid, err)
		}
	}
	ready()
	// Represent an installation from before this index, then interrupt preparation
	// after one leaf. The ordinary startup path must resume the remaining work.
	if _, err := p.admin.Exec(ctx, "DROP INDEX public.dlp_event_links_decision_lookup"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, name)
		if err != nil || pass.Ready {
			t.Fatal("expected a partial DLP index build", pass, err)
		}
		if pass.Attached {
			break
		}
	}
	var attached int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits
 WHERE inhparent='public.dlp_event_links_decision_lookup'::regclass`).Scan(&attached); err != nil || attached != 1 {
		t.Fatal("DLP source index did not preserve the first leaf", attached, err)
	}
	if err := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 1); err != nil {
		t.Fatal(err)
	}
	ready()
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, name); err != nil || !pass.Ready || pass.Built || pass.Attached {
		t.Fatal("DLP index preparation did not converge", pass, err)
	}
	if _, err := prepareReadmodelSourceIndexBatch(ctx, p.a.db, name); err == nil {
		t.Fatal("runtime role obtained DLP index maintenance authority")
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.dlp_event_links_decision_lookup;
 CREATE INDEX dlp_event_links_decision_lookup ON public.dlp_event_links(organization_id,id)`); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, name); err == nil {
		t.Fatal("wrong DLP index key order accepted")
	}
}
