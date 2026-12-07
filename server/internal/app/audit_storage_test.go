package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func flattenAuditStorageFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.privacy_audit_outbox DROP CONSTRAINT privacy_audit_fact_time_fk;
ALTER TABLE public.audit SET SCHEMA milvago_legacy;
CREATE TABLE public.audit(LIKE milvago_legacy.audit INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE);
ALTER TABLE public.audit ADD PRIMARY KEY(id); CREATE UNIQUE INDEX audit_organization_id ON public.audit(organization_id,id);
ALTER TABLE public.audit ADD FOREIGN KEY(organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE;
INSERT INTO public.audit SELECT * FROM milvago_legacy.audit; DROP TABLE milvago_legacy.audit;
ALTER TABLE public.audit ENABLE ROW LEVEL SECURITY; ALTER TABLE public.audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON public.audit USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
ALTER TABLE public.privacy_audit_outbox ADD FOREIGN KEY(organization_id,audit_id) REFERENCES public.audit(organization_id,id) ON DELETE CASCADE;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_audit_change();
UPDATE milvago_storage.temporal_backfills SET copied_rows=0,cursor_set=false,detail_key='',copy_complete=false,complete=false,organization_id='00000000-0000-0000-0000-000000000000',device_id='00000000-0000-0000-0000-000000000000',event_id='00000000-0000-0000-0000-000000000000' WHERE relation='audit'`); err != nil {
		t.Fatal(err)
	}
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if err = initializeAuditRegistry(ctx, tx, role); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,DELETE ON public.audit TO `+role); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestAuditStorageMonthlyCopyKeepsAppendOnlyAndOutbox(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	flattenAuditStorageFixture(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO audit(organization_id,id,occurred_at,actor,action,target)
 SELECT $1,lpad(n::text,32,'0')::uuid,CASE WHEN n=6 THEN '2024-02-29T12:00:00Z'::timestamptz ELSE now()-n*interval '30 days' END,'synthetic','synthetic.monthly','fixture' FROM generate_series(0,6)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) SELECT organization_id,id,'synthetic-key' FROM audit WHERE id IN (SELECT lpad(n::text,32,'0')::uuid FROM generate_series(0,6)n)`); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var data string
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object('audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit a),'outbox',(SELECT jsonb_agg(to_jsonb(q) ORDER BY audit_id) FROM privacy_audit_outbox q))::text`).Scan(&data); err != nil {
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
	if err = initializeAuditStorage(ctx, tx, role); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT INSERT ON audit TO `+role); err != nil {
		t.Fatal(err)
	}
	blocked, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = blocked.Exec(ctx, `INSERT INTO audit(organization_id,actor,action,target) VALUES($1,'synthetic','synthetic.blocked','fixture')`, p.org)
	blocked.Rollback(ctx)
	var fence *pgconn.PgError
	if !errors.As(err, &fence) || fence.ConstraintName != "milvago_partition_ready" {
		t.Fatal("runtime bypassed monthly audit copy fence", err)
	}
	if err = prepareFactStorageCopy(ctx, p.admin, "audit", role); err != nil {
		t.Fatal(err)
	}
	if done, err := factStorageCopyBatch(ctx, p.admin, "audit", 2); err != nil || done {
		t.Fatal("audit copy did not retain its partial checkpoint", done, err)
	}
	if err = cutoverAuditStorage(ctx, p.admin, role); err == nil {
		t.Fatal("partial audit copy became live")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = factStorageCopyBatch(canceled, p.admin, "audit", 2); !errors.Is(err, context.Canceled) {
		t.Fatal("audit copy ignored cancellation", err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_audit_reference(id uuid REFERENCES public.audit(id))`); err != nil {
		t.Fatal(err)
	}
	if err = resumeAuditStorage(ctx, p.admin, role, 1); err == nil {
		t.Fatal("audit copy discarded an unknown incoming reference")
	}
	if read() != before {
		t.Fatal("refused audit cutover changed source bytes")
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_audit_reference`); err != nil {
		t.Fatal(err)
	}
	if err = resumeAuditStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal(err)
	}
	if read() != before {
		t.Fatal("monthly cutover changed audit or outbox bytes")
	}
	if err = resumeAuditStorage(ctx, p.admin, role, 1); err != nil {
		t.Fatal("monthly audit migration was not idempotent", err)
	}
	var ready, archive bool
	if err = p.admin.QueryRow(ctx, `SELECT public.milvago_audit_storage_ready(),to_regclass('milvago_legacy.audit') IS NOT NULL`).Scan(&ready, &archive); err != nil || !ready || archive {
		t.Fatal("monthly audit remained incomplete or archived", ready, archive, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE audit SET actor='tampered' WHERE id='00000000-0000-0000-0000-000000000000'`); err == nil {
		t.Fatal("monthly partitioning weakened audit append-only enforcement")
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM audit WHERE id='00000000-0000-0000-0000-000000000000'`); err == nil {
		t.Fatal("monthly partitioning allowed unauthorised audit deletion")
	}
	var bound string
	if err = p.admin.QueryRow(ctx, `SELECT pg_get_expr(relpartbound,oid) FROM pg_class WHERE oid='milvago_storage.audit_m202402'::regclass`).Scan(&bound); err != nil || bound != "FOR VALUES FROM ('2024-02-01 00:00:00+00') TO ('2024-03-01 00:00:00+00')" {
		t.Fatal("leap-year audit month has incorrect bounds", bound, err)
	}
}

func TestAuditStorageReadinessAndPhysicalRetention(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	current := pgx.Identifier{"milvago_storage", "audit_m" + now.Format("200601")}.Sanitize()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit DETACH PARTITION `+current+`; DROP TABLE `+current); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err == nil {
		pool.Close()
		t.Fatal("runtime accepted a missing audit month")
	}
	if err := maintainFuturePartitions(ctx, p.admin, now); err != nil {
		t.Fatal(err)
	}
	if pool, err := OpenRuntimeDatabase(ctx, p.a.config); err != nil {
		t.Fatal("audit month repair did not restore readiness", err)
	} else {
		pool.Close()
	}
	cutoff := now.AddDate(0, 0, -1095)
	old := time.Date(cutoff.Year(), cutoff.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -2, 0)
	if err := prepareFactStorageDay(ctx, p.admin, "audit", old); err != nil {
		t.Fatal(err)
	}
	id := "b0000000-0000-4000-8000-000000000001"
	if _, err := p.admin.Exec(ctx, `INSERT INTO audit(organization_id,id,occurred_at,actor,action,target) VALUES($1,$2,$3,'synthetic','synthetic.old','fixture')`, p.org, id, old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) VALUES($1,$2,'synthetic-key')`, p.org, id); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_month_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN IF NEW.action='retention.partition.drop' AND NEW.target='audit' THEN RAISE EXCEPTION 'synthetic monthly audit failure'; END IF; RETURN NEW; END $f$;
CREATE TRIGGER fail_month_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_month_audit()`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "audit", old, cutoff); err != nil || done {
		t.Fatal("audit relay cleanup entered the source DDL transaction", done, err)
	}
	var purged int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'sensitive_outbox')::integer),0) FROM audit WHERE action='retention.purge'`).Scan(&purged); err != nil || purged != 1 {
		t.Fatal("committed relay cleanup lacks its audit", purged, err)
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "audit", old, cutoff); err == nil {
		t.Fatal("monthly retirement ignored an audit failure")
	}
	var facts, queued int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit WHERE id=$1),(SELECT count(*) FROM privacy_audit_outbox WHERE audit_id=$1)`, id).Scan(&facts, &queued); err != nil || facts != 1 || queued != 0 {
		t.Fatal("failed monthly audit changed source or restored committed relay work", facts, queued, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_month_audit ON public.audit; DROP FUNCTION public.fail_month_audit()`); err != nil {
		t.Fatal(err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var receipts, audits int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit WHERE id=$1),(SELECT count(*) FROM privacy_audit_outbox WHERE audit_id=$1),(SELECT count(*) FROM audit_registry WHERE id=$1),(SELECT count(*) FROM audit WHERE action='retention.partition.drop' AND target='audit')`, id).Scan(&facts, &queued, &receipts, &audits); err != nil || facts != 0 || queued != 0 || receipts != 1 || audits != 1 {
		t.Fatal("monthly retention lost integrity or audit", facts, queued, receipts, audits, err)
	}
	if _, err := retireFactGroupDay(ctx, p.admin, "audit", time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC), now.AddDate(0, 1, 0)); err == nil {
		t.Fatal("caller cutoff bypassed the audit retention floor")
	}
}

func TestAuditStorageRetirementDrainsOutboxInBoundedBatches(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -1095)
	old := time.Date(cutoff.Year(), cutoff.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -2, 0)
	if err := prepareFactStorageDay(ctx, p.admin, "audit", old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO audit(organization_id,id,occurred_at,actor,action,target) SELECT $1,md5('synthetic-audit-drain/'||n)::uuid,$2,'synthetic','synthetic.drain','fixture' FROM generate_series(1,5001)n`, p.org, old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO privacy_audit_outbox(organization_id,audit_id,configuration_key) SELECT organization_id,id,'synthetic-key' FROM audit WHERE action='synthetic.drain'`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "audit", old, cutoff); err != nil || done {
		t.Fatal("audit outbox drain was unbounded or dropped referenced facts", done, err)
	}
	var queued, facts int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM privacy_audit_outbox),(SELECT count(*) FROM audit WHERE action='synthetic.drain')`).Scan(&queued, &facts); err != nil || queued != 1 || facts != 5001 {
		t.Fatal("audit drain did not retain its batch checkpoint", queued, facts, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "audit", old, cutoff); err != nil || done {
		t.Fatal("last relay cleanup entered the source DDL transaction", done, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM privacy_audit_outbox),(SELECT count(*) FROM audit WHERE action='synthetic.drain')`).Scan(&queued, &facts); err != nil || queued != 0 || facts != 5001 {
		t.Fatal("last committed relay batch changed source facts", queued, facts, err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "audit", old, cutoff); err != nil || !done {
		t.Fatal("audit outbox drain did not complete on restart", done, err)
	}
	var audited int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'sensitive_outbox')::int),0) FROM audit WHERE action='retention.purge'`).Scan(&audited); err != nil || audited != 5001 {
		t.Fatal("audit outbox purge does not match its audit", audited, err)
	}
}
