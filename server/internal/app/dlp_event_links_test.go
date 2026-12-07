package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func verifyDLPEventLinkStorage(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializeDLPEventLinks(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = validateDLPEventLinkReference(ctx, tx, "public"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDLPStorageEventLinksCachedSourceCascade(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)
	for n := 0; n <= 30; n++ {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", now.AddDate(0, 0, -n)); err != nil {
			t.Fatal(err)
		}
	}
	verifyDLPEventLinkStorage(t, p)
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	for n := range 8 {
		id := fmt.Sprintf("d9500000-0000-4000-8000-%012d", n)
		if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, id, now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),$4,'browser',repeat('a',64),$2,$3,'observe','prepared','[]',now()+interval '1 hour')`, p.org, p.device, id, now.AddDate(0, 0, -n)); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := p.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for n := range 8 {
		id := fmt.Sprintf("d9500000-0000-4000-8000-%012d", n)
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),set_config('plan_cache_mode','force_custom_plan',true)`, p.org); err != nil {
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, p.org, p.device, id, now.Add(-time.Hour)); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("source cascade did not remove its root", tag, err)
		}
		var decisions, links, tables int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_decisions($1,$2,$3)`, p.org, p.device, id).Scan(&decisions); err != nil || decisions != 0 {
			t.Fatal("source cascade retained decision evidence", decisions, err)
		}
		if err = tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid()
 AND c.relkind IN ('r','p') AND (c.relname='dlp_decisions' OR c.relname LIKE 'dlp_decisions_d%' OR c.relname='dlp_decisions_overflow')`).Scan(&tables); err != nil || tables > 2 {
			var locks []string
			_ = tx.QueryRow(ctx, `SELECT array_agg(DISTINCT n.nspname||'.'||c.relname||':'||l.mode) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.pid=pg_backend_pid()
 AND c.relkind IN ('r','p') AND (c.relname='dlp_decisions' OR c.relname LIKE 'dlp_decisions_d%' OR c.relname='dlp_decisions_overflow')`).Scan(&locks)
			t.Logf("cascade_locks=%v", locks)
			t.Fatal("cached native cascade opened historical decision tables", n, tables, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1 AND event_id=$2`, p.org, id).Scan(&links); err != nil || links != 0 {
			t.Fatal("completed cascade retained a live link", links, err)
		}
		t.Logf("native_link_cascade pass=%d decision_tables=%d", n, tables)
	}
}

func TestDLPStorageEventLinksAtomicReplayAndIsolation(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour)
	event := "00000000-0000-0000-0000-000000000000"
	decision := "d9510000-0000-4000-8000-000000000001"
	if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, event, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,$2,$5,'browser',repeat('a',64),$3,$4,'observe','prepared','[]',now()+interval '1 hour')`
	counts := func(wantFacts, wantLinks, wantReceipts int) {
		t.Helper()
		var facts, links, receipts int
		if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.dlp_decisions WHERE organization_id=$1),
 (SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1),(SELECT count(*) FROM public.dlp_registry WHERE organization_id=$1)`, p.org).Scan(&facts, &links, &receipts); err != nil || facts != wantFacts || links != wantLinks || receipts != wantReceipts {
			t.Fatal("DLP link atomic state differs", facts, links, receipts, err)
		}
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, insert, p.org, decision, p.device, event, at); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	counts(0, 0, 0)
	if _, err = p.admin.Exec(ctx, insert, p.org, decision, p.device, event, at); err != nil {
		t.Fatal(err)
	}
	counts(1, 1, 1)
	if tag, err := p.admin.Exec(ctx, insert, p.org, decision, p.device, event, at); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("DLP replay escaped its stable receipt", tag, err)
	}
	counts(1, 1, 1)
	for _, query := range []string{`SELECT * FROM public.dlp_event_links`, `SELECT * FROM milvago_storage.dlp_event_links_h00`, `SELECT public.bind_dlp_event_link()`, `SELECT public.cleanup_dlp_event_link()`} {
		if _, err := p.a.db.Exec(ctx, query); err == nil {
			t.Fatal("runtime acquired private DLP link authority", query)
		}
	}
	tx, err = tenantTx(ctx, p.admin, "d9510000-0000-4000-8000-000000000002")
	if err != nil {
		t.Fatal(err)
	}
	var hidden int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.dlp_event_links`).Scan(&hidden); err != nil || hidden != 0 {
		_ = tx.Rollback(ctx)
		t.Fatal("DLP link leaked across organizations", hidden, err)
	}
	_ = tx.Rollback(ctx)
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.dlp_decisions WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, decision, at); err != nil {
		t.Fatal(err)
	}
	counts(0, 0, 1)
	if tag, err := p.admin.Exec(ctx, insert, p.org, decision, p.device, event, at); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("purged DLP replay recreated evidence or a link", tag, err)
	}
	counts(0, 0, 1)
	if _, err = p.admin.Exec(ctx, insert, p.org, "d9510000-0000-4000-8000-000000000003", p.device, "d9510000-0000-4000-8000-000000000004", at); err == nil {
		t.Fatal("DLP link accepted a missing source")
	}
	counts(0, 0, 1)
	if _, err = p.admin.Exec(ctx, insert, p.org, "d9510000-0000-4000-8000-000000000005", nil, nil, at); err != nil {
		t.Fatal("standalone DLP acquired a mandatory source", err)
	}
	counts(1, 0, 2)
}

func TestDLPStorageEventLinksPartitionDropAndGCAudit(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -1096)
	day := time.Date(old.Year(), old.Month(), old.Day(), 0, 0, 0, 0, time.UTC)
	event := "d9520000-0000-4000-8000-000000000001"
	decision := "d9520000-0000-4000-8000-000000000002"
	if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, event, now); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,$2,$5,'browser',repeat('a',64),$3,$4,'observe','prepared','[]',now()+interval '1 hour')`, p.org, decision, p.device, event, old); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "dlp_decisions", day, now.AddDate(0, 0, -1095)); err != nil || !done {
		t.Fatal("DLP native reference blocked physical retirement", done, err)
	}
	var links int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1`, p.org).Scan(&links); err != nil || links != 1 {
		t.Fatal("partition DROP unexpectedly ran row cleanup", links, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_link_gc_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action='retention.purge' THEN RAISE EXCEPTION 'synthetic link audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER fail_link_gc_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_link_gc_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := purgeExpiredDLPEventLinks(ctx, p.admin); err == nil {
		t.Fatal("DLP link GC committed without its audit")
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1`, p.org).Scan(&links); err != nil || links != 1 {
		t.Fatal("failed audit lost link GC work", links, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_link_gc_audit ON public.audit; DROP FUNCTION public.fail_link_gc_audit()`); err != nil {
		t.Fatal(err)
	}
	if removed, err := purgeExpiredDLPEventLinks(ctx, p.admin); err != nil || removed != 1 {
		t.Fatal("orphan link GC did not resume", removed, err)
	}
	var sources, receipts, audits int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE organization_id=$1 AND id=$2),
 (SELECT count(*) FROM dlp_registry WHERE organization_id=$1 AND id=$3),
 (SELECT count(*) FROM audit WHERE organization_id=$1 AND details->>'dlp_event_links'='1')`, p.org, event, decision).Scan(&sources, &receipts, &audits); err != nil || sources != 1 || receipts != 1 || audits != 1 {
		t.Fatal("link GC changed retained source, replay receipt or audit", sources, receipts, audits, err)
	}
	if removed, err := purgeExpiredDLPEventLinks(ctx, p.admin); err != nil || removed != 0 {
		t.Fatal("link GC restart was not idempotent", removed, err)
	}
}

func TestDLPStorageEventLinksValidateDefinitionsAndPreserveVacuum(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE milvago_storage.dlp_event_links_h00 SET(autovacuum_vacuum_scale_factor=0.002)`); err != nil {
		t.Fatal(err)
	}
	verifyDLPEventLinkStorage(t, p)
	var preserved bool
	if err := p.admin.QueryRow(ctx, `SELECT 'autovacuum_vacuum_scale_factor=0.002'=ANY(reloptions) FROM pg_class WHERE oid='milvago_storage.dlp_event_links_h00'::regclass`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("DLP link restart reset operator vacuum tuning", preserved, err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions DISABLE TRIGGER zz_bind_dlp_event_link`); err != nil {
		t.Fatal(err)
	}
	if err = validateDLPEventLinkReference(ctx, tx, "public"); err == nil {
		t.Fatal("DLP restart accepted a disabled link guard")
	}
	if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions ENABLE TRIGGER zz_bind_dlp_event_link;
 DROP INDEX public.dlp_event_links_source_time; CREATE INDEX dlp_event_links_source_time ON public.dlp_event_links(organization_id,id)`); err != nil {
		t.Fatal(err)
	}
	if err = initializeDLPEventLinks(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err == nil {
		t.Fatal("DLP restart accepted an incompatible link range index")
	}
}
