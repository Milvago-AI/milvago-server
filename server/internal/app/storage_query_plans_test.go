package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestServingPoolTenantPlansRemainTransactionLocal(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `SET plan_cache_mode=force_generic_plan`); err != nil {
		t.Fatal(err)
	}
	for _, plain := range []bool{false, true} {
		work := ctx
		if plain {
			work = context.WithValue(work, partitionFreeDeviceSetupKey{}, true)
		}
		tx, err := tenantTx(work, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		var mode, tenant string
		if err = tx.QueryRow(ctx, `SELECT current_setting('plan_cache_mode'),current_setting('milvago.organization_id')`).Scan(&mode, &tenant); err != nil || tenant != p.org || (!plain && mode != "force_custom_plan") || (plain && mode != "force_generic_plan") {
			tx.Rollback(ctx)
			t.Fatal("tenant plan mode did not match its partitioned work", plain, mode, tenant, err)
		}
		if plain {
			if err = boundStorageTransaction(ctx, tx); err != nil {
				tx.Rollback(ctx)
				t.Fatal(err)
			}
			if err = tx.QueryRow(ctx, `SHOW plan_cache_mode`).Scan(&mode); err != nil || mode != "force_custom_plan" {
				tx.Rollback(ctx)
				t.Fatal("storage job kept unsafe generic source plans", mode, err)
			}
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err = p.admin.QueryRow(ctx, `SHOW plan_cache_mode`).Scan(&mode); err != nil || mode != "force_generic_plan" {
			t.Fatal("transaction plan mode leaked to the next pool user", mode, err)
		}
	}
}

func TestHeartbeatEmptyDetectorReportsNeedNoPolicyRead(t *testing.T) {
	a := &App{}
	r := httptest.NewRequest("POST", "/v2/heartbeat", nil)
	for _, batches := range [][]DetectorBatch{nil, {}} {
		accepted, err := a.acceptDetectorHealth(r.Context(), nil, "", "", batches)
		if err != nil || accepted == nil || len(accepted) != 0 {
			t.Fatal("empty health report performed policy work or changed its JSON array", accepted, err)
		}
	}
	if _, err := a.acceptDetectorHealth(r.Context(), nil, "", "", make([]DetectorBatch, 9)); err == nil {
		t.Fatal("oversized health input bypassed its pre-query bound")
	}
}

func TestServingPoolIngestRestoresCustomBeforeTemporalWrites(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	cfg := x.f.a.db.Config().Copy()
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_generic_plan"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	x.f.a.db = pool
	if _, err = x.f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_fact_plan_guard() RETURNS trigger LANGUAGE plpgsql AS $guard$
 BEGIN IF current_setting('plan_cache_mode')<>'force_custom_plan' THEN RAISE EXCEPTION 'unsafe temporal plan mode'; END IF; RETURN NEW; END $guard$;
 CREATE TRIGGER synthetic_fact_plan_guard BEFORE INSERT ON public.shadow_events FOR EACH ROW EXECUTE FUNCTION public.synthetic_fact_plan_guard();
 CREATE TRIGGER synthetic_fact_plan_guard BEFORE INSERT ON public.shadow_content FOR EACH ROW EXECUTE FUNCTION public.synthetic_fact_plan_guard()`); err != nil {
		t.Fatal(err)
	}
	x.call(t, x.events[:1], 200)
	var facts, contents int
	if err = x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM shadow_events WHERE device_id=$1),(SELECT count(*) FROM shadow_content WHERE device_id=$1)`, x.device).Scan(&facts, &contents); err != nil || facts != 1 || contents != 1 {
		t.Fatal("ingestion did not retain the guarded fact and content", facts, contents, err)
	}
}

func TestServingPoolRetainedLocatorPrunesSourcePartitions(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	id := "d9000000-0000-4000-8000-000000000001"
	if _, err := p.admin.Exec(ctx, syntheticOutboxEventSQL, p.org, p.device, id, at); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var located time.Time
	if err = tx.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, p.org, p.device, id).Scan(&located); err != nil || !located.Equal(at) {
		t.Fatal("live fact locator changed its timestamp", located, err)
	}
	var tables int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND c.relkind IN ('r','p')
 AND n.nspname IN ('public','milvago_storage') AND c.relname LIKE 'shadow_events%'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables > 2 {
		t.Errorf("one retained event locator locked %d source relations", tables)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, p.org, p.device, id, at); err != nil {
		t.Fatal(err)
	}
	var missing *time.Time
	if err = tx.QueryRow(ctx, `SELECT public.retained_event_time($1,$2,$3)`, p.org, p.device, id).Scan(&missing); err != nil || missing != nil {
		t.Fatal("surviving receipt resurrected a purged fact locator", missing, err)
	}
}

func TestServingPoolRetainedAuditAndDLPCachedLocators(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Microsecond)
	auditAt := at.AddDate(0, 0, -800)
	auditID := "d9200000-0000-4000-8000-000000000001"
	decisionID := "d9200000-0000-4000-8000-000000000002"
	if _, err := p.admin.Exec(ctx, `INSERT INTO audit(organization_id,id,occurred_at,actor,action,target)
 VALUES($1,$2,$3,'synthetic','synthetic.locator','fixture')`, p.org, auditID, auditAt); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'browser',repeat('a',64),$4,$5,'observe','prepared','[]',now()+interval '1 day')`, p.org, decisionID, at, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	conn, err := p.a.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	// Use the same connection beyond PostgreSQL's five-execution cache
	// heuristic, and deliberately force a generic plan in the outer caller.
	for pass := range 8 {
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),set_config('plan_cache_mode','force_generic_plan',true)`, p.org); err != nil {
			t.Fatal(err)
		}
		var anchor time.Time
		var decisions int
		if err = tx.QueryRow(ctx, `SELECT public.retained_audit_time($1,$2)`, p.org, auditID).Scan(&anchor); err != nil || !anchor.Equal(auditAt) {
			t.Fatal("audit locator changed its retained timestamp", pass, anchor, err)
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_keys($1,$2,$3)`, p.org, p.device, p.event).Scan(&decisions); err != nil || decisions != 1 {
			t.Fatal("DLP locator changed its retained keys", pass, decisions, err)
		}
		var raw []byte
		if err = tx.QueryRow(ctx, `SELECT `+dlpTraceProjection+` FROM (VALUES($1::uuid,$2::uuid,$3::uuid)) e(organization_id,device_id,id)`, p.org, p.device, p.event).Scan(&raw); err != nil {
			t.Fatal("DLP projection failed its retained point lookup", err)
		}
		var trace struct{ Fingerprint, Delivery string }
		if err = json.Unmarshal(raw, &trace); err != nil || trace.Fingerprint != repeatForDLPTest("a") || trace.Delivery != "prepared" {
			t.Fatal("DLP projection changed its frozen evidence", trace, err)
		}
		for _, family := range []string{"audit", "dlp_decisions"} {
			var tables int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND l.mode='AccessShareLock' AND c.relkind IN ('r','p') AND n.nspname IN ('public','milvago_storage')
 AND (c.relname=$1 OR c.relname LIKE $1||'_d%' OR c.relname LIKE $1||'_m%')`, family).Scan(&tables); err != nil || tables > 2 {
				t.Fatal("cached locator opened historical source relations", pass, family, tables, err)
			}
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','d9200000-0000-4000-8000-000000000099',true)`); err != nil {
			t.Fatal(err)
		}
		var hidden *time.Time
		if err = tx.QueryRow(ctx, `SELECT public.retained_audit_time($1,$2)`, p.org, auditID).Scan(&hidden); err != nil || hidden != nil {
			t.Fatal("cached audit locator crossed its current tenant context", hidden, err)
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_keys($1,$2,$3)`, p.org, p.device, p.event).Scan(&decisions); err != nil || decisions != 0 {
			t.Fatal("cached DLP locator crossed its current tenant context", decisions, err)
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_decisions($1,$2,$3)`, p.org, p.device, p.event).Scan(&decisions); err != nil || decisions != 0 {
			t.Fatal("cached DLP evidence crossed its current tenant context", decisions, err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
