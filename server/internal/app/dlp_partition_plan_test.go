package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestDLPStoragePointReadsPruneHistoricalDecisionDate(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().AddDate(0, 0, -20)
	for n := 0; n <= 30; n++ {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", time.Now().UTC().AddDate(0, 0, -n)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET kind='prompt',action='observed' WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at) VALUES($1,gen_random_uuid(),$4,'browser',repeat('a',64),$2,$3,'observe','prepared','[{"outcome":"prepared"}]',now()+interval '1 hour')`, p.org, p.device, p.event, at); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		anchor, err := retainedEventAnchor(ctx, tx, p.org, p.device, p.event)
		if err != nil || anchor == nil {
			t.Fatal("retained source anchor missing", anchor, err)
		}
		query := `SELECT ` + dlpTraceProjection + ` FROM (VALUES($1::uuid,$2::uuid,$3::uuid)) e(organization_id,device_id,id)`
		checkTrace := func(expected string) {
			t.Helper()
			var raw []byte
			if err := tx.QueryRow(ctx, query, p.org, p.device, p.event).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var value struct{ Delivery string }
			if err := json.Unmarshal(raw, &value); err != nil || value.Delivery != expected {
				t.Fatal("point lookup changed frozen evidence", value, err)
			}
		}
		checkTrace("prepared")
		var completed int
		if err = tx.QueryRow(ctx, dlpCompletionSQL, p.org, p.device, p.event, *anchor).Scan(&completed); err != nil || completed != 1 {
			t.Fatal("date-pruned completion failed", mode, completed, err)
		}
		checkTrace("observed")
		// EXPLAIN cannot show the dynamic statements inside PL/pgSQL. Check
		// their actual retained relation locks, not just visible plan children.
		for _, family := range []string{"shadow_events", "dlp_decisions"} {
			var tables int
			if err = tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN ('r','p') AND n.nspname IN ('public','milvago_storage')
 AND (c.relname=$1 OR c.relname LIKE $1||'_d%')`, family).Scan(&tables); err != nil || tables != 2 {
				t.Fatal("point evidence locked historical source tables", mode, family, tables, err)
			}
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDLPStorageCompletionPointGuardsAndEmptyEvidence(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy)
 SELECT $1,repeat(c,64),'{}' FROM (VALUES('a'),('b')) v(c) ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1,gen_random_uuid(),now(),'browser',repeat(c,64),$2,$3,'observe',delivery,'[]',now()+interval '1 hour'
 FROM (VALUES('a','prepared'),('b','cancelled')) v(c,delivery)`, p.org, p.device, p.event); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	at, err := retainedEventAnchor(ctx, tx, p.org, p.device, p.event)
	if err != nil || at == nil {
		t.Fatal("missing source anchor", at, err)
	}
	check := func(anchor time.Time, want int) {
		t.Helper()
		var changed int
		if err := tx.QueryRow(ctx, dlpCompletionSQL, p.org, p.device, p.event, anchor).Scan(&changed); err != nil || changed != want {
			t.Fatal("completion violated its evidence guard", changed, want, err)
		}
	}
	check(at.Add(time.Second), 0)
	if _, err = tx.Exec(ctx, `UPDATE shadow_events SET kind='prompt',action='blocked' WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, p.org, p.device, p.event, *at); err != nil {
		t.Fatal(err)
	}
	check(*at, 0)
	if _, err = tx.Exec(ctx, `UPDATE shadow_events SET action='observed' WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, p.org, p.device, p.event, *at); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','d9300000-0000-4000-8000-000000000099',true)`); err != nil {
		t.Fatal(err)
	}
	check(*at, 0)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	check(*at, 1)
	check(*at, 0)
	var observed, cancelled int
	if err = tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE delivery='observed' AND decisions='[]'),count(*) FILTER(WHERE delivery='cancelled')
 FROM public.retained_dlp_decisions($1,$2,$3)`, p.org, p.device, p.event).Scan(&observed, &cancelled); err != nil || observed != 1 || cancelled != 1 {
		t.Fatal("completion changed cancelled evidence or an empty array", observed, cancelled, err)
	}
}
