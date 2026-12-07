package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func seedDLPMatchReceipt(t *testing.T, p *projectionFixture, at time.Time, fingerprint string, decisions string) {
	t.Helper()
	ctx := context.Background()
	if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,$2,'{}') ON CONFLICT DO NOTHING`, p.org, fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),$4,'browser',$5,$2,$3,'observe','observed',$6::jsonb,now()+interval '1 hour')`, p.org, p.device, p.event, at, fingerprint, decisions); err != nil {
		t.Fatal(err)
	}
}

func TestDLPMatchReadsLiteralRegexAndSameDecisionAgreeWithSource(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	seedDLPMatchReceipt(t, p, time.Now().UTC().Add(-48*time.Hour), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", `[{"rule_id":"one","mode":"active","consequence":"observe","outcome":"matched"},{"rule_id":"two","mode":"simulation","consequence":"block","outcome":"blocked"}]`)
	seedDLPMatchReceipt(t, p, time.Now().UTC().Add(-72*time.Hour), "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", `[null,"synthetic",{"rule_id":123,"mode":"active","outcome":"matched"}]`)
	cases := []struct {
		criteria  string
		patterns  []string
		any, want bool
	}{
		{`{"rule_id":"one","mode":"active"}`, []string{}, false, true},
		{`{"rule_id":"one","outcome":"blocked"}`, []string{}, false, false},
		{`{"rule_id":"^ONE$","mode":"active"}`, []string{"rule_id"}, false, true},
		{`{"rule_id":"^one$","outcome":"^blocked$"}`, []string{"rule_id", "outcome"}, false, false},
		{`{"rule_id":"^never$","outcome":"^blocked$"}`, []string{"rule_id", "outcome"}, true, true},
		{`{"rule_id":"never","outcome":"blocked"}`, []string{}, true, true},
		{`{"rule_id":"x' OR true --"}`, []string{}, false, false},
		{`{"rule_id":"123"}`, []string{}, false, false},
		{`{"rule_id":"123","mode":"^active$"}`, []string{"mode"}, false, true},
	}
	for _, c := range cases {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		var actual, oracle bool
		if err := tx.QueryRow(ctx, `SELECT public.retained_dlp_matches($1,$2,$3,$4::jsonb,$5::text[],$6),EXISTS(
 SELECT 1 FROM public.retained_dlp_decisions($1,$2,$3) d
 WHERE d.expires_at>now() AND CASE WHEN cardinality($5::text[])=0 AND NOT $6 THEN d.decisions @> jsonb_build_array($4::jsonb)
 ELSE EXISTS(SELECT 1 FROM jsonb_array_elements(d.decisions) item WHERE CASE WHEN $6
 THEN EXISTS(SELECT 1 FROM jsonb_each_text($4::jsonb) c(key,value) WHERE CASE WHEN c.key=ANY($5::text[]) THEN item->>c.key ~* c.value ELSE item->>c.key=c.value END)
 ELSE NOT EXISTS(SELECT 1 FROM jsonb_each_text($4::jsonb) c(key,value) WHERE NOT coalesce(CASE WHEN c.key=ANY($5::text[]) THEN item->>c.key ~* c.value ELSE item->>c.key=c.value END,false)) END) END)`, p.org, p.device, p.event, c.criteria, c.patterns, c.any).Scan(&actual, &oracle); err != nil || actual != c.want || actual != oracle {
			t.Fatal(c, actual, oracle, err)
		}
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=now()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var matched bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_dlp_matches($1,$2,$3,'{"rule_id":"one"}','{}',false)`, p.org, p.device, p.event).Scan(&matched); err != nil || matched {
		t.Fatal("expired evidence matched", matched, err)
	}
}

func TestDLPMatchReadsStopBeforeOtherHistoricalPartitions(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for day := 1; day <= 40; day++ {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", time.Now().UTC().AddDate(0, 0, -day)); err != nil {
			t.Fatal(err)
		}
	}
	for n, fingerprint := range []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"} {
		seedDLPMatchReceipt(t, p, time.Now().UTC().AddDate(0, 0, -n-2), fingerprint, `[{"rule_id":"same","mode":"active","outcome":"matched"}]`)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, patterns := range []string{"{}", "{rule_id}"} {
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			var matched bool
			if err := tx.QueryRow(ctx, `SELECT public.retained_dlp_matches($1,$2,$3,'{"rule_id":"same"}',$4::text[],false)`, p.org, p.device, p.event, patterns).Scan(&matched); err != nil || !matched {
				t.Fatal(mode, matched, err)
			}
			var leaves int
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid() AND c.relkind='r' AND c.relname LIKE 'dlp_decisions_d%'`).Scan(&leaves); err != nil || leaves != 1 {
				t.Fatal("Boolean matcher resolved more than its first matching receipt", mode, patterns, leaves, err)
			}
			// The previous set-returning reader must materialize both receipts first.
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.retained_dlp_decisions($1,$2,$3) d WHERE d.expires_at>now() AND d.decisions @> '[{"rule_id":"same"}]')`, p.org, p.device, p.event).Scan(&matched); err != nil || !matched {
				t.Fatal(matched, err)
			}
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid() AND c.relkind='r' AND c.relname LIKE 'dlp_decisions_d%'`).Scan(&leaves); err != nil || leaves != 2 {
				t.Fatal("raw control did not expose both materialized receipts", leaves, err)
			}
			rollbackReadmodelWork(tx)
		}
	}
}

func TestDLPMatchReadsRejectMalformedScopeAndContractDrift(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, c := range []struct{ criteria, patterns string }{
		{`[]`, `{}`}, {`{}`, `{}`}, {`{"unknown":"x"}`, `{}`}, {`{"rule_id":null}`, `{}`},
		{`{"rule_id":""}`, `{}`}, {`{"rule_id":"one"}`, `{mode}`}, {`{"rule_id":"one"}`, `{rule_id,rule_id}`},
		{`{"rule_id":"one"}`, `{NULL}`}, {`{"rule_id":"one"}`, `[0:0]={rule_id}`},
	} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		_, err = tx.Exec(ctx, `SELECT public.retained_dlp_matches($1,$2,$3,$4::jsonb,$5::text[],false)`, p.org, p.device, p.event, c.criteria, c.patterns)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "22023" {
			t.Fatal(c, err)
		}
		rollbackReadmodelWork(tx)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	_, err = tx.Exec(ctx, `SELECT public.retained_dlp_matches('d4380000-0000-4000-8000-000000000001',$1,$2,'{"rule_id":"x"}','{}',false)`, p.device, p.event)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("foreign tenant accepted", err)
	}
	rollbackReadmodelWork(tx)
	for _, ddl := range []string{
		`ALTER FUNCTION public.retained_dlp_matches(uuid,uuid,uuid,jsonb,text[],boolean) SET jit=on`,
		`GRANT EXECUTE ON FUNCTION public.retained_dlp_matches(uuid,uuid,uuid,jsonb,text[],boolean) TO PUBLIC`,
		`CREATE OR REPLACE FUNCTION public.retained_dlp_matches(requested_org uuid,requested_device uuid,requested_event uuid,criteria jsonb,patterns text[],match_any boolean) RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp SET plan_cache_mode=auto SET jit=off SET TimeZone='UTC' AS 'BEGIN RETURN true; END'`,
	} {
		owner, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(owner)
		if _, err := owner.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
		if err := requireDLPMatchReads(ctx, owner); err == nil {
			t.Fatal("incompatible DLP predicate passed admission")
		}
		rollbackReadmodelWork(owner)
	}
}

func TestDLPMatchReadsReadOnlyAndExpiredFirstReceiptRemainExact(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	seedDLPMatchReceipt(t, p, time.Now().UTC().Add(-24*time.Hour), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", `[{"rule_id":"one","mode":"active","outcome":"matched"}]`)
	seedDLPMatchReceipt(t, p, time.Now().UTC().Add(-48*time.Hour), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", `[{"rule_id":"two","mode":"active","outcome":"blocked"}]`)
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=now()-interval '1 second' WHERE organization_id=$1 AND policy_fingerprint=repeat('a',64)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := p.a.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var first, second bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_dlp_matches($1,$2,$3,'{"rule_id":"one"}','{}',false),public.retained_dlp_matches($1,$2,$3,'{"rule_id":"two"}','{}',false)`, p.org, p.device, p.event).Scan(&first, &second); err != nil || first || !second {
		t.Fatal(first, second, err)
	}
}
