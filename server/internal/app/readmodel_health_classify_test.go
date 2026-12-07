package app

import (
	"context"
	"testing"
)

func newHealthClassifyFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newHealthTotalsFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthClassify(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.classify_health_provider_reports(uuid,jsonb),
 public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func TestReadmodelHealthClassifyUsesObservationAndReceiptWindowsWithFrozenExpiry(t *testing.T) {
	p := newHealthClassifyFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('health-classify-'||n)::uuid,
 CASE WHEN n=3 THEN now()+interval '1 hour' ELSE now()-interval '1 hour' END,'synthetic-classified',7,
 now()-CASE n WHEN 2 THEN interval '3 days' WHEN 4 THEN interval '10 days' ELSE interval '30 minutes' END,
 CASE WHEN n=5 THEN now()-interval '1 minute' ELSE now()+interval '3 days' END,
 CASE WHEN n=5 THEN now()-interval '1 minute' ELSE now()+interval '3 days' END,1,2,3,4 FROM generate_series(1,5)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var keys []byte
	if err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at))
 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,$2::jsonb)`, p.org, keys).Scan(&changed); err != nil || changed != 5 {
		t.Fatal("health report states were not classified within their page", changed, err)
	}
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=5 AND count(*) FILTER(WHERE stream=1)=1 AND count(*) FILTER(WHERE stream=2)=1
 AND count(*) FILTER(WHERE stream=0)=3 AND bool_and(generation=1 AND isfinite(transition_at))
 AND bool_and(CASE WHEN report_id=md5('health-classify-3')::uuid THEN stream=0 AND transition_at=received_at
 WHEN report_id=md5('health-classify-4')::uuid THEN stream=0 AND transition_at>statement_timestamp()
 WHEN report_id=md5('health-classify-5')::uuid THEN stream=0 AND transition_at<=statement_timestamp() ELSE true END)
 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("health classification confused late observations, future receipts or frozen expiry", exact, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,$2::jsonb)`, p.org, keys).Scan(&changed); err != nil || changed != 0 {
		t.Fatal("clock movement rewrote unchanged scheduled states", changed, err)
	}
	// Aggregate hooks are a separate activation step; metadata alone is never
	// an assertion that source contributions have been published or covered.
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{})
}

func TestReadmodelHealthClassifyRejectsOversizedRetainedProviderFanout(t *testing.T) {
	p := newHealthClassifyFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-fanout-'||n,7,
 now()-interval '1 hour',now()+interval '1 day',now()+interval '1 day',1,2,3,4 FROM generate_series(1,129)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT health_classify_fanout`); err != nil {
		t.Fatal(err)
	}
	var changed int64
	if err := tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,jsonb_build_array(jsonb_build_object(
 'device',$2::uuid,'id','00000000-0000-0000-0000-000000000000','at',now()-interval '1 hour')))`, p.org, p.device).Scan(&changed); err == nil {
		t.Fatal("corrupt retained provider fanout was classified", changed)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_classify_fanout`); err != nil {
		t.Fatal(err)
	}
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=129 AND bool_and(generation=0 AND stream=0 AND transition_at='infinity'::timestamptz)
 FROM public.health_provider_observations WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("rejected provider fanout changed classification state", exact, err)
	}
}
