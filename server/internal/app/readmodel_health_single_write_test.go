package app

import (
	"context"
	"testing"
	"time"
)

func TestReadmodelHealthObservationDeltasSourcePublicationInsertsClassifiedRowsWithoutRewrite(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at,
		`[{"provider":"synthetic-single-write","navigations":3,"prompts_network":2,"prompts_dom":1}]`)
	tx, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = prepareHealthProviderPublication(ctx, tx, p.org); err != nil {
		t.Fatal(err)
	}
	var reports, candidates, completed int64
	if err = tx.QueryRow(ctx, `SELECT reports,candidates,completed FROM public.publish_health_projection_hours($1,$2::uuid[],$3::timestamptz[],32)`,
		p.org, []string{p.device}, []time.Time{at.Truncate(time.Hour)}).Scan(&reports, &candidates, &completed); err != nil || reports != 1 || candidates != 0 || completed != 1 {
		t.Fatal("single-write publication lost source custody", reports, candidates, completed, err)
	}
	var inserted, updated int64
	if err = tx.QueryRow(ctx, `SELECT coalesce(sum(n_tup_ins),0)::bigint,coalesce(sum(n_tup_upd),0)::bigint
 FROM pg_stat_xact_user_tables WHERE relid='public.health_provider_observations'::regclass
 OR relid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)`).Scan(&inserted, &updated); err != nil || inserted != 1 || updated != 0 {
		t.Fatal("fresh normalized publication rewrote its heap/index tuple", inserted, updated, err)
	}
	var exact bool
	if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND bool_and(generation=1 AND stream=1 AND transition_at=$2::timestamptz+interval '24 hours')
 FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT count(*)=1 AND sum(current_reports)=1 AND sum(devices_reporting)=1 AND sum(navigations)=3
 AND sum(network)=2 AND sum(dom)=1 FROM public.health_provider_totals WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1)`, p.org, at).Scan(&exact); err != nil || !exact {
		t.Fatal("single-write classification changed the current counters or deadline", exact, err)
	}
}

func TestReadmodelHealthObservationDeltasSourcePublicationRejectsEmptyClassification(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	var original string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_functiondef('public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)'::regprocedure)`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), original); err != nil {
			t.Error(err)
		}
	})
	// A broken private arithmetic entry must abort publication, rather than
	// turn an inner lateral join into an empty contribution and lose the ACK.
	if _, err := p.admin.Exec(ctx, `CREATE OR REPLACE FUNCTION public.health_provider_state(received timestamptz,observed timestamptz,expiry timestamptz,
 retained_until timestamptz,business_floor timestamptz,window_hours integer,data_days integer,at_time timestamptz)
 RETURNS TABLE(stream smallint,transition_at timestamptz) LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER PARALLEL SAFE
 SET search_path=pg_catalog,pg_temp SET timezone='UTC' COST 1 ROWS 1 AS $broken$
 SELECT NULL::smallint,NULL::timestamptz WHERE false $broken$`); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at,
		`[{"provider":"synthetic-empty-classification","navigations":3}]`)
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err == nil || !pass.Deferred || pass.Reports != 0 {
		t.Fatal("empty private classification acknowledged a raw report", pass, err)
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*)=1 FROM public.health_projection_work WHERE organization_id=$1)
 AND (SELECT count(*)=1 FROM public.detector_health WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_totals WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("failed classification lost raw custody or committed partial counters", exact, err)
	}
}
