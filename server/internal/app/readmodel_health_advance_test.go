package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestHealthProviderAdvanceNativePrefixesBoundKeysBeforeSort(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('native-health-prefix-'||n)::uuid,now()-interval '1 hour','synthetic-prefix',7,
 now()-interval '1 hour',now()+interval '1 day',now()+interval '1 day',1,2,3,4 FROM generate_series(1,12000)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	for _, refresh := range []bool{true, false} {
		if !refresh {
			if _, err := tx.Exec(ctx, `UPDATE public.health_provider_observations SET generation=1,stream=0,transition_at=statement_timestamp()-interval '1 second'
 WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(ctx, `ANALYZE public.health_provider_observations`); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+healthProviderAdvanceKeysSQL, p.org, refresh).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan readPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			var scanned float64
			var visit func(readPlan)
			visit = func(node readPlan) {
				if strings.HasPrefix(node.Relation, "health_provider_observations_h") && node.Loops > 0 {
					scanned += node.Rows * node.Loops
					if node.Index == "" {
						t.Error("typed transition prefix reopened a heap scan", refresh, mode, node.Type)
					}
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			if scanned != 32 || plans[0].Plan.Hit+plans[0].Plan.Read > 256 {
				t.Fatal("typed transition prefix exceeded native row/block bounds", refresh, mode, scanned, plans[0].Plan)
			}
			t.Logf("health_advance_native_prefix physical_rows=12000 refresh=%t mode=%s scanned=%.0f shared_blocks=%d warm_fixture=true live_ingestion=false cold_storage=false sla_qualification=false", refresh, mode, scanned, plans[0].Plan.Hit+plans[0].Plan.Read)
		}
	}
}

func TestReadmodelHealthAdvanceClockExpiryAndPolicyGenerationWithoutSourceJSON(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',now()-interval '1 hour','synthetic-aging',7,
 now()-interval '3 days',now()+interval '1 day',now()+interval '1 day',2,3,4,5,1,1,now()-interval '1 second')`, p.org, p.device); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 2, 0})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, false); err != nil || pass.Reports != 1 || pass.Classified != 1 || pass.Removed != 0 || pass.Waiting {
		t.Fatal("clock transition failed", pass, err)
	}
	check := func(want [6]int64) {
		t.Helper()
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		assertHealthGlobalTotals(t, tx, p.org, want)
	}
	check([6]int64{1, 0, 0, 1, 0, 7})
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, false); err != nil || pass.Reports != 0 || pass.Classified != 0 {
		t.Fatal("unchanged clock transition was replayed", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":168}'::jsonb,
 revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, true); err != nil || pass.Reports != 1 || pass.Classified != 1 || pass.Removed != 0 {
		t.Fatal("new diagnostic policy did not reclassify hot typed facts", pass, err)
	}
	check([6]int64{1, 1, 1, 0, 2, 0})
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT generation=2 AND phase='building' FROM public.health_provider_epochs WHERE organization_id=$1)
 AND (SELECT count(*)=1 AND bool_and(generation=2 AND stream=1) FROM public.health_provider_observations WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.detector_health WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("hot repair lost generation or invented source coverage", exact, err)
	}
	tx, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = prepareHealthProviderPublication(ctx, tx, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.health_provider_observations SET until_at=statement_timestamp()-interval '1 second',
 transition_at=statement_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, false); err != nil || pass.Reports != 1 || pass.Classified != 1 || pass.Removed != 1 {
		t.Fatal("expired contribution or its scheduled root survived", pass, err)
	}
	check([6]int64{})
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, false); err != nil || pass.Reports != 0 {
		t.Fatal("expired inactive root caused an endless transition loop", pass, err)
	}
}

func TestReadmodelHealthAdvanceLimitsTypedKeysBeforeClassification(t *testing.T) {
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	tx := beginHealthTotalsOwnerWork(t, p)
	if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses)
 SELECT $1,$2,md5('bounded-health-aging-'||n)::uuid,now()-interval '1 hour','synthetic-bounded-aging',7,
 now()-interval '1 hour',now()+interval '1 day',now()+interval '1 day',1,2,3,4 FROM generate_series(1,65)n`, p.org, p.device); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{32, 32, 1, 0} {
		if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, true); err != nil || pass.Reports != want || pass.Classified != int64(want) || pass.Removed != 0 {
			t.Fatal("typed transition page lost its hard report bound", pass, want, err)
		}
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 65, 0, 65, 0})
}
