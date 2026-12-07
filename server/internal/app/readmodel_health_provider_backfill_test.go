package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHealthProviderBackfillNativeSparseSourcePrefixBoundsFirstAndResume(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	day := at.Truncate(24 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 SELECT $1,$2,md5('sparse-provider-source-'||n)::uuid,$3,statement_timestamp()+interval '1 day',jsonb_build_object(
 'window_start',$3::timestamptz-interval '1 minute','window_end',$3::timestamptz,'catalog_revision',7,
 'padding',repeat('x',2048),'candidates','[]'::jsonb,'providers',CASE WHEN n%2=0 THEN
 jsonb_build_array(jsonb_build_object('provider','synthetic-sparse','navigations',1)) ELSE '[]'::jsonb END)
 FROM generate_series(1,12000)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.detector_health`); err != nil {
		t.Fatal(err)
	}
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	var cursor healthProviderBackfillKey
	if err := tx.QueryRow(ctx, `SELECT device_id::text,id::text,received_at,window_end FROM public.detector_health
 WHERE organization_id=$1 AND received_at>=$2 AND received_at<$3 AND payload ? 'providers'
 AND (payload->'providers') NOT IN ('[]'::jsonb,'null'::jsonb)
 ORDER BY window_end,device_id,id,received_at OFFSET 100 LIMIT 1`, p.org, day, day.AddDate(0, 0, 1)).Scan(&cursor.Device, &cursor.ID, &cursor.At, &cursor.End); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		for _, resume := range []bool{false, true} {
			query := healthProviderBackfillPrefixSQL
			args := []any{p.org, day, day.AddDate(0, 0, 1), at.Add(-24 * time.Hour)}
			if resume {
				query += ` AND (window_end,device_id,id,received_at)>($5::timestamptz,$6::uuid,$7::uuid,$8::timestamptz)`
				args = append(args, cursor.End, cursor.Device, cursor.ID, cursor.At)
			}
			query += ` ORDER BY window_end,device_id,id,received_at LIMIT 32`
			var raw []byte
			if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+query, args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan readPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			var scanned float64
			var visit func(readPlan)
			visit = func(node readPlan) {
				if strings.HasPrefix(node.Relation, "detector_health_") && node.Loops > 0 {
					scanned += node.Rows * node.Loops
					if node.Index == "" {
						t.Error("sparse source seek reopened retained source heap", mode, resume, node.Type)
					}
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			if scanned != 32 || plans[0].Plan.Rows != 32 || plans[0].Plan.Hit+plans[0].Plan.Read > 128 {
				t.Fatal("sparse source seek exceeded report/block bounds", mode, resume, scanned, plans[0].Plan)
			}
			t.Logf("health_provider_sparse_source physical_reports=12000 indexed_provider_reports=6000 mode=%s resume=%t scanned=%.0f shared_blocks=%d warm_fixture=true live_ingestion=false cold_storage=false sla_qualification=false", mode, resume, scanned, plans[0].Plan.Hit+plans[0].Plan.Read)
		}
	}
}

func newHealthProviderBackfillFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newHealthObservationDeltasFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeHealthProviderBackfill(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.health_provider_backfills`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func TestHealthProviderBackfillRetirementPreservesUnknownArtifactsThenAuditsCursor(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || pass.Reports != 0 || !pass.Complete {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_provider_backfill_artifact(organization_id uuid,day date,
 FOREIGN KEY(organization_id,day) REFERENCES public.health_provider_backfills ON DELETE CASCADE);
 INSERT INTO public.synthetic_provider_backfill_artifact SELECT organization_id,day FROM public.health_provider_backfills`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.synthetic_provider_backfill_artifact`); err != nil {
			t.Error(err)
		}
	})
	tx, err := beginReadmodelWork(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := healthProjectionRetirementReady(ctx, tx, p.org, day, day.AddDate(0, 0, 1)); err != nil || ready {
		rollbackReadmodelWork(tx)
		t.Fatal("namespace ignored provider backfill cursor", ready, err)
	}
	if ready, removed, err := retireHealthProjectionRange(ctx, tx, p.org, day, day.AddDate(0, 0, 1)); err == nil || ready || removed != 0 {
		rollbackReadmodelWork(tx)
		t.Fatal("unknown provider backfill cascade was permitted", ready, removed, err)
	}
	rollbackReadmodelWork(tx)
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM public.synthetic_provider_backfill_artifact)
 AND (SELECT count(*)=1 FROM public.health_provider_backfills WHERE organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.audit WHERE organization_id=$1 AND details ? 'health_provider_backfills')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("refused cursor retirement changed artifacts or audit", exact, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE public.synthetic_provider_backfill_artifact`); err != nil {
		t.Fatal(err)
	}
	for n, want := range []int64{1, 0} {
		tx, err := beginReadmodelWork(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		ready, removed, err := retireHealthProjectionRange(ctx, tx, p.org, day, day.AddDate(0, 0, 1))
		if err != nil || ready != (n == 1) || removed != want {
			rollbackReadmodelWork(tx)
			t.Fatal(ready, removed, want, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.health_provider_backfills WHERE organization_id=$1)
 AND (SELECT sum((details->>'health_provider_backfills')::bigint)=1 FROM public.audit WHERE organization_id=$1
 AND details ? 'health_provider_backfills')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("provider cursor custody and audit differ", exact, err)
	}
}

func TestHealthProviderBackfillIgnoresCompletedLegacyCursorAndEmptyReports(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	day := at.Truncate(24 * time.Hour)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at, `[{"provider":"synthetic-bootstrap","navigations":5}]`)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000001", at, `[{"provider":"synthetic-bootstrap"}]`)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000002", at, `[]`)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.health_projection_backfills(organization_id,day,device_id,report_id,received_at,cursor_set,complete,updated_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000000',$4,true,true,statement_timestamp())`, p.org, day, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.health_projection_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || pass.Reports != 2 || pass.Complete || pass.Waiting {
		t.Fatal("provider bootstrap reused old completion or scanned empty reports", pass, err)
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM public.health_projection_work WHERE organization_id=$1)
 AND (SELECT complete FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2)
 AND NOT EXISTS(SELECT 1 FROM public.health_provider_observations WHERE organization_id=$1)`, p.org, day).Scan(&exact); err != nil || !exact {
		t.Fatal("source enumeration claimed publication", exact, err)
	}
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || pass.Reports != 0 || !pass.Complete {
		t.Fatal("sparse backfill did not complete by empty seek", pass, err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 2 || pass.Completed != 1 {
		t.Fatal("enumerated provider keys did not reach counters and ACK", pass, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 2, 0, 5, 0})
	if err := tx.QueryRow(ctx, `SELECT phase='building' FROM public.health_provider_epochs WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("one completed sparse day falsely certified whole-source coverage", exact, err)
	}
}

func TestHealthProviderBackfillFindsRecentObservationInOldReceiptPartition(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().AddDate(0, 0, -40).Truncate(24 * time.Hour).Add(time.Hour)
	day := at.Truncate(24 * time.Hour)
	if err := prepareFactStorageDay(ctx, p.admin, "detector_health", day); err != nil {
		t.Fatal(err)
	}
	if err := prepareFactStorageDay(ctx, p.admin, "detector_candidate_observations", day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 VALUES($1,$2,'00000000-0000-0000-0000-000000000000',$3,statement_timestamp()+interval '1 day',
 jsonb_build_object('window_start',statement_timestamp()-interval '2 minutes','window_end',statement_timestamp()-interval '1 minute',
 'catalog_revision',7,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic-late-bootstrap','navigations',1)),'candidates','[]'::jsonb))`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.health_projection_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || pass.Reports != 1 || pass.Complete {
		t.Fatal("provider bootstrap assumed recent observation implied recent receipt", pass, err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 1, 1, 0, 1, 0})
}
