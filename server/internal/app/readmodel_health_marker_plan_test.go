package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHealthProjectionMarkerPlansStayBoundedWithLargeQueue(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-marker-plan-device-'||n)::uuid,decode(md5('health-marker-plan-credential-'||n)||md5('health-marker-plan-credential-'||n),'hex'),
 'Synthetic marker plan','test','test','approved' FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start,dirty_models)
 SELECT $1,md5('health-marker-plan-device-'||n)::uuid,true,'health',$2::timestamptz-r*interval '1 hour',3
 FROM generate_series(1,8000)n CROSS JOIN generate_series(0,2)r`, p.org, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.readmodel_work`); err != nil {
		t.Fatal(err)
	}
	var devices []string
	if err := p.admin.QueryRow(ctx, `SELECT array_agg(md5('health-marker-plan-device-'||n)::uuid::text ORDER BY n)
 FROM generate_series(1,32)n`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	buckets := make([]time.Time, 32)
	for i := range buckets {
		buckets[i] = at
	}
	start := strings.Index(readmodelHealthBatchSQL, " SELECT count(*) INTO locked FROM(")
	if start < 0 {
		t.Fatal("actual embedded marker pin statement is missing")
	}
	end := strings.Index(readmodelHealthBatchSQL[start:], ") pinned;")
	if end < 0 {
		t.Fatal("actual embedded marker pin terminator is missing")
	}
	statement := strings.Replace(readmodelHealthBatchSQL[start:start+end+len(") pinned")], "INTO locked ", "", 1)
	statement = strings.NewReplacer("tenant", "$1", "unnest(devices,buckets)", "unnest($2::uuid[],$3::timestamptz[])").Replace(statement)
	exactStatement := func(anchor string) string {
		t.Helper()
		start := strings.Index(readmodelHealthBatchSQL, anchor)
		if start < 0 {
			t.Fatal("actual embedded exact-hour statement is missing", anchor)
		}
		end := strings.Index(readmodelHealthBatchSQL[start:], ";")
		if end < 0 {
			t.Fatal("actual embedded exact-hour terminator is missing", anchor)
		}
		return strings.NewReplacer("hour_scope.device", "$2::uuid", "hour_scope.at", "$3::timestamptz", "tenant", "$1").Replace(readmodelHealthBatchSQL[start : start+end])
	}
	finish := exactStatement("  DELETE FROM public.readmodel_work w WHERE")
	retry := exactStatement("   UPDATE public.readmodel_work w SET")
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	for _, probe := range []struct {
		name, query string
		args        []any
		scanned     float64
		blocks      int
		remaining   int
	}{
		{"pin", statement, []any{p.org, devices, buckets}, 32, 256, 24000},
		{"finish", finish, []any{p.org, devices[0], at}, 1, 64, 23999},
		{"retry", retry, []any{p.org, devices[0], at}, 1, 64, 24000},
		{"defer", healthProjectionBackoffSQL, []any{p.org, devices[0], at}, 1, 64, 24000},
	} {
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SAVEPOINT health_marker_plan`); err != nil {
				t.Fatal(err)
			}
			var raw []byte
			if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+probe.query, probe.args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan readPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			var scanned float64
			var visit func(readPlan)
			visit = func(node readPlan) {
				if strings.HasPrefix(node.Relation, "readmodel_work_h") && strings.Contains(node.Type, "Scan") && node.Loops > 0 {
					scanned += node.Rows * node.Loops
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			t.Logf("health_marker_native_plan physical_markers=24000 devices=8000 phase=%s keys=%.0f mode=%s scanned=%.0f shared_blocks=%d warm_fixture=true cold_storage=false sla_qualification=false",
				probe.name, probe.scanned, mode, scanned, plans[0].Plan.Hit+plans[0].Plan.Read)
			if scanned != probe.scanned || plans[0].Plan.Hit+plans[0].Plan.Read > probe.blocks {
				t.Fatal("actual marker statement scanned beyond its exact native scopes", probe.name, mode, scanned, plans[0].Plan)
			}
			if probe.name == "pin" {
				var locked int
				if err := tx.QueryRow(ctx, statement, p.org, devices, buckets).Scan(&locked); err != nil || locked != 32 {
					t.Fatal("marker pin lost its exact claimed scopes", locked, err)
				}
			}
			var remaining int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`, p.org).Scan(&remaining); err != nil || remaining != probe.remaining {
				t.Fatal("marker statement changed an unrelated scope", probe.name, remaining, err)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_marker_plan; RELEASE SAVEPOINT health_marker_plan`); err != nil {
				t.Fatal(err)
			}
		}
	}
}
