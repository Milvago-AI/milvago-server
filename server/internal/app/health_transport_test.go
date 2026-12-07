package app

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHealthTransportKeepsEarlierUnexpiredReceiptAndCountsApprovedDevicesOnce(t *testing.T) {
	f := newDetectorHealthFixture(t)
	ctx := context.Background()
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,payload,received_at,expires_at)
 SELECT $1,device,gen_random_uuid(),jsonb_build_object('window_start',now()-interval '2 hours','window_end',now()-interval '1 hour','providers','[]'::jsonb,'candidates','[]'::jsonb),received,expires
 FROM (VALUES($2::uuid,now()-interval '45 minutes',now()+interval '1 day'),
 ($2::uuid,now()-interval '30 minutes',now()-interval '1 minute'),
 ($2::uuid,now()-interval '50 minutes',now()+interval '1 day'),
 ($3::uuid,now()-interval '10 minutes',now()-interval '1 minute'),
 ($3::uuid,now()+interval '1 hour',now()+interval '2 days'),
 ($4::uuid,now()-interval '10 minutes',now()+interval '1 day')) v(device,received,expires)`, f.f.org, f.devices[0], f.devices[1], f.devices[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.f.admin.Exec(ctx, `UPDATE public.devices SET status='pending' WHERE organization_id=$1 AND id=$2`, f.f.org, f.devices[2]); err != nil {
		t.Fatal(err)
	}
	out := f.report(t, ctx)
	transport := out["transport"].(map[string]any)
	if transport["devices_reporting"] != float64(1) || transport["devices_approved"] != float64(2) || transport["state"] != "partial" || len(out["items"].([]any)) != 0 {
		t.Fatal("transport ignored frozen expiry, future bound, empty reports or approval", transport)
	}
	if _, err := f.f.admin.Exec(ctx, `DELETE FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND expires_at>statement_timestamp()`, f.f.org, f.devices[0]); err != nil {
		t.Fatal(err)
	}
	transport = f.report(t, ctx)["transport"].(map[string]any)
	if transport["devices_reporting"] != float64(0) || transport["state"] != "no_transport" {
		t.Fatal("deleted valid receipts still reported transport", transport)
	}
}

func TestHealthTransportNativeFleetProbesOneReceiptPerDevice(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_HEALTH_TRANSPORT_PLAN") != "1" {
		t.Skip("requires the isolated physical health transport fixture")
	}
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('transport-device-'||n)::uuid,decode(md5('transport-credential-'||n)||md5('transport-credential-'||n),'hex'),'Synthetic transport host','test','test','approved' FROM generate_series(1,8000)n`, f.org); err != nil {
		t.Fatal(err)
	}
	for first := 1; first <= 64000; first += 1000 {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,payload,received_at)
 SELECT $1,md5('transport-device-'||((n-1)%8000+1))::uuid,md5('transport-report-'||n)::uuid,
 jsonb_build_object('window_start',now()-interval '2 hours','window_end',now()-interval '1 hour','providers','[]'::jsonb,'candidates','[]'::jsonb),
 now()-interval '1 hour'-(n/8000)*interval '1 second' FROM generate_series($2::int,$2::int+999)n`, f.org, first); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.admin.Exec(ctx, `VACUUM (ANALYZE) public.detector_health`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `ANALYZE public.devices`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			reporting, approved, err := readHealthTransport(ctx, tx, 24*time.Hour)
			if err != nil || reporting != 8000 || approved != 8000 {
				t.Fatal("fleet transport count changed", reporting, approved, err)
			}
			var raw []byte
			if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+healthTransportSQL, 24*time.Hour).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []map[string]any
			if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("missing transport plan", err)
			}
			var scanned float64
			var indexes []string
			var visit func(map[string]any)
			visit = func(n map[string]any) {
				fields := map[string]any{}
				for _, key := range []string{"Node Type", "Relation Name", "Index Name", "Scan Direction", "Actual Rows", "Actual Loops", "Rows Removed by Filter", "Sort Key"} {
					if value, ok := n[key]; ok {
						fields[key] = value
					}
				}
				t.Logf("health_transport_plan_node %v", fields)
				if relation, ok := n["Relation Name"].(string); ok && strings.HasPrefix(relation, "detector_health_") {
					rows, _ := n["Actual Rows"].(float64)
					removed, _ := n["Rows Removed by Filter"].(float64)
					loops, _ := n["Actual Loops"].(float64)
					scanned += (rows + removed) * loops
					if index, ok := n["Index Name"].(string); ok {
						indexes = append(indexes, index)
					}
				}
				if children, ok := n["Plans"].([]any); ok {
					for _, child := range children {
						visit(child.(map[string]any))
					}
				}
			}
			visit(plans[0]["Plan"].(map[string]any))
			var indexed bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid WHERE h.inhparent=to_regclass('public.detector_health_device_received') AND c.relname=ANY($1::text[]))`, indexes).Scan(&indexed); err != nil || !indexed || scanned != 8000 {
				t.Fatal("transport scanned report history instead of one indexed receipt per device", indexed, scanned, err)
			}
			t.Logf("health_transport_plan mode=%s devices=8000 physical_reports=64000 scanned_reports=%.0f query_ms=%.3f warm_fixture=true live_ingestion=false cold_storage=false sla_qualification=false", mode, scanned, plans[0]["Execution Time"])
		}()
	}
}
