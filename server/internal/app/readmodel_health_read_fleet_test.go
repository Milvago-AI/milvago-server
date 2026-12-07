package app

import (
	"context"
	"testing"
	"time"
)

func TestHealthServingFleetEightThousandDeviceTotalsAndBoundedOverlay(t *testing.T) {
	p := newHealthReadFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-read-fleet-device-'||n)::uuid,decode(md5('health-read-fleet-credential-'||n)||md5('health-read-fleet-credential-'||n),'hex'),
 'Synthetic serving fleet','test','test','approved' FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	tx := beginHealthTotalsOwnerWork(t, p)
	defer rollbackReadmodelWork(tx)
	for start := 1; start <= 8000; start += 500 {
		if _, err := tx.Exec(ctx, `INSERT INTO public.health_provider_observations
 (organization_id,device_id,report_id,received_at,provider,revision,window_end,expires_at,until_at,navigations,network,dom,responses,generation,stream,transition_at)
 SELECT $1,md5('health-read-fleet-device-'||n)::uuid,md5('health-read-fleet-report-'||n)::uuid,$2,'synthetic-serving-fleet',7,$2,
 $2::timestamptz+interval '1 day',$2::timestamptz+interval '1 day',1,2,3,4,1,1,$2::timestamptz+interval '24 hours'
 FROM generate_series($3::integer,$4::integer)n`, p.org, at, start, start+499); err != nil {
			t.Fatal("bounded fleet contribution page failed", start, err)
		}
	}
	assertHealthGlobalTotals(t, tx, p.org, [6]int64{1, 8000, 8000, 0, 8000, 0})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	assertHealthReadCounters(t, p, 24, [7]int64{1, 8000, 8000, 16000, 24000, 32000, 0})
	clean := time.Since(started)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,expires_at,payload)
 SELECT $1,md5('health-read-fleet-device-'||n)::uuid,md5('health-read-fleet-report-'||n)::uuid,$2,$2::timestamptz+interval '1 day',
 jsonb_build_object('window_start',$2::timestamptz-interval '1 minute','window_end',$2::timestamptz,'catalog_revision',7,
 'candidates','[]'::jsonb,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic-serving-fleet','navigations',2)))
 FROM generate_series(1,32)n`, p.org, at); err != nil {
		t.Fatal(err)
	}
	started = time.Now()
	assertHealthReadCounters(t, p, 24, [7]int64{1, 8000, 8032, 15936, 23904, 31872, 0})
	overlay := time.Since(started)
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=8000 FROM public.health_provider_device_totals WHERE organization_id=$1)
 AND (SELECT count(*)=8000 FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT navigations=8000 AND devices_reporting=8000 FROM public.health_provider_totals WHERE organization_id=$1)
 AND (SELECT count(*)=32 FROM public.health_projection_work WHERE organization_id=$1)`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("fleet serving mutated counters or ACK custody", exact, err)
	}
	makeHealthProjectionDue(t, p)
	started = time.Now()
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 32 || pass.Completed != 32 {
		t.Fatal("fleet overlay reports did not publish atomically", pass, err)
	}
	publication := time.Since(started)
	started = time.Now()
	assertHealthReadCounters(t, p, 24, [7]int64{1, 8000, 8032, 15936, 23904, 31872, 0})
	published := time.Since(started)
	if clean > time.Second || overlay > time.Second || published > time.Second {
		t.Fatal("isolated serving fleet exceeded its one-second regression budget", clean, overlay, published)
	}
	t.Logf("health_serving_fleet devices=8000 normalized_rows=8000 device_totals=8000 global_keys=1 overlay_reports=32 clean_ms=%.3f overlay_ms=%.3f publication_ms=%.3f published_read_ms=%.3f warm_fixture=true direct_sql_seed=true live_ingestion=false cold_storage=false sla_qualification=false",
		float64(clean)/float64(time.Millisecond), float64(overlay)/float64(time.Millisecond), float64(publication)/float64(time.Millisecond), float64(published)/float64(time.Millisecond))
}
