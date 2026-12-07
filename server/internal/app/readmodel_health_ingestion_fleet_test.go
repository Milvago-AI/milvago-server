package app

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestHealthIngestionFleetWorkerPublishesEightThousandRawReports(t *testing.T) {
	p := newHealthHistoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,md5('health-worker-fleet-device-'||n)::uuid,decode(md5('health-worker-fleet-credential-'||n)||md5('health-worker-fleet-credential-'||n),'hex'),
 'Synthetic ingestion fleet','test','test','approved' FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	for start := 1; start <= 8000; start += 500 {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,md5('health-worker-fleet-device-'||n)::uuid,md5('health-worker-fleet-report-'||n)::uuid,$2,
 jsonb_build_object('window_start',$2::timestamptz-interval '1 minute','window_end',$2::timestamptz,'catalog_revision',7,
 'candidates','[]'::jsonb,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic-ingestion-fleet',
 'navigations',1,'prompts_network',2,'prompts_dom',3,'responses_dom',4))) FROM generate_series($3::integer,$4::integer)n`, p.org, at, start, start+499); err != nil {
			t.Fatal(start, err)
		}
	}
	makeHealthProjectionDue(t, p)
	started := time.Now()
	done := make(chan error, 1)
	go func() {
		done <- RunHealthMaintenance(ctx, Config{Role: RoleHealthMaintenance, MigrationURL: p.admin.Config().ConnConfig.ConnString()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("fleet worker failed graceful cancellation", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("fleet worker did not release its owner connection")
		}
	}()
	for {
		var pending bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.health_projection_work WHERE organization_id=$1)`, p.org).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if !pending {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("full raw fleet publication did not finish", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	elapsed := time.Since(started)
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*)=8000 AND bool_and(generation=1 AND stream=1) FROM public.health_provider_observations WHERE organization_id=$1)
 AND (SELECT count(*)=8000 FROM public.health_provider_device_totals WHERE organization_id=$1)
 AND (SELECT count(*)=1 AND sum(current_reports)=8000 AND sum(devices_reporting)=8000 AND sum(navigations)=8000
 AND sum(network)=16000 AND sum(dom)=24000 AND sum(responses)=32000 FROM public.health_provider_totals WHERE organization_id=$1)
 AND (SELECT count(*)=8000 FROM public.detector_health WHERE organization_id=$1)
 AND (SELECT count(*)=1 FROM pg_stat_activity WHERE application_name='milvago-health-maintenance')`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("raw fleet ACK did not match exact normalized/counter custody", exact, err)
	}
	assertHealthReadCounters(t, p, 24, [7]int64{1, 8000, 8000, 16000, 24000, 32000, 0})
	t.Logf("health_ingestion_fleet devices=8000 raw_reports=8000 normalized_rows=8000 device_totals=8000 global_keys=1 worker_connections=1 drain_ms=%.3f reports_per_second=%.3f warm_fixture=true raw_sql_seed=true real_worker=true http_ingestion=false full_month=false cold_storage=false sla_qualification=false",
		float64(elapsed)/float64(time.Millisecond), 8000/elapsed.Seconds())
}
