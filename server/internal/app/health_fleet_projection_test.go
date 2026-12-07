package app

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This measures an isolated queue drain, not live end-to-end fleet capacity.
// The real extension refresh seals health every30s, including empty reports.
func TestHealthFleetProjectionEightThousandDistinctMarkersDrain(t *testing.T) {
	measureHealthFleetProjectionDrain(t, false)
}

func TestHealthFleetProjectionEightThousandDistinctMarkersBatchDrain(t *testing.T) {
	measureHealthFleetProjectionDrain(t, true)
}

func measureHealthFleetProjectionDrain(t *testing.T, grouped bool) {
	t.Helper()
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,lpad(n::text,32,'0')::uuid,sha256(convert_to('synthetic-health-fleet-device-'||n,'UTF8')),'Synthetic fleet host','test','test','approved'
 FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,payload)
 SELECT $1,lpad(n::text,32,'0')::uuid,'a8360000-0000-4000-8000-000000000001',
 jsonb_build_object('id','a8360000-0000-4000-8000-000000000001','tool','chrome','extension_version','0.5.0','catalog_revision',1,
 'catalog_state','ok','window_start',statement_timestamp(),'window_end',statement_timestamp(),'providers','[]'::jsonb,'candidates','[]'::jsonb)
 FROM generate_series(1,8000)n`, p.org); err != nil {
		t.Fatal(err)
	}
	assertHealthProjectionState(t, p, 8000, 8000, 0, 0)
	work, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	var reports, transactions atomic.Int64
	failures := make(chan error, 2)
	var workers sync.WaitGroup
	started := time.Now()
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for reports.Load() < 8000 {
				var count int
				var claimed, deferred bool
				var err error
				if grouped {
					pass, failure := processHealthProjectionMany(work, pool, p.org, 32, 32)
					count, claimed, deferred, err = pass.Reports, pass.Claimed > 0, pass.Deferred, failure
				} else {
					pass, failure := processHealthProjectionBatch(work, pool, p.org, 32)
					count, claimed, deferred, err = pass.Reports, pass.Claimed, pass.Deferred, failure
				}
				if err != nil {
					failures <- err
					stop()
					return
				}
				if deferred {
					failures <- errors.New("synthetic health fleet unexpectedly deferred publication")
					stop()
					return
				}
				if claimed {
					transactions.Add(1)
					reports.Add(int64(count))
				} else {
					select {
					case <-work.Done():
						failures <- work.Err()
						return
					case <-time.After(time.Millisecond):
					}
				}
			}
		}()
	}
	workers.Wait()
	elapsed := time.Since(started)
	close(failures)
	for err := range failures {
		if err != nil {
			t.Error("synthetic health fleet did not drain", err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	if reports.Load() != 8000 {
		t.Fatal("synthetic health fleet changed exact report custody", reports.Load())
	}
	if grouped && transactions.Load() > 500 {
		t.Fatal("grouped health drain did not amortize distinct device commits", transactions.Load())
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
	var sources, receipts int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.detector_health WHERE organization_id=$1),
 (SELECT count(*) FROM public.ingest_registry WHERE family='health' AND organization_id=$1)`, p.org).Scan(&sources, &receipts); err != nil || sources != 8000 || receipts != 8000 {
		t.Fatal("queue drain lost source reports or opaque receipts", sources, receipts, err)
	}
	t.Logf("health_fleet_isolated_drain devices=8000 reports=8000 projector_connections=2 grouped=%t transactions=%d elapsed_ms=%.3f reports_per_second=%.3f live_ingestion=false cold_storage=false sla_qualification=false", grouped, transactions.Load(), float64(elapsed)/float64(time.Millisecond), 8000/elapsed.Seconds())
}
