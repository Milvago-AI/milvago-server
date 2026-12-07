package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"
)

// Every device sends six heartbeats in thirty seconds. Rotate the reporting
// round as well as the device: selecting every sixth global index starves half
// of an 8000-device fleet because 8000 is not divisible by six.
func productionMixedHealthDue(index int) bool {
	return index >= 0 && (index/8000+index%8000)%6 == 0
}

func productionMixedHealthCount(heartbeats int) int {
	if heartbeats <= 0 {
		return 0
	}
	count := heartbeats / 48000 * 8000
	left := heartbeats % 48000
	for round := 0; left > 0; round++ {
		width := min(8000, left)
		first := (6 - round%6) % 6
		if width > first {
			count += 1 + (width-1-first)/6
		}
		left -= width
	}
	return count
}

func productionMixedHealthHeartbeatBody(index int, due time.Time, catalogue int64) ([]byte, string, error) {
	if index < 0 || index >= productionMixedMaxPhaseTicks*32 || due.IsZero() || catalogue < 0 {
		return nil, "", errors.New("invalid synthetic health heartbeat")
	}
	id := fmt.Sprintf("b3710000-0000-4000-8000-%012d", index)
	batch := DetectorBatch{ID: id, Tool: "chrome", ExtensionVersion: "0.7.0", CatalogRevision: catalogue,
		CatalogState: "ok", Start: due.Add(-30 * time.Second).UTC(), End: due.UTC(),
		Providers:  []DetectorCounters{{Provider: "chatgpt", Navigations: 1, Network: 2, DOM: 3, Responses: 4}},
		Candidates: []CandidateCounter{}}
	body, err := json.Marshal(map[string]any{"version": "0.7.0", "dlp_engine": 3, "discovery_engine": 1,
		"os_user": "Synthetic mixed account", "browsers": []any{}, "detector_health": []DetectorBatch{batch}})
	return body, id, err
}

func startProductionMixedHealthWorker(t *testing.T, f *observabilityFixture) {
	t.Helper()
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeReadmodelHealthAggregate(ctx, tx, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ready, err := healthMaintenanceStorageReady(ctx, f.admin); err != nil || !ready {
		t.Fatal("mixed health consumer lacks its native storage contract", ready, err)
	}
	work, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- RunHealthMaintenance(work, Config{Role: RoleHealthMaintenance, MigrationURL: f.admin.Config().ConnConfig.ConnString()},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("mixed health worker failed cancellation", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("mixed health worker did not release its owner connection")
		}
	})
}

func assertProductionMixedHealthCustody(t *testing.T, ctx context.Context, f *observabilityFixture, reports int) {
	t.Helper()
	drain, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		var source, receipts, normalized, pending, current, navigations, network, dom, responses int
		err := f.admin.QueryRow(drain, `SELECT
 (SELECT count(*) FROM public.detector_health WHERE organization_id=$1),
 (SELECT count(*) FROM public.ingest_registry WHERE organization_id=$1 AND family='health'),
 (SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1 AND provider='chatgpt'),
 (SELECT count(*) FROM public.health_projection_work WHERE organization_id=$1),
 coalesce(sum(current_reports),0)::integer,coalesce(sum(navigations),0)::integer,coalesce(sum(network),0)::integer,
 coalesce(sum(dom),0)::integer,coalesce(sum(responses),0)::integer
 FROM public.health_provider_totals WHERE organization_id=$1 AND provider='chatgpt'`, f.org).Scan(
			&source, &receipts, &normalized, &pending, &current, &navigations, &network, &dom, &responses)
		if err != nil {
			t.Fatal("mixed health custody query failed", err)
		}
		if source != reports || receipts != reports {
			t.Fatal("mixed heartbeat acknowledged health without exact source and receipt custody", source, receipts, reports)
		}
		if normalized == reports && pending == 0 && current == reports && navigations == reports && network == 2*reports && dom == 3*reports && responses == 4*reports {
			t.Logf("mixed_health_custody source=%d receipts=%d normalized=%d current=%d pending=%d native_worker=true", source, receipts, normalized, current, pending)
			return
		}
		select {
		case <-drain.Done():
			t.Fatal("mixed health consumer missed its final five-second visibility bound", normalized, pending, current, reports)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func TestProductionMixedHealthScheduleVisitsEveryDevice(t *testing.T) {
	seen := make([]int, 8000)
	count := 0
	for index := range 48000 {
		if productionMixedHealthDue(index) {
			seen[index%8000]++
			count++
		}
		if index < 17000 && productionMixedHealthCount(index+1) != count {
			t.Fatal("health schedule lost a partial round", index)
		}
	}
	for device, reports := range seen {
		if reports != 1 {
			t.Fatal("health rotation starved or repeated a device", device, reports)
		}
	}
	if count != 8000 || productionMixedHealthCount(0) != 0 || productionMixedHealthCount(-1) != 0 || productionMixedHealthDue(-1) || productionMixedHealthCount(69120000) != 11520000 {
		t.Fatal("health schedule changed its thirty-second or twelve-hour offered load")
	}
}

func TestProductionMixedHealthBodyPreservesRetryIdentityAndCounters(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Microsecond)
	body, id, err := productionMixedHealthHeartbeatBody(8001, at, 7)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Health []DetectorBatch `json:"detector_health"`
	}
	if json.Unmarshal(body, &decoded) != nil || len(decoded.Health) != 1 {
		t.Fatal("health heartbeat lost its one native report")
	}
	batch := decoded.Health[0]
	if err := (&App{}).validateDetectorBatch(&batch, at, PrivacyView{}); err != nil || batch.ID != id || batch.CatalogRevision != 7 || batch.End != at || batch.Start != at.Add(-30*time.Second) || len(batch.Providers) != 1 || batch.Providers[0].Network != 2 || batch.Providers[0].Responses != 4 {
		t.Fatal("mixed health payload violates its actual ingestion contract", err)
	}
	again, same, err := productionMixedHealthHeartbeatBody(8001, at, 7)
	if err != nil || string(again) != string(body) || same != id {
		t.Fatal("health retries changed their immutable body or identity")
	}
	for _, bad := range []struct {
		index     int
		at        time.Time
		catalogue int64
	}{{-1, at, 7}, {productionMixedMaxPhaseTicks * 32, at, 7}, {1, time.Time{}, 7}, {1, at, -1}} {
		if _, _, err := productionMixedHealthHeartbeatBody(bad.index, bad.at, bad.catalogue); err == nil {
			t.Fatal("invalid health generation input was accepted")
		}
	}
}

func TestProductionMixedHealthMetricsKeepTheirOwnTails(t *testing.T) {
	var metrics productionMixedMetrics
	for i := range 10000 {
		metrics.add(productionMixedResult{status: 200, health: i%1000 == 0, lag: time.Millisecond})
	}
	metrics.add(productionMixedResult{status: 200, health: true, lag: 4 * time.Second, retries: 2})
	metrics.add(productionMixedResult{phase: 1, status: 200, health: true, code: "invalid_health_acknowledgement"})
	metrics.add(productionMixedResult{health: true, business: true})
	report := metrics.snapshot()
	if report.Invalid != 1 || len(report.Classes) != 4 || len(report.Health) != 2 || report.Classes["phase0_heartbeat"].P99MS != 1 || report.Health["phase0_health"].P99MS != 4000 || report.Health["phase0_health"].Count != 11 || report.Health["phase0_health"].Retries != 2 || report.Health["phase1_health"].Failures != 1 || report.Errors["200/invalid_health_acknowledgement"] != 1 {
		t.Fatal("metadata heartbeats hid health tail latency or ACK failures", report)
	}
}
