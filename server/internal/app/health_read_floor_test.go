package app

import (
	"context"
	"testing"
	"time"
)

func TestHealthReadFloorActualAPIAndLocalPublisherExcludeExpiredPrefixBeforePurge(t *testing.T) {
	fixture := newDetectorHealthFixture(t)
	f := fixture.f
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	setDays := func(days int) {
		t.Helper()
		tx, err := tenantTx(ctx, f.admin, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = sharedBarrier(ctx, tx, f.org, false); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, f.org); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, f.org, days); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	setDays(90)
	now := time.Now().UTC()
	dayEnd := now.Truncate(24 * time.Hour)
	const provider = "synthetic-health-floor.example.invalid"
	old := now.Add(-48 * time.Hour)
	recent := now.Add(-time.Hour)
	future := now.Add(2 * time.Hour)
	for _, at := range []time.Time{old, recent, future} {
		if err := prepareFactStorageDay(ctx, f.admin, "detector_health", at); err != nil {
			t.Fatal(err)
		}
	}
	fixture.batchReceived(t, ctx, detectorHealthBatch{device: fixture.devices[0], revision: 1, receivedAgo: 48 * time.Hour, provider: provider, navigations: 3, network: 3, dom: 4}, old)
	windowAgo := now.Sub(dayEnd.Add(-time.Hour))
	for n, received := range []time.Time{recent, recent, future} {
		device := fixture.devices[1]
		if n > 0 {
			device = fixture.devices[2]
		}
		fixture.batchReceived(t, ctx, detectorHealthBatch{device: device, revision: n + 2, receivedAgo: windowAgo, provider: provider, navigations: 5, network: 5, dom: 5}, received)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.detector_health SET expires_at=clock_timestamp()-interval '1 minute' WHERE organization_id=$1 AND payload->>'catalog_revision'='3'`, f.org); err != nil {
		t.Fatal(err)
	}
	assertVisible := func(want int) {
		t.Helper()
		out := fixture.report(t, ctx)
		items := out["items"].([]any)
		if len(items) != want {
			t.Fatal("health API exposed expired/future report", len(items), want)
		}
		for _, raw := range items {
			item := raw.(map[string]any)
			revision := item["catalog_revision"].(float64)
			if item["provider"] != provider || revision > 2 || (want == 1 && revision != 2) {
				t.Fatal("health API revived unretained provider revision", item)
			}
		}
		transport := out["transport"].(map[string]any)
		if transport["devices_reporting"].(float64) != 1 {
			t.Fatal("health transport counted expired/future source", transport)
		}
		// This prepares the existing local aggregate. It never sends a request.
		tx, err := tenantTx(ctx, f.admin, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
			t.Fatal(err)
		}
		state := publisherSnapshotState{known: map[string]bool{provider: true}, counts: map[publisherHealthKey]*publisherSums{}, dayEnd: dayEnd}
		if err = state.publisherAddHealth(ctx, tx, dayEnd.Add(-8*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		current := state.counts[publisherHealthKey{provider, 2}]
		if len(state.counts) != want || current == nil || current.network != 5 || current.navigations != 5 {
			t.Fatal("local publisher prepared expired/future health data", len(state.counts), want, current)
		}
	}
	assertVisible(2)
	setDays(1)
	setDays(90)
	var retained int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM public.detector_health WHERE organization_id=$1`, f.org).Scan(&retained); err != nil || retained != 4 {
		t.Fatal("health floor regression must retain physical source", retained, err)
	}
	assertVisible(1)
	if removed, err := f.a.purgeFactBatch(ctx, f.org, "detector_health"); err != nil || removed != 2 {
		t.Fatal("health purge ignored frozen expiry or monotone floor", removed, err)
	}
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM public.detector_health WHERE organization_id=$1`, f.org).Scan(&retained); err != nil || retained != 2 {
		t.Fatal("health purge removed current/future source", retained, err)
	}
	assertVisible(1)
}
