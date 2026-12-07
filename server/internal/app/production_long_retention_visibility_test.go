package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// Long storage keeps a bounded current publication. The qualification observer
// must prove visibility in that publication, rather than in a raw-source query.
func TestProductionAcknowledgedObserverMatchesLongRetentionSource(t *testing.T) {
	p := newProjectionFixture(t)
	t.Setenv("MILVAGO_PRODUCTION_ENDURANCE", "smoke")
	startProductionRuntimeProjector(t, p.observabilityFixture)
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 1, snapshotFixtureHost, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 2, snapshotFixtureHost, "blocked", "presence")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var days, snapshots int
	if err := p.admin.QueryRow(ctx, `SELECT retention_days FROM public.settings WHERE organization_id=$1`, p.org).Scan(&days); err != nil || days != 1095 {
		t.Fatal("fixture did not retain the maximum policy", days, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_presence_snapshots WHERE organization_id=$1 AND retention_days=1095 AND window_days=31 AND valid_until>clock_timestamp()`, p.org).Scan(&snapshots); err != nil {
			t.Fatal(err)
		}
		if count, err := productionPublishedPresenceCount(ctx, p.observabilityFixture, snapshotFixtureHost); snapshots == 1 && err == nil && count == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("long-policy current publication did not become ready", snapshots)
		}
		time.Sleep(20 * time.Millisecond)
	}
	response := p.as("owner", "GET", "/api/discovery/inventory", nil)
	requireHTTP(t, response, 200)
	if count, err := productionVisibilityCount(response.Body.Bytes(), snapshotFixtureHost); err != nil || count != 2 {
		t.Fatal("actual long-policy inventory did not expose both retained facts", count, err)
	}
	response = p.as("owner", "GET", "/api/detection/candidates", nil)
	requireHTTP(t, response, 200)
	var body struct {
		Platforms []struct {
			Provider string `json:"provider"`
			Visits   int    `json:"visits"`
		} `json:"platforms"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Platforms) != 1 || body.Platforms[0].Provider != snapshotFixtureHost || body.Platforms[0].Visits != 2 {
		t.Fatal("actual long-policy candidates changed their retained-history counts", err)
	}
	key := productionAcknowledgedEvent{device: p.device, event: "d6000000-0000-4000-8000-000000000001", at: time.Now()}
	n, invisible, valid, err := readProductionAcknowledgedPresence(ctx, p.observabilityFixture, snapshotFixtureHost, []productionAcknowledgedEvent{key})
	if err != nil || n != 1 || invisible != 0 || !valid {
		t.Error("observer rejected a retained receipt visible through the actual HTTP reader", n, invisible, valid, err)
	}
	if count, err := productionPublishedPresenceCount(ctx, p.observabilityFixture, snapshotFixtureHost); err != nil || count != 2 {
		t.Error("observer counter did not match the current publication", count, err)
	}
	if eligible, invisible, valid, err := reducedMonthFreshness(ctx, p.observabilityFixture, at, snapshotFixtureHost, 0); err != nil || eligible != 2 || invisible != 0 || !valid {
		t.Error("offline exhaustive audit did not match the current publication", eligible, invisible, valid, err)
	}
	for _, kind := range []string{"wrong-device", "missing-event", "wrong-provider", "foreign-organization", "receipt-without-source"} {
		t.Run(kind, func(t *testing.T) {
			fixture, provider, requested := p.observabilityFixture, snapshotFixtureHost, key
			wantValid := true
			switch kind {
			case "wrong-device":
				requested.device = "d6000000-0000-4000-8000-000000000098"
			case "missing-event":
				requested.event = "d6000000-0000-4000-8000-000000000098"
			case "wrong-provider":
				provider = "synthetic-missing.example.invalid"
			case "foreign-organization":
				copy := *fixture
				copy.org = "d6000000-0000-4000-8000-000000000098"
				fixture, wantValid = &copy, false
			case "receipt-without-source":
				requested.event = "d6000000-0000-4000-8000-000000000099"
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.event_registry(organization_id,device_id,event_id,occurred_at) VALUES($1,$2,$3,$4)`, p.org, p.device, requested.event, at); err != nil {
					t.Fatal(err)
				}
			}
			n, invisible, valid, err := readProductionAcknowledgedPresence(ctx, fixture, provider, []productionAcknowledgedEvent{requested})
			if err != nil || n != 1 || invisible != 1 || valid != wantValid {
				t.Fatal("long-policy receipt validation accepted missing or foreign evidence", n, invisible, valid, err)
			}
		})
	}
}
