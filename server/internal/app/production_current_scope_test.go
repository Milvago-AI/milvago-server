package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// Long storage must not turn the current inventory into an unbounded history
// scan. The returned window is explicit and older source facts remain retained.
func TestCurrentPresenceWindowKeepsLongHistoryAndRoutesWidePeriods(t *testing.T) {
	p := newProjectionFixture(t)
	t.Setenv("MILVAGO_PRODUCTION_ENDURANCE", "smoke")
	now := time.Now().UTC().Truncate(time.Hour)
	recent := now.Add(-2 * time.Hour)
	old := now.Add(-60 * 24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, recent)
	prepareFixtureFactDay(t, p.admin, old)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, p, recent.Add(time.Minute), 1, snapshotFixtureHost, "observed", "presence")
	seedPresenceReadmodel(t, p, recent.Add(2*time.Minute), 2, snapshotFixtureHost, "blocked", "presence")
	seedPresenceReadmodel(t, p, old.Add(time.Minute), 3, snapshotFixtureHost, "observed", "presence")
	startProductionRuntimeProjector(t, p.observabilityFixture)
	var retained, policy int
	if err := p.admin.QueryRow(ctx, `SELECT s.retention_days,
 (SELECT count(*) FROM public.shadow_event_metadata e WHERE e.organization_id=s.organization_id AND e.provider=$2 AND e.detector='presence')
 FROM public.settings s WHERE s.organization_id=$1`, p.org, snapshotFixtureHost).Scan(&policy, &retained); err != nil || policy != 1095 || retained != 3 {
		t.Fatal("long-history source was lost or its storage policy reduced", policy, retained, err)
	}
	for _, path := range []string{"/api/discovery/inventory", "/api/detection/candidates"} {
		response := p.as("owner", http.MethodGet, path, nil)
		var body struct {
			Preparing  bool `json:"preparing"`
			WindowDays int  `json:"window_days"`
			Platforms  []struct {
				Provider string `json:"provider"`
				Visits   int    `json:"visits"`
			} `json:"platforms"`
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if !body.Preparing || !time.Now().Before(deadline) {
				break
			}
			time.Sleep(100 * time.Millisecond)
			response = p.as("owner", http.MethodGet, path, nil)
		}
		requireHTTP(t, response, http.StatusOK)
		count := 0
		if path == "/api/discovery/inventory" {
			var err error
			count, err = productionVisibilityCount(response.Body.Bytes(), snapshotFixtureHost)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			for _, row := range body.Platforms {
				if row.Provider == snapshotFixtureHost {
					count += row.Visits
				}
			}
		}
		if body.Preparing || body.WindowDays != 31 || count != 2 {
			t.Error("current response did not disclose a bounded window separate from retained history", path, body.WindowDays, count, body.Preparing)
		}
	}
	response := p.as("owner", http.MethodGet, "/api/detection/platforms/"+snapshotFixtureHost+"/devices", nil)
	requireHTTP(t, response, http.StatusOK)
	var devices struct {
		WindowDays int `json:"window_days"`
		Items      []struct {
			Observations int `json:"observations"`
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &devices); err != nil || devices.WindowDays != 31 || len(devices.Items) != 1 || devices.Items[0].Observations != 2 {
		t.Error("current inventory drill-down did not use the same window", devices, err)
	}
	rangeQuery := url.Values{"from": {old.Format(time.RFC3339Nano)}, "to": {now.Format(time.RFC3339Nano)}}.Encode()
	for _, path := range []string{"/api/discovery/inventory", "/api/detection/candidates", "/api/shadow/conversations", "/api/shadow/events", "/api/shadow/cartography", "/api/shadow/export"} {
		response := p.as("owner", http.MethodGet, path+"?"+rangeQuery, nil)
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusConflict || body.Error != "async_required" {
			t.Error("wide history was not routed explicitly to followed historical work", path, response.Code, body.Error, err)
		}
	}
	badDate := url.Values{"from": {"image/png"}, "to": {now.Format(time.RFC3339Nano)}}.Encode()
	response = p.as("owner", http.MethodGet, "/api/detection/candidates?"+badDate, nil)
	if response.Code != http.StatusBadRequest {
		t.Error("current presence silently ignored an invalid date", response.Code)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_event_metadata WHERE organization_id=$1 AND provider=$2 AND detector='presence'`, p.org, snapshotFixtureHost).Scan(&retained); err != nil || retained != 3 {
		t.Fatal("current/history routing modified retained source data", retained, err)
	}
}
