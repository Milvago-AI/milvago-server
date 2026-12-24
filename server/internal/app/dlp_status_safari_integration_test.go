package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSafariReportingDLPStatusKeepsNativeFallbackAndDistinctPrivacy(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	privacy := defaultPrivacy()
	privacy.AggregateOnly = false
	requireHTTP(t, putPrivacyTest(t, p.observabilityFixture, privacy), 200)
	w := p.as("owner", "GET", "/api/dlp/settings", nil)
	requireHTTP(t, w, 200)
	var settings DLPSettings
	if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	settings.Policy.Inspection = true
	settings.Policy.NativeInspection = false
	requireHTTP(t, p.as("owner", "PUT", "/api/dlp/settings", map[string]any{"revision": settings.Revision, "policy": settings.Policy, "inherited": false}), 200)
	seen := time.Now().UTC().Add(-time.Second)
	if _, err := p.admin.Exec(ctx, `UPDATE devices SET kind='browser',capabilities='["dlp-v1","dlp-confirm-v1","dlp-contextual-v1"]',browsers=$2::jsonb WHERE id=$1`, p.device, safariStatusPresence(seen)); err != nil {
		t.Fatal(err)
	}
	read := func() []dlpDeviceStatus {
		t.Helper()
		w := p.as("owner", "GET", "/api/dlp/status?device_id="+p.device, nil)
		requireHTTP(t, w, 200)
		var body struct {
			Items []dlpDeviceStatus `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Items
	}
	assertSafari := func(items []dlpDeviceStatus, want int) string {
		t.Helper()
		count, fingerprint := 0, ""
		for _, item := range items {
			if item.Tool != "safari" {
				continue
			}
			count++
			if item.Channel != "browser" || item.Status != "unavailable" || item.Applied != "" || !validDLPFingerprint(item.Expected) {
				t.Fatalf("invented Safari evidence: %+v", item)
			}
			fingerprint = item.Expected
		}
		if count != want {
			t.Fatalf("Safari diagnostic count %d, want %d: %+v", count, want, items)
		}
		return fingerprint
	}
	items := read()
	fingerprint := assertSafari(items, 2)
	if len(items) != 2 {
		t.Fatalf("anonymous browser placeholder survived: %+v", items)
	}
	for _, item := range items {
		if item.ReportedAt == nil || !item.ReportedAt.Equal(seen) {
			t.Fatal("original browser timestamp lost")
		}
	}
	// Updating the device heartbeat without its browser map cannot renew Safari.
	if _, err := p.admin.Exec(ctx, `UPDATE devices SET browsers=$2::jsonb,last_seen=clock_timestamp() WHERE id=$1`, p.device, safariStatusPresence(seen.Add(-4*time.Minute))); err != nil {
		t.Fatal(err)
	}
	assertSafari(read(), 0)
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_enforcement(organization_id,device_id,channel,tool,mechanism,fingerprint,status) VALUES($1,$2,'browser','safari','browser-engine',$3,'applied')`, p.org, p.device, fingerprint); err != nil {
		t.Fatal(err)
	}
	assertSafari(read(), 1)
	if _, err := p.admin.Exec(ctx, `UPDATE devices SET browsers=$2::jsonb WHERE id=$1`, p.device, safariStatusPresence(seen)); err != nil {
		t.Fatal(err)
	}
	assertSafari(read(), 2)
	if _, err := p.admin.Exec(ctx, `DELETE FROM dlp_enforcement WHERE device_id=$1`, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE devices SET kind='native' WHERE id=$1`, p.device); err != nil {
		t.Fatal(err)
	}
	items = read()
	assertSafari(items, 2)
	native := 0
	for _, item := range items {
		if item.Channel == "native" {
			native++
			if item.Tool != "" || item.Mechanism != "" {
				t.Fatal("browser diagnostic contaminated native fallback")
			}
		}
	}
	wantNative := 0
	if Edition == "commercial" {
		wantNative = 1
	}
	if native != wantNative {
		t.Fatalf("native fallback count %d, want %d", native, wantNative)
	}
	privacy.AggregateOnly = true
	privacy.K = 2
	requireHTTP(t, putPrivacyTest(t, p.observabilityFixture, privacy), 200)
	w = p.as("owner", "GET", "/api/dlp/status?device_id="+p.device, nil)
	requireHTTP(t, w, 200)
	var aggregate struct {
		Items  []json.RawMessage
		Counts map[string]int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &aggregate); err != nil {
		t.Fatal(err)
	}
	if len(aggregate.Items) != 0 || len(aggregate.Counts) != 0 || strings.Contains(w.Body.String(), p.device) {
		t.Fatal("two components disclosed a single device below k")
	}
	p.scan(t, "Safari aggregate diagnostics", w.Body.Bytes())
}
