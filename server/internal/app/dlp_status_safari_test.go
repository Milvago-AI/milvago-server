package app

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func safariStatusPresence(at time.Time) []byte {
	raw, _ := json.Marshal(map[string]time.Time{"safari": at})
	return raw
}

func TestSafariReportingDLPDiagnosticsNeverInheritAppliedEvidence(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	old := now.Add(-time.Hour)
	base := dlpDeviceStatus{DeviceID: "fixture-device", Hostname: "authorized-alias", Expected: strings.Repeat("a", 64), Applied: strings.Repeat("b", 64), Channel: "native", Tool: "foreign", Mechanism: "local-proxy", Status: "applied", ReportedAt: &old}
	items := safariDLPDiagnostics(base, safariStatusPresence(now.Add(-time.Minute)), now, true, true)
	if len(items) != 2 {
		t.Fatalf("missing diagnostics: %+v", items)
	}
	for i, item := range items {
		if item.Tool != "safari" || item.Channel != "browser" || item.Status != "unavailable" || item.Applied != "" || item.Expected != base.Expected || item.DeviceID != base.DeviceID || item.Hostname != base.Hostname || item.ReportedAt == nil || !item.ReportedAt.Equal(now.Add(-time.Minute)) {
			t.Fatalf("diagnostic invented policy evidence: %+v", item)
		}
		if item.Mechanism != []string{"browser-engine", "browser-request"}[i] {
			t.Fatal("unknown component", item.Mechanism)
		}
	}
	*items[0].ReportedAt = now
	if !old.Equal(now.Add(-time.Hour)) || base.Status != "applied" || base.Applied != strings.Repeat("b", 64) || !items[1].ReportedAt.Equal(now.Add(-time.Minute)) {
		t.Fatal("diagnostic data aliases original evidence or another component")
	}
}

func TestSafariReportingDLPDiagnosticsPreserveDisabledAndUpdateStates(t *testing.T) {
	now := time.Now().UTC()
	for _, sample := range []struct {
		inspection, ready bool
		want              string
	}{{false, true, "disabled"}, {false, false, "disabled"}, {true, false, "needs_update"}, {true, true, "unavailable"}} {
		items := safariDLPDiagnostics(dlpDeviceStatus{}, safariStatusPresence(now), now, sample.inspection, sample.ready)
		if len(items) != 2 {
			t.Fatal("missing component")
		}
		for _, item := range items {
			if item.Status != sample.want || item.Applied != "" {
				t.Fatalf("wrong readiness: %+v", item)
			}
		}
	}
}

func TestSafariReportingDLPDiagnosticsRequireOriginalFreshBoundedPresence(t *testing.T) {
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	for _, raw := range [][]byte{nil, []byte(`null`), []byte(`[]`), []byte(`{}`), []byte(`{"Safari":"2026-11-08T12:00:00Z"}`), []byte(`{"safari":{"image":"synthetic"}}`), []byte(`{"safari":null}`), []byte(`{"safari":1}`), []byte(`{"safari":"invalid"}`), []byte(strings.Repeat(" ", 4097)), safariStatusPresence(now.Add(-3*time.Minute - time.Nanosecond)), safariStatusPresence(now.Add(30*time.Second + time.Nanosecond))} {
		if items := safariDLPDiagnostics(dlpDeviceStatus{}, raw, now, true, true); len(items) != 0 {
			t.Fatalf("invalid or stale presence acquired a diagnostic: %s", raw)
		}
	}
	for _, at := range []time.Time{now.Add(-3 * time.Minute), now, now.Add(30 * time.Second)} {
		items := safariDLPDiagnostics(dlpDeviceStatus{}, safariStatusPresence(at), now, true, true)
		if len(items) != 2 || !items[0].ReportedAt.Equal(at) {
			t.Fatal("boundary or original timestamp lost")
		}
	}
	if len(safariDLPDiagnostics(dlpDeviceStatus{}, safariStatusPresence(now), time.Time{}, true, true)) != 0 {
		t.Fatal("unknown server clock accepted")
	}
}

func TestSafariReportingDLPStoredRowsCannotClaimAppliedWithoutPresence(t *testing.T) {
	now := time.Now().UTC()
	for _, mechanism := range []string{"browser-engine", "browser-request", "foreign"} {
		for _, status := range []string{"applied", "unavailable", "foreign"} {
			item := dlpDeviceStatus{Channel: "browser", Tool: "safari", Mechanism: mechanism, Expected: strings.Repeat("a", 64), Applied: strings.Repeat("a", 64), Status: "pending", ReportedAt: &now}
			actual := dlpReportedComponent(item, &status, now)
			if actual.Status != "unavailable" || actual.Applied != "" || item.Applied == "" {
				t.Fatalf("Safari inherited evidence: %+v", actual)
			}
		}
	}
}

func TestSafariReportingDLPDiagnosticsLeaveOtherComponentEvidenceUnchanged(t *testing.T) {
	now := time.Now().UTC()
	applied := "applied"
	for _, at := range []time.Time{now, now.Add(-3 * time.Minute), now.Add(30 * time.Second)} {
		item := dlpDeviceStatus{Channel: "browser", Tool: "chrome", Expected: strings.Repeat("a", 64), Applied: strings.Repeat("a", 64), Status: "pending", ReportedAt: &at}
		if actual := dlpReportedComponent(item, &applied, now); actual.Status != "applied" || actual.Applied != item.Applied {
			t.Fatalf("qualified evidence lost: %+v", actual)
		}
	}
	for _, at := range []time.Time{now.Add(-3*time.Minute - time.Nanosecond), now.Add(30*time.Second + time.Nanosecond)} {
		if actual := dlpReportedComponent(dlpDeviceStatus{Channel: "browser", Tool: "chrome", Expected: "a", Applied: "a", Status: "pending", ReportedAt: &at}, &applied, now); actual.Status != "unavailable" {
			t.Fatal("stale component revived")
		}
	}
	if actual := dlpReportedComponent(dlpDeviceStatus{Channel: "browser", Tool: "chrome", Expected: "a", Applied: "b", Status: "pending", ReportedAt: &now}, &applied, now); actual.Status != "pending" {
		t.Fatal("foreign policy report applied")
	}
}
