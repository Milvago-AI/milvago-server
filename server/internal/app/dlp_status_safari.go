package app

import (
	"encoding/json"
	"time"
)

// Presence is diagnostic input, never evidence of request custody or a policy
// applied by Safari. Omitted browser presence must not acquire a new timestamp.
func safariDLPDiagnostics(base dlpDeviceStatus, browsers []byte, now time.Time, inspection, ready bool) []dlpDeviceStatus {
	if len(browsers) == 0 || len(browsers) > 4096 || now.IsZero() {
		return nil
	}
	var presence map[string]json.RawMessage
	if json.Unmarshal(browsers, &presence) != nil {
		return nil
	}
	var seen time.Time
	if json.Unmarshal(presence["safari"], &seen) != nil || seen.IsZero() || seen.Before(now.Add(-3*time.Minute)) || seen.After(now.Add(30*time.Second)) {
		return nil
	}
	status := "unavailable"
	if !inspection {
		status = "disabled"
	} else if !ready {
		status = "needs_update"
	}
	items := make([]dlpDeviceStatus, 0, 2)
	for _, mechanism := range []string{"browser-engine", "browser-request"} {
		reported := seen.UTC()
		items = append(items, dlpDeviceStatus{
			DeviceID: base.DeviceID, Hostname: base.Hostname, Channel: "browser", Tool: "safari", Mechanism: mechanism,
			Expected: base.Expected, Status: status, ReportedAt: &reported,
		})
	}
	return items
}

func dlpReportedComponent(item dlpDeviceStatus, status *string, now time.Time) dlpDeviceStatus {
	if item.Channel == "browser" && item.Tool == "safari" {
		item.Applied = ""
		item.Status = "unavailable"
		return item
	}
	if item.ReportedAt != nil && item.Expected == item.Applied {
		if now.Sub(*item.ReportedAt) > 3*time.Minute || item.ReportedAt.After(now.Add(30*time.Second)) {
			item.Status = "unavailable"
		} else if status != nil {
			item.Status = *status
		}
	}
	return item
}
