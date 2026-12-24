package app

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// Every figure of the map is derived from one grouping of the events, so pin
// each of them on rows that differ by kind, model, action and attribution.
func TestCartographyTotalsSurviveGrouping(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	add := func(row threadEvent, model string) string {
		t.Helper()
		id := addThreadEvent(t, f, subject, device, row)
		if _, err := f.admin.Exec(ctx, "UPDATE shadow_events SET model=$3 WHERE organization_id=$1 AND id=$2", f.org, id, model); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add(threadEvent{at, "prompt", "one", "a", "observed", ""}, "")
	add(threadEvent{at.Add(time.Minute), "response", "one", "a", "observed", ""}, "early")
	add(threadEvent{at.Add(2 * time.Minute), "response", "one", "a", "observed", ""}, "late")
	add(threadEvent{at.Add(3 * time.Minute), "prompt", "two", "", "blocked", ""}, "named")
	add(threadEvent{at.Add(time.Hour), "prompt", "two", "", "observed", ""}, "")
	add(threadEvent{at, "navigation", "", "", "observed", ""}, "")
	orphan := add(threadEvent{at, "navigation", "", "", "observed", ""}, "")
	if _, err := f.admin.Exec(ctx, "UPDATE shadow_events SET collaborator_id=NULL WHERE organization_id=$1 AND id=$2", f.org, orphan); err != nil {
		t.Fatal(err)
	}
	w := f.call("GET", "/api/shadow/cartography", nil, "")
	requireHTTP(t, w, 200)
	var got struct {
		Totals map[string]int `json:"totals"`
		Flows  []struct {
			Model          string `json:"model"`
			Count, Blocked int
		} `json:"flows"`
		Series  []struct{ Requests int } `json:"series"`
		Capture []struct {
			Navigations, Requests int
			Seen                  int `json:"devices_seen"`
			Reporting             int `json:"devices_reporting"`
		} `json:"capture"`
		Unattributed int `json:"unattributed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"requests": 3, "responses": 2, "navigations": 2, "conversations": 2, "actors": 1, "tools": 1, "providers": 1, "models": 3, "blocked": 1}
	if !reflect.DeepEqual(got.Totals, want) || got.Unattributed != 1 {
		t.Fatal("totals changed", got.Totals, got.Unattributed)
	}
	flows := map[string][2]int{}
	for _, v := range got.Flows {
		flows[v.Model] = [2]int{v.Count, v.Blocked}
	}
	if !reflect.DeepEqual(flows, map[string][2]int{"late": {1, 0}, "named": {1, 1}, "unknown": {1, 0}}) {
		t.Fatal("flows changed", flows)
	}
	if len(got.Series) != 2 || got.Series[0].Requests != 2 || got.Series[1].Requests != 1 {
		t.Fatal("series changed", got.Series)
	}
	if len(got.Capture) != 1 || got.Capture[0].Navigations != 2 || got.Capture[0].Requests != 3 || got.Capture[0].Seen != 1 || got.Capture[0].Reporting != 1 {
		t.Fatal("capture changed", got.Capture)
	}
}
