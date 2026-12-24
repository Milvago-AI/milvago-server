package app

import (
	"encoding/json"
	"testing"
)

// An override saved before the setting existed carries the whole section without it:
// zero would silently turn the feature off for that organization, group or device.
func TestRestoredValueHoursAcrossScopes(t *testing.T) {
	section := func(raw string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"collection": json.RawMessage(raw)}
	}
	hours := func(c ShadowConfig, raw string) (ShadowConfig, int) {
		t.Helper()
		next, e := overlayShadow(c, section(raw))
		if e != nil {
			t.Fatal(e)
		}
		return next, next.Collection.RestoredValueHours
	}
	base := defaultShadowConfig()
	old := `{"enabled":true,"store_content":false,"store_file_names":false,"content_retention_days":7}`
	org, got := hours(base, old)
	if got != 24 {
		t.Fatalf("configuration saved before the setting: %d hours", got)
	}
	group, got := hours(org, `{"enabled":true,"content_retention_days":7,"restored_value_hours":4}`)
	if got != 4 {
		t.Fatalf("group override: %d hours", got)
	}
	device, got := hours(group, `{"enabled":true,"content_retention_days":7,"restored_value_hours":0}`)
	if got != 0 {
		t.Fatalf("device opt-out: %d hours", got)
	}
	if inherited, e := overlayShadow(device, nil); e != nil || inherited.Collection.RestoredValueHours != 0 {
		t.Fatal("an opt-out must survive a later read")
	}
	for hours, valid := range map[int]bool{-1: false, 0: true, 24: true, 25: false} {
		c := defaultShadowConfig()
		c.Collection.RestoredValueHours = hours
		if (validateCollectionShadow(c) == nil) != valid {
			t.Fatalf("%d hours: valid=%t expected", hours, valid)
		}
	}
	if _, e := overlayShadow(base, section(`{"enabled":true,"content_retention_days":7,"restored_value_hours":"image.png"}`)); e == nil {
		t.Fatal("a text must be refused")
	}
}

// The setting reaches the signed policy of a device from each level that may carry it.
func TestRestoredValueHoursReachTheDeviceIntegration(t *testing.T) {
	x := newDeviceGroupsFixture(t)
	group := x.createGroup(t, "Restored values")
	put := func(path string, status int, hours any) {
		t.Helper()
		w := x.owner("GET", path, nil)
		requireHTTP(t, w, 200)
		var current struct {
			Revision int64                      `json:"revision"`
			Config   map[string]json.RawMessage `json:"config"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &current); e != nil {
			t.Fatal(e)
		}
		var collection map[string]any
		_ = json.Unmarshal(current.Config["collection"], &collection)
		collection["restored_value_hours"] = hours
		config := map[string]any{"collection": collection}
		if path == "/api/shadow/settings" {
			for name, raw := range current.Config {
				if name != "collection" {
					config[name] = raw
				}
			}
		}
		requireHTTP(t, x.owner("PUT", path, map[string]any{"revision": current.Revision, "config": config, "inherit_sections": []string{}}), status)
	}
	expect := func(level string, hours int) {
		t.Helper()
		_, policy := x.signedPolicy(t)
		var collection CollectionConfig
		if e := json.Unmarshal(policy["collection"], &collection); e != nil || collection.RestoredValueHours != hours {
			t.Fatalf("%s: the device receives %s, want %d hours", level, policy["collection"], hours)
		}
	}
	device := "/api/devices/" + x.deviceID + "/shadow"
	expect("default", 24)
	put("/api/shadow/settings", 200, 8)
	expect("organization", 8)
	requireHTTP(t, x.assign(&group), 200)
	put("/api/groups/"+group+"/shadow", 200, 4)
	expect("group", 4)
	put(device, 200, 0)
	expect("device", 0)
	for _, refused := range []any{-1, 25, 1.5, "image.png"} {
		put(device, 400, refused)
	}
	expect("refused values change nothing", 0)
	requireHTTP(t, x.owner("PUT", device, map[string]any{"revision": x.deviceShadow(t).Revision, "config": map[string]any{}, "inherit_sections": []string{"collection"}}), 200)
	expect("back to the group", 4)
}
