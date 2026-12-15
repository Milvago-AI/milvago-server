package app

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func historicalQueryInput() (historicalQuery, time.Time) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	return historicalQuery{Version: 1, Family: "events", From: now.Add(-365 * 24 * time.Hour), Until: now, Filters: historicalQueryFilters{}}, now
}

func TestHistoricalQueryCanonicalFiltersAndUTCDoNotChangeMeaning(t *testing.T) {
	query, now := historicalQueryInput()
	query.From = query.From.In(time.FixedZone("synthetic", 4*3600))
	query.Filters.Providers = []string{"beta.example.test", "alpha.example.test", "beta.example.test"}
	query.Filters.Search = "literal ' ; SELECT * FROM synthetic --"
	input, _ := json.MarshalIndent(query, "", "  ")
	got, canonical, err := parseHistoricalQuery(input, now)
	if err != nil || !got.From.Equal(query.From) || got.From.Location() != time.UTC || len(got.Filters.Providers) != 2 || got.Filters.Providers[0] != "alpha.example.test" || got.Filters.Search != query.Filters.Search {
		t.Fatal("canonical query changed filter semantics", err)
	}
	_, again, err := parseHistoricalQuery(canonical, now)
	if err != nil || !bytes.Equal(canonical, again) {
		t.Fatal("persisted query did not round trip canonically", err)
	}
	if len(query.Filters.Providers) != 3 {
		t.Fatal("normalization mutated its caller's filter list")
	}
}

func TestHistoricalQueryRejectsAmbiguousMalformedAndImageShapedInputs(t *testing.T) {
	query, now := historicalQueryInput()
	valid, _ := json.Marshal(query)
	cases := [][]byte{
		[]byte(`null`), []byte(`[]`), []byte(`"data:image/png;base64,synthetic"`),
		[]byte(`{"v":1,"family":{"image":"synthetic"}}`),
		bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		bytes.Replace(valid, []byte(`"v":1`), []byte(`"V":1`), 1),
		bytes.Replace(valid, []byte(`"v":1`), []byte(`"v":1.0`), 1),
		bytes.Replace(valid, []byte(`"filters":{}`), []byte(`"filters":null`), 1),
		bytes.Replace(valid, []byte(`"filters":{}`), []byte(`"filters":{"providers":"synthetic"}`), 1),
		bytes.Replace(valid, []byte(`"include_content":false`), []byte(`"include_content":null`), 1),
		bytes.Replace(valid, []byte(`"family":"events"`), []byte(`"family":"events","sql":"SELECT 1"`), 1),
		append(bytes.Clone(valid), valid...), append(bytes.Clone(valid), 0xff),
		[]byte(strings.Repeat("[", 10) + "1" + strings.Repeat("]", 10)), bytes.Repeat([]byte{' '}, 16*1024+1),
	}
	for i, wire := range cases {
		if got, canonical, err := parseHistoricalQuery(wire, now); err == nil || canonical != nil || got.Version != 0 {
			t.Fatal("untrusted query was accepted", i, err)
		}
	}
}

func TestHistoricalQueryTimeAndFilterCeilingsIncludeExactThreeYears(t *testing.T) {
	initial, now := historicalQueryInput()
	initial.From = now.Add(-1095 * 24 * time.Hour)
	input, _ := json.Marshal(initial)
	if _, _, err := parseHistoricalQuery(input, now); err != nil {
		t.Fatal("exact1095-day history refused", err)
	}
	cases := []func(*historicalQuery){
		func(q *historicalQuery) { q.From = q.From.Add(-time.Microsecond) },
		func(q *historicalQuery) { q.Until = q.Until.Add(time.Microsecond) },
		func(q *historicalQuery) { q.From = q.Until },
		func(q *historicalQuery) { q.From = q.From.Add(time.Nanosecond) },
		func(q *historicalQuery) { q.Version = 2 }, func(q *historicalQuery) { q.Family = "unknown" },
		func(q *historicalQuery) { q.Filters.Search = strings.Repeat("x", 513) },
		func(q *historicalQuery) { q.Filters.Search = "synthetic\x00text" },
		func(q *historicalQuery) { q.Filters.Devices = []string{"image/png"} },
		func(q *historicalQuery) { q.Filters.Providers = make([]string, 129) },
		func(q *historicalQuery) { q.Filters.Subjects = []string{historicalTestID(1)} },
		func(q *historicalQuery) { q.Family = "health"; q.Identity = true },
		func(q *historicalQuery) { q.Family = "inventory"; q.Content = true },
	}
	for i, change := range cases {
		query := initial
		change(&query)
		input, _ := json.Marshal(query)
		if _, _, err := parseHistoricalQuery(input, now); err == nil {
			t.Fatal("query ceiling was not enforced", i)
		}
	}
}

func TestHistoricalQueryPermissionRequirementsNeverDefaultToEmptyAuthority(t *testing.T) {
	query, now := historicalQueryInput()
	query.Content = true
	query.Identity = true
	if err := query.validate(now); err != nil {
		t.Fatal(err)
	}
	required := query.requiredPermissions()
	if len(required) != 4 || required[0] != "events.read" || required[1] != "history.query" || required[2] != "content.read" || required[3] != "identity.reveal" {
		t.Fatal("sensitive history lost a permission requirement", required)
	}
	for _, family := range []string{"events", "conversations", "inventory", "health", "discovery", "dlp", "audit"} {
		query.Family = family
		if len(query.requiredPermissions()) < 1 {
			t.Fatal("family has no explicit permission", family)
		}
	}
	query.Family = "unknown"
	if query.requiredPermissions() != nil {
		t.Fatal("unknown family acquired authority")
	}
	query.Content = false
	query.Identity = false
	query.Family = "inventory"
	if got := query.requiredPermissions(); len(got) != 4 || got[0] != "policy.manage" || got[1] != "history.query" || got[2] != "discovery.read" || got[3] != "devices.read" {
		t.Fatal("AI inventory weakened its normal route permission", got)
	}
}
