package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDLPPolicyAndHistoricalAttribution(t *testing.T) {
	f := newDLPFixtureWithoutDefaultRules(t)
	if _, err := f.admin.Exec(context.Background(), `UPDATE settings SET retention_days=365 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	privacy := defaultPrivacy()
	privacy.IdentityDays = 7
	privacyRaw, _ := json.Marshal(privacy)
	if _, err := f.admin.Exec(context.Background(), `INSERT INTO privacy_settings(organization_id,configuration) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration`, f.org, privacyRaw); err != nil {
		t.Fatal(err)
	}
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(context.Background(), `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind,capabilities) VALUES($1,$2,'DLP fixture','test','0.7.0','approved','browser','["dlp-v1","dlp-confirm-v1"]') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	callDevice := func(method, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		return w
	}
	var settings DLPSettings
	get := f.call("GET", "/api/dlp/settings", nil, "")
	requireHTTP(t, get, 200)
	if err := json.Unmarshal(get.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	settings.Policy = defaultDLP("endpoint")
	settings.Policy.Inspection = true
	settings.Policy.Rules = []DLPRule{{ID: "fixture-rule", Revision: 1, Name: "Frozen rule name", Mode: "active", Priority: 10, Condition: dlpJSON(map[string]any{"op": "contains", "field": "prompt", "value": "synthetic-secret", "ignore_case": true, "whole_word": false}), Scope: dlpJSON(map[string]string{"op": "true"}), Consequence: dlpJSON(map[string]string{"action": "block"})}}
	settings.Policy.Rules = append(settings.Policy.Rules, DLPRule{ID: "prepared-rule", Revision: 1, Name: "Prepared rule name", Mode: "active", Priority: 11, Condition: dlpJSON(map[string]any{"op": "contains", "field": "prompt", "value": "Tomate", "ignore_case": false, "whole_word": false}), Scope: dlpJSON(map[string]string{"op": "true"}), Consequence: dlpJSON(map[string]any{"action": "replace", "value": "Tomate", "replacement": "Carotte", "ignore_case": false, "whole_word": false})})
	settings.Policy.Rules = append(settings.Policy.Rules, DLPRule{
		ID: "review-rule", Revision: 1, Name: "Local review", Mode: "active", Priority: 12,
		Condition:   dlpJSON(map[string]any{"op": "contains", "field": "prompt", "value": "review-example", "ignore_case": false, "whole_word": false}),
		Scope:       dlpJSON(map[string]string{"op": "eq", "field": "channel", "value": "browser"}),
		Consequence: dlpJSON(map[string]string{"action": "warn"}), Message: "Confirm this example.",
	})
	simulated := settings.Policy.Rules[0]
	simulated.ID, simulated.Name, simulated.Mode, simulated.Priority = "simulation-rule", "Local simulation", "simulation", 13
	settings.Policy.Rules = append(settings.Policy.Rules, simulated)
	saved := f.call("PUT", "/api/dlp/settings", map[string]any{"revision": settings.Revision, "policy": settings.Policy, "inherited": false}, f.csrf)
	requireHTTP(t, saved, 200)
	if err := json.Unmarshal(saved.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	// A stale editor must not replace an independently changed DLP policy.
	requireHTTP(t, f.call("PUT", "/api/dlp/settings", map[string]any{"revision": settings.Revision - 1, "policy": settings.Policy, "inherited": false}, f.csrf), 409)
	signed := callDevice("GET", "/v4/policy", nil)
	requireHTTP(t, signed, 200)
	devicePolicyVersion := func() (int64, string) {
		t.Helper()
		var revision int64
		var writtenBy string
		if err := f.admin.QueryRow(context.Background(), `SELECT revision,xmin::text FROM public.dlp_device_policy_versions
WHERE organization_id=$1 AND device_id=$2`, f.org, device).Scan(&revision, &writtenBy); err != nil {
			t.Fatal(err)
		}
		return revision, writtenBy
	}
	initialRevision, initialWriter := devicePolicyVersion()
	requireHTTP(t, callDevice("GET", "/v4/policy", nil), 200)
	if revision, writer := devicePolicyVersion(); revision != initialRevision || writer != initialWriter {
		t.Fatalf("unchanged policy rewrote its version: revision %d to %d, transaction %s to %s", initialRevision, revision, initialWriter, writer)
	}
	var envelope map[string]string
	if err := json.Unmarshal(signed.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope["payload"])
	if err != nil {
		t.Fatal(err)
	}
	var delivered struct {
		Version  int                        `json:"version"`
		Revision int64                      `json:"revision"`
		Config   map[string]json.RawMessage `json:"config"`
	}
	if err = json.Unmarshal(raw, &delivered); err != nil {
		t.Fatal(err)
	}
	if delivered.Version != 4 || delivered.Revision < 1 {
		t.Fatal("missing v4 policy")
	}
	var fingerprint string
	_ = json.Unmarshal(delivered.Config["dlp_fingerprint"], &fingerprint)
	event := V2Event{ID: "bfe5640b-503d-4c3e-a15d-874091f833df", Kind: "prompt", OccurredAt: time.Now().UTC(), Provider: "claude.ai", Source: "browser", Tool: "chrome", Action: "blocked", Characters: 16, Labels: []string{}, PolicyRevision: delivered.Revision, DLP: &DLPTrace{Fingerprint: fingerprint, Action: "block", Delivery: "not_sent", Decisions: []DLPDecision{{RuleID: "fixture-rule", RuleRevision: 1, RuleName: "Frozen rule name", Mode: "active", Consequence: "block", Condition: "true", Scope: "true", Outcome: "blocked"}}}}
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{event}}), 200)
	var lifetime float64
	if err = f.admin.QueryRow(context.Background(), `SELECT extract(epoch FROM expires_at-occurred_at) FROM dlp_decisions WHERE event_id=$1`, event.ID).Scan(&lifetime); err != nil || lifetime != 365*24*3600 {
		t.Fatal("DLP lifetime was tied to identity or thirty days", lifetime, err)
	}
	// The retry is idempotent. No content is necessary for rule attribution.
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{event}}), 200)
	var count int
	if err = f.admin.QueryRow(context.Background(), `SELECT count(*) FROM dlp_decisions WHERE event_id=$1`, event.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("decision deduplication: %d %v", count, err)
	}
	next := event
	next.ID = "bfe5640b-503d-4c3e-a15d-874091f833de"
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{event, next}}), 200)
	if err = f.admin.QueryRow(context.Background(), `SELECT count(*) FROM dlp_decisions
 WHERE device_id=$1 AND event_id IN ($2,$3) AND policy_fingerprint=$4 AND delivery='not_sent'`, device, event.ID, next.ID, fingerprint).Scan(&count); err != nil || count != 2 {
		t.Fatalf("batch did not preserve DLP attribution across insert and replay: %d %v", count, err)
	}
	detail := f.call("GET", "/api/shadow/events/"+event.ID+"?device_id="+device, nil, "")
	requireHTTP(t, detail, 200)
	if !strings.Contains(detail.Body.String(), "Frozen rule name") || strings.Contains(detail.Body.String(), "synthetic-secret") {
		t.Fatal("attribution missing or detector evidence leaked")
	}
	// A Safari page refusal stays local even if a completion arrives later.
	page := event
	page.ID, page.Tool, page.Detector = "bfe5640b-503d-4c3e-a15d-874091f833ea", "safari", "dom"
	for range 2 {
		requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{page}}), 200)
	}
	late := map[string]any{"completions": []V2Completion{{ID: page.ID, Model: "fixture-model"}}}
	reply := callDevice("POST", "/v2/events/complete", late)
	requireHTTP(t, reply, 200)
	if strings.Contains(reply.Body.String(), page.ID) {
		t.Fatal("late completion promoted a page refusal to a network event")
	}
	pageDetail := f.call("GET", "/api/shadow/events/"+page.ID+"?device_id="+device, nil, "")
	requireHTTP(t, pageDetail, 200)
	if !strings.Contains(pageDetail.Body.String(), "Frozen rule name") || strings.Contains(pageDetail.Body.String(), "fixture-model") {
		t.Fatal("page refusal lost its attribution or gained network metadata")
	}
	// A simulated block is a local observation, including after a retry or a late completion.
	trial := page
	trial.ID, trial.Action, trial.CatalogRevision = "bfe5640b-503d-4c3e-a15d-874091f833ef", "observed", new(int64)
	trial.DLP = &DLPTrace{
		Fingerprint: fingerprint, Action: "observe", Delivery: "prepared",
		Decisions: []DLPDecision{{
			RuleID: simulated.ID, RuleRevision: 1, RuleName: simulated.Name, Mode: "simulation",
			Consequence: "block", Condition: "true", Scope: "true", Outcome: "simulated",
		}},
	}
	for range 2 {
		requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{trial}}), 200)
	}
	notice := callDevice("POST", "/v2/events/complete", map[string]any{"completions": []V2Completion{{ID: trial.ID, Model: "fixture-model"}}})
	requireHTTP(t, notice, 200)
	trialDetail := f.call("GET", "/api/shadow/events/"+trial.ID+"?device_id="+device, nil, "")
	requireHTTP(t, trialDetail, 200)
	var result struct {
		Event ShadowEventView `json:"event"`
	}
	if err := json.Unmarshal(trialDetail.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	view := result.Event
	if view.HasContent || view.ID != trial.ID || view.Detector != "dom" ||
		view.Model != "" || view.Action != "observed" || view.DLP == nil || view.DLP.Delivery != "prepared" ||
		len(view.DLP.Decisions) != 1 || view.DLP.Decisions[0].Outcome != "simulated" || view.DLP.Decisions[0].RuleID != simulated.ID {
		t.Fatal("page simulation lost its attribution or gained network metadata")
	}
	trial.ID = "bfe5640b-503d-4c3e-a15d-874091f833f0"
	trial.DLP.Decisions[0].RuleRevision++
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{trial}}), 400)

	// A page review is a local decision, even if a completion follows it.
	for _, cancelled := range []bool{false, true} {
		review := page
		review.ID, review.Action, review.Detector = "bfe5640b-503d-4c3e-a15d-874091f833eb", "observed", ""
		review.DLP = &DLPTrace{Fingerprint: fingerprint, Action: "observe", Delivery: "prepared", Decisions: []DLPDecision{{RuleID: "review-rule", RuleRevision: 1, RuleName: "Local review", Mode: "active", Consequence: "warn", Condition: "true", Scope: "true", Outcome: "prepared"}}}
		if cancelled {
			review.ID = "bfe5640b-503d-4c3e-a15d-874091f833ec"
			review.Characters, review.CharactersKnown = 0, new(bool)
			review.DLP.Action, review.DLP.Delivery, review.DLP.Decisions[0].Outcome = "review", "cancelled", "cancelled"
		} else {
			review.Detector, review.CatalogRevision = "dom", new(int64)
			review.CorrelationID, review.URL = "safari-local-review", "https://claude.ai/"
		}
		for range 2 {
			requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{review}}), 200)
		}
		update := callDevice("POST", "/v2/events/complete", map[string]any{"completions": []V2Completion{{ID: review.ID, Model: "fixture-model"}}})
		requireHTTP(t, update, 200)
		if strings.Contains(update.Body.String(), review.ID) {
			t.Fatal("completion promoted a page review")
		}
		detail := f.call("GET", "/api/shadow/events/"+review.ID+"?device_id="+device, nil, "")
		requireHTTP(t, detail, 200)
		if !strings.Contains(detail.Body.String(), "Local review") || !strings.Contains(detail.Body.String(), review.DLP.Delivery) || strings.Contains(detail.Body.String(), "fixture-model") {
			t.Fatal("review changed or lost its attribution")
		}
		review.ID = "bfe5640b-503d-4c3e-a15d-874091f833ed"
		review.DLP.Decisions[0].RuleRevision++
		requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{review}}), 400)
	}
	// Network completion advances an existing prepared trace and cannot fabricate
	// attribution or turn a blocked attempt into an observed transmission.
	completion := map[string]any{"completions": []V2Completion{{ID: event.ID, Model: "fixture-model"}}}
	requireHTTP(t, callDevice("POST", "/v2/events/complete", completion), 200)
	var delivery string
	if err = f.admin.QueryRow(context.Background(), `SELECT delivery FROM dlp_decisions WHERE event_id=$1`, event.ID).Scan(&delivery); err != nil || delivery != "not_sent" {
		t.Fatalf("blocked custody changed: %s %v", delivery, err)
	}
	prepared := event
	prepared.ID = "f692aa10-bf50-42d8-9699-4610463d8da7"
	prepared.Action = "observed"
	preparedTrace := *event.DLP
	preparedTrace.Delivery = "prepared"
	preparedTrace.Action = "transform"
	preparedTrace.Decisions = []DLPDecision{{RuleID: "prepared-rule", RuleRevision: 1, RuleName: "Prepared rule name", Mode: "active", Consequence: "replace", Condition: "true", Scope: "true", Outcome: "prepared", Occurrences: 1}}
	preparedTrace.Decisions[0].Outcome = "prepared"
	prepared.DLP = &preparedTrace
	for _, cancelled := range []bool{false, true} {
		preview := prepared
		preview.ID, preview.Tool = "fe3bdc25-ce1b-4737-91ca-90e09aab11f0", "safari"
		trace := preparedTrace
		trace.Decisions = append([]DLPDecision(nil), preparedTrace.Decisions...)
		preview.DLP = &trace
		if cancelled {
			preview.ID = "fe3bdc25-ce1b-4737-91ca-90e09aab11f1"
			preview.Characters, preview.CharactersKnown = 0, new(bool)
			trace.Action, trace.Delivery, trace.Decisions[0].Outcome = "review", "cancelled", "cancelled"
		} else {
			preview.Detector, preview.CatalogRevision = "dom", new(int64)
		}
		for range 2 {
			requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{preview}}), 200)
		}
		update := callDevice("POST", "/v2/events/complete", map[string]any{"completions": []V2Completion{{ID: preview.ID, Model: "fixture-model"}}})
		requireHTTP(t, update, 200)
		if strings.Contains(update.Body.String(), preview.ID) {
			t.Fatal("completion promoted a page transformation")
		}
		var recorded string
		if err := f.admin.QueryRow(context.Background(), `SELECT delivery FROM dlp_decisions WHERE event_id=$1`, preview.ID).Scan(&recorded); err != nil || recorded != trace.Delivery {
			t.Fatalf("page transformation lost attribution: %q %v", recorded, err)
		}
	}
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{prepared}}), 200)
	completion = map[string]any{"completions": []V2Completion{{ID: prepared.ID, Model: "fixture-model"}}}
	for range 2 {
		requireHTTP(t, callDevice("POST", "/v2/events/complete", completion), 200)
	}
	var frozen string
	if err = f.admin.QueryRow(context.Background(), `SELECT delivery,decisions::text FROM dlp_decisions WHERE event_id=$1`, prepared.ID).Scan(&delivery, &frozen); err != nil || delivery != "observed" || !strings.Contains(frozen, `"outcome": "observed"`) || !strings.Contains(frozen, "Prepared rule name") {
		t.Fatalf("completion evidence: %s %s %v", delivery, frozen, err)
	}
	settings.Policy.Rules[0].Name = "Renamed rule"
	renamed := f.call("PUT", "/api/dlp/settings", map[string]any{"revision": settings.Revision, "policy": settings.Policy, "inherited": false}, f.csrf)
	requireHTTP(t, renamed, 200)
	requireHTTP(t, callDevice("GET", "/v4/policy", nil), 200)
	if revision, writer := devicePolicyVersion(); revision <= initialRevision || writer == initialWriter {
		t.Fatalf("changed policy did not advance its version: revision %d to %d, transaction %s to %s", initialRevision, revision, initialWriter, writer)
	}
	detail = f.call("GET", "/api/shadow/events/"+event.ID+"?device_id="+device, nil, "")
	requireHTTP(t, detail, 200)
	if !strings.Contains(detail.Body.String(), "Frozen rule name") || strings.Contains(detail.Body.String(), "Renamed rule") {
		t.Fatal("historical attribution was rewritten")
	}
	forged := event
	forged.ID = "33de9629-c87c-4bd9-be65-14bfec8759a1"
	trace := *event.DLP
	trace.Decisions = append([]DLPDecision{}, trace.Decisions...)
	trace.Decisions[0].RuleName = "Forged rule"
	forged.DLP = &trace
	requireHTTP(t, callDevice("POST", "/v2/events", map[string]any{"events": []V2Event{forged}}), 400)
	list := f.call("GET", "/api/shadow/events?dlp_rule=fixture-rule", nil, "")
	requireHTTP(t, list, 200)
	if !strings.Contains(list.Body.String(), event.ID) {
		t.Fatal("rule filter omitted the blocked attempt")
	}
}
