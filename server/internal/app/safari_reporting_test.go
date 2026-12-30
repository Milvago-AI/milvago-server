package app

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSafariReportingHeartbeatKeepsIdentityAndTimeBounds(t *testing.T) {
	now := time.Now().UTC()
	raw, err := encodeHeartbeatBrowsers([]heartbeatBrowser{{Tool: "safari", LastSeen: now}}, now)
	if err != nil {
		t.Fatal(err)
	}
	var reported map[string]time.Time
	if json.Unmarshal(raw, &reported) != nil || len(reported) != 1 || !reported["safari"].Equal(now) {
		t.Fatal("Safari identity lost during heartbeat encoding")
	}
	for _, entry := range []heartbeatBrowser{{Tool: "Safari", LastSeen: now}, {Tool: "unknown", LastSeen: now}, {Tool: "safari", LastSeen: now.Add(6 * time.Minute)}, {Tool: "safari", LastSeen: now.Add(-25 * time.Hour)}} {
		if _, err = encodeHeartbeatBrowsers([]heartbeatBrowser{entry}, now); err == nil {
			t.Fatal("invalid browser identity or time accepted")
		}
	}
}

func TestSafariReportingPageSimulation(t *testing.T) {
	now := time.Now().UTC()
	simulation := func() V2Event {
		return V2Event{
			ID: "11111111-1111-4111-8111-111111111111", Kind: "prompt", OccurredAt: now,
			Provider: "chatgpt.com", Source: "browser", Tool: "safari", Action: "observed",
			Detector: "dom", CatalogRevision: new(int64), PolicyRevision: 7, Labels: []string{},
			DLP: &DLPTrace{
				Fingerprint: strings.Repeat("a", 64), Action: "observe", Delivery: "prepared",
				Decisions: []DLPDecision{{
					RuleID: "preview", RuleRevision: 1, RuleName: "Preview", Mode: "simulation",
					Consequence: "block", Scope: "true", Condition: "true", Outcome: "simulated",
				}},
			},
		}
	}
	v := simulation()
	if err := validateV2(&v, now); err != nil {
		t.Fatalf("local simulation rejected: %v", err)
	}
	second := v.DLP.Decisions[0]
	second.RuleID, second.Consequence = "another", "mask"
	v.DLP.Decisions = append(v.DLP.Decisions, second)
	if err := validateV2(&v, now); err != nil {
		t.Fatalf("multiple simulations rejected: %v", err)
	}
	for name, change := range map[string]func(*V2Event){
		"network":     func(v *V2Event) { v.Detector = "network" },
		"catalog":     func(v *V2Event) { v.CatalogRevision = nil },
		"delivery":    func(v *V2Event) { v.DLP.Delivery = "observed" },
		"cancelled":   func(v *V2Event) { v.DLP.Delivery = "cancelled" },
		"model":       func(v *V2Event) { v.Model = "fixture" },
		"transformed": func(v *V2Event) { v.DLP.Action = "transform" },
		"blocked":     func(v *V2Event) { v.Action = "blocked" },
		"active":      func(v *V2Event) { v.DLP.Decisions[0].Mode = "active" },
		"outcome":     func(v *V2Event) { v.DLP.Decisions[0].Outcome = "blocked" },
		"condition":   func(v *V2Event) { v.DLP.Decisions[0].Condition = "unknown" },
		"scope":       func(v *V2Event) { v.DLP.Decisions[0].Scope = "unknown" },
		"empty":       func(v *V2Event) { v.DLP.Decisions = nil },
		"mixed": func(v *V2Event) {
			other := second
			other.Mode, other.Outcome = "active", "overridden"
			v.DLP.Decisions = append(v.DLP.Decisions, other)
		},
	} {
		value := simulation()
		change(&value)
		if validateV2(&value, now) == nil {
			t.Errorf("inconsistent page simulation accepted: %s", name)
		}
	}
}

func TestSafariReportingLocalReviewOnly(t *testing.T) {
	now := time.Now().UTC()
	review := func(cancel bool) V2Event {
		t.Helper()
		v := V2Event{ID: "11111111-1111-4111-8111-111111111111", Kind: "prompt", OccurredAt: now, Provider: "claude.ai", Source: "browser", Tool: "safari", Action: "observed", Labels: []string{}, PolicyRevision: 1}
		v.DLP = &DLPTrace{Fingerprint: strings.Repeat("a", 64), Action: "observe", Delivery: "prepared", Decisions: []DLPDecision{{RuleID: "review", RuleRevision: 1, RuleName: "Review", Mode: "active", Consequence: "warn", Condition: "true", Scope: "true", Outcome: "prepared"}}}
		if cancel {
			v.DLP.Action, v.DLP.Delivery, v.DLP.Decisions[0].Outcome = "review", "cancelled", "cancelled"
			v.CharactersKnown = new(bool)
		} else {
			v.Detector, v.CatalogRevision = "dom", new(int64)
		}
		return v
	}
	for _, cancel := range []bool{false, true} {
		v := review(cancel)
		if err := validateV2(&v, now); err != nil || v.Detector != "dom" {
			t.Fatalf("page review rejected or attributed outside the DOM (cancel=%t): %v", cancel, err)
		}
		for name, mutate := range map[string]func(*V2Event){
			"network":     func(v *V2Event) { v.Detector = "network" },
			"both":        func(v *V2Event) { v.Detector = "both" },
			"other tool":  func(v *V2Event) { v.Tool = "arc" },
			"model":       func(v *V2Event) { v.Model = "fixture" },
			"blocked":     func(v *V2Event) { v.Action = "blocked" },
			"body":        func(v *V2Event) { v.BodyBytes = new(int64) },
			"observed":    func(v *V2Event) { v.DLP.Delivery = "observed" },
			"scope":       func(v *V2Event) { v.DLP.Decisions[0].Scope = "unknown" },
			"no review":   func(v *V2Event) { v.DLP.Decisions[0].Consequence = "observe" },
			"simulation":  func(v *V2Event) { v.DLP.Decisions[0].Mode = "simulation" },
			"sent":        func(v *V2Event) { v.DLP.Decisions[0].Outcome = "observed_after_send" },
			"mixed":       func(v *V2Event) { v.DLP.Decisions[0].Outcome = "blocked" },
			"no evidence": func(v *V2Event) { v.DLP.Decisions = nil },
		} {
			value := review(cancel)
			mutate(&value)
			if validateV2(&value, now) == nil {
				t.Fatalf("invalid review accepted: %s (cancel=%t)", name, cancel)
			}
		}
	}
	for _, revision := range []int64{-1, 0, 7, 1000000000001} {
		v := review(false)
		v.CatalogRevision = &revision
		if err := validateV2(&v, now); (err == nil) != (revision == 0 || revision == 7) {
			t.Fatalf("unexpected result for DOM catalog revision %d: %v", revision, err)
		}
	}
	for _, mutate := range []func(*V2Event){
		func(v *V2Event) { v.Detector = "" },
		func(v *V2Event) { v.CatalogRevision = nil },
	} {
		v := review(false)
		mutate(&v)
		if validateV2(&v, now) == nil {
			t.Fatal("prepared review lost DOM attribution")
		}
	}
	for _, mutate := range []func(*V2Event){
		func(v *V2Event) { v.CatalogRevision = new(int64) },
		func(v *V2Event) { v.Prompt = new(string) },
		func(v *V2Event) { v.Files = []string{"test"} },
		func(v *V2Event) { v.CharactersKnown = nil },
		func(v *V2Event) { v.CorrelationID = "test" },
		func(v *V2Event) { v.DLP.Action = "observe" },
	} {
		v := review(true)
		mutate(&v)
		if validateV2(&v, now) == nil {
			t.Fatal("cancellation accepted submission metadata")
		}
	}
	v := review(false)
	v.DLP.Action = "transform"
	if validateV2(&v, now) == nil {
		t.Fatal("transformation accepted without a transformation rule")
	}
	mask := v.DLP.Decisions[0]
	mask.RuleID, mask.Consequence = "mask", "mask"
	v.DLP.Decisions = append(v.DLP.Decisions, mask)
	if err := validateV2(&v, now); err != nil {
		t.Fatal(err)
	}
	for _, effect := range []string{"mask", "replace"} {
		for _, cancelled := range []bool{false, true} {
			preview := review(cancelled)
			preview.DLP.Decisions[0].Consequence = effect
			if !cancelled {
				if validateV2(&preview, now) == nil {
					t.Fatal("transformation accepted as an unmodified submission")
				}
				preview.DLP.Action = "transform"
			}
			if err := validateV2(&preview, now); err != nil {
				t.Fatal(err)
			}
			preview.DLP.Decisions[0].Condition = "unknown"
			if validateV2(&preview, now) == nil {
				t.Fatal("transformation accepted without a positive decision")
			}
		}
	}
}

func TestSafariReportingEventsKeepChannelAndBodyValidation(t *testing.T) {
	now := time.Now().UTC()
	base := V2Event{ID: "11111111-1111-4111-8111-111111111111", Kind: "navigation", OccurredAt: now, Provider: "chatgpt.com", Source: "browser", Tool: "safari", Action: "observed", Labels: []string{}, PolicyRevision: 1}
	if err := validateV2(&base, now); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*V2Event){func(v *V2Event) { v.Source = "native" }, func(v *V2Event) { v.Tool = "Safari" }, func(v *V2Event) { v.URL = "https://other.example.test/" }, func(v *V2Event) { v.Labels = []string{"<image>"} }} {
		value := base
		mutate(&value)
		if validateV2(&value, now) == nil {
			t.Fatal("invalid Safari event accepted")
		}
	}
}

func TestSafariReportingHealthPreservesDiscoveryConsent(t *testing.T) {
	now := time.Now().UTC()
	batch := DetectorBatch{ID: "22222222-2222-4222-8222-222222222222", Tool: "safari", ExtensionVersion: "0.7.44", CatalogState: "missing", Start: now, End: now, Candidates: []CandidateCounter{{Domain: "synthetic.example.test", Signals: []string{"sse"}, Count: 1}}}
	if err := (&App{}).validateDetectorBatch(&batch, now, PrivacyView{}); err != nil {
		t.Fatal(err)
	}
	if len(batch.Candidates) != 0 {
		t.Fatal("discovery data survived without consent")
	}
	batch.Tool = "Safari"
	if (&App{}).validateDetectorBatch(&batch, now, PrivacyView{}) == nil {
		t.Fatal("unknown detector identity accepted")
	}
}

func TestSafariReportingCannotClaimRequestDLP(t *testing.T) {
	// Vocabulary acceptance must not turn a detection-only browser into an
	// applied component. Refusal precedes any device/database operation.
	for _, status := range []string{"applied", "unavailable"} {
		for _, mechanism := range []string{"browser-engine", "browser-request"} {
			body := `{"fingerprint":"` + strings.Repeat("a", 64) + `","channel":"browser","tool":"safari","mechanism":"` + mechanism + `","status":"` + status + `"}`
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/api/agent/dlp/enforcement", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			(&App{}).dlpEnforcement(w, r)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "Invalid browser DLP component.") {
				t.Fatalf("unqualified Safari DLP reached device authorization: status=%d body=%s", w.Code, w.Body.String())
			}
		}
	}
}

func TestSafariReportingEventsCannotClaimRequestPrevention(t *testing.T) {
	now := time.Now().UTC()
	base := V2Event{ID: "11111111-1111-4111-8111-111111111111", Kind: "prompt", OccurredAt: now, Provider: "chatgpt.com", Source: "browser", Tool: "safari", Action: "blocked", Labels: []string{}, PolicyRevision: 1}
	for _, reason := range []string{"", "model_denied", "model_unknown", "control_unavailable", "keyword", "upload_blocked"} {
		value := base
		value.DecisionReason = reason
		if strings.HasPrefix(reason, "model_") || reason == "control_unavailable" {
			value.PlatformID = "chatgpt"
		}
		if validateV2(&value, now) == nil {
			t.Fatal("Safari event invented request prevention", reason)
		}
	}
	trace := DLPTrace{Fingerprint: strings.Repeat("a", 64), Action: "block", Delivery: "not_sent", Decisions: []DLPDecision{{RuleID: "synthetic-rule", RuleRevision: 1, RuleName: "Synthetic rule", Mode: "active", Consequence: "block", Condition: "true", Scope: "true", Outcome: "blocked"}}}
	if !validDLPTrace(&trace) {
		t.Fatal("invalid trace fixture")
	}
	base.DLP = &trace
	if validateV2(&base, now) == nil {
		t.Fatal("Safari event carried a DLP trace without request custody")
	}
	page := base
	page.Detector = "dom"
	if err := validateV2(&page, now); err != nil {
		t.Fatal("local page refusal rejected", err)
	}
	for name, mutate := range map[string]func(*V2Event){
		"network":      func(v *V2Event) { v.Detector = "network" },
		"both":         func(v *V2Event) { v.Detector = "both" },
		"observed":     func(v *V2Event) { v.Action = "observed" },
		"request":      func(v *V2Event) { v.BodyBytes = new(int64) },
		"reason":       func(v *V2Event) { v.DecisionReason = "keyword" },
		"draft":        func(v *V2Event) { v.Prompt = new(string) },
		"file":         func(v *V2Event) { v.Files = []string{"fixture.txt"} },
		"model":        func(v *V2Event) { v.Model = "fixture" },
		"missing":      func(v *V2Event) { v.DLP = nil },
		"delivered":    func(v *V2Event) { v.DLP.Delivery = "observed" },
		"review":       func(v *V2Event) { v.DLP.Action = "review" },
		"simulation":   func(v *V2Event) { v.DLP.Decisions[0].Mode = "simulation" },
		"overridden":   func(v *V2Event) { v.DLP.Decisions[0].Outcome = "overridden" },
		"observe only": func(v *V2Event) { v.DLP.Decisions[0].Consequence = "observe" },
	} {
		value, evidence := page, trace
		evidence.Decisions = append([]DLPDecision(nil), trace.Decisions...)
		value.DLP = &evidence
		mutate(&value)
		if validateV2(&value, now) == nil {
			t.Errorf("accepted inconsistent Safari refusal: %s", name)
		}
	}
	base.Tool = "chrome"
	if err := validateV2(&base, now); err != nil {
		t.Fatal("existing qualified browser event regressed", err)
	}
	base.Tool, base.Action, base.DLP = "safari", "observed", nil
	base.PlatformID, base.Model = "chatgpt", "synthetic-model"
	if err := validateV2(&base, now); err != nil {
		t.Fatal("observed model metadata rejected", err)
	}
}
