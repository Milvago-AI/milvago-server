package app

import (
	"encoding/json"
	"testing"
)

func TestDLPBrowserDecisionPrecedence(t *testing.T) {
	f := newDLPFixtureWithoutDefaultRules(t)
	policy := defaultDLP("endpoint")
	policy.Inspection = true
	policy.Journal = true
	policy.Detectors = append(policy.Detectors, DLPDetector{
		ID: "case-number", Name: "Case number",
		Definition: dlpJSON(map[string]any{"kind": "regex", "pattern": `\bCASE-[0-9]{6}\b`, "ignore_case": false}),
	})
	scope := dlpJSON(map[string]string{"op": "eq", "field": "channel", "value": "browser"})
	contains := func(value string) json.RawMessage {
		return dlpJSON(map[string]any{"op": "contains", "field": "prompt", "value": value, "ignore_case": false, "whole_word": false})
	}
	block := dlpJSON(map[string]string{"action": "block"})
	number := DLPRule{
		ID: "number", Revision: 1, Name: "Number", Mode: "simulation", Priority: 10, Scope: scope,
		Condition:   dlpJSON(map[string]any{"op": "matches", "field": "prompt", "detector": "case-number", "minimum": 1}),
		Consequence: block,
	}
	review := DLPRule{
		ID: "review", Revision: 1, Name: "Review", Mode: "active", Priority: 20, Scope: scope,
		Condition: contains("REVIEW"), Consequence: dlpJSON(map[string]string{"action": "warn"}), Message: "Confirm this example.",
	}
	deny := DLPRule{
		ID: "deny", Revision: 1, Name: "Deny", Mode: "active", Priority: 30, Scope: scope,
		Condition: contains("DENY"), Consequence: block,
	}

	// Evaluate the saved policy, including server-assigned rule revisions.
	settings := readDLPSettings(t, f)
	stored := make(map[string]DLPRule)
	save := func(rules ...DLPRule) {
		t.Helper()
		for i, rule := range rules {
			if prior, ok := stored[rule.ID]; ok {
				rules[i].Revision = prior.Revision
			}
		}
		policy.Rules = rules
		w := f.call("PUT", "/api/dlp/settings", map[string]any{"revision": settings.Revision, "policy": policy, "inherited": false}, f.csrf)
		requireHTTP(t, w, 200)
		next := readDLPSettings(t, f)
		if next.Revision <= settings.Revision || len(next.Policy.Rules) != len(rules) {
			t.Fatal("expected a new browser policy revision")
		}
		settings = next
		clear(stored)
		for _, rule := range settings.Policy.Rules {
			stored[rule.ID] = rule
		}
		for _, rule := range rules {
			got := stored[rule.ID]
			if got.Revision < 1 || got.Mode != rule.Mode || got.Priority != rule.Priority {
				t.Fatalf("unexpected saved settings for %s", rule.ID)
			}
		}
	}
	check := func(prompt, action, text string, outcomes map[string]string) {
		t.Helper()
		input := DLPInput{Policy: settings.Policy, Texts: map[string][]string{"prompt": {prompt}}, Facts: map[string]string{"channel": "browser"}}
		w := f.call("POST", "/api/dlp/evaluate", input, f.csrf)
		requireHTTP(t, w, 200)
		var out DLPOutput
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		got := out.Texts["prompt"]
		if out.Action != action || out.Confirmation != (action == "review") || out.Transformed != (text != prompt) || len(got) != 1 || got[0] != text {
			t.Fatalf("expected %s, got %s (confirmation %t, transformation %t)", action, out.Action, out.Confirmation, out.Transformed)
		}
		if len(out.Decisions) != len(outcomes) {
			t.Fatalf("expected %d decisions, got %d", len(outcomes), len(out.Decisions))
		}
		for _, d := range out.Decisions {
			rule := stored[d.RuleID]
			want, ok := outcomes[d.RuleID]
			if !ok || d.Outcome != want || d.RuleRevision != rule.Revision || d.Mode != rule.Mode {
				t.Fatalf("unexpected decision for %s, revision %d, outcome %s", d.RuleID, d.RuleRevision, d.Outcome)
			}
			if d.Mode == "simulation" && d.Consequence != "block" {
				t.Fatal("expected a simulated block")
			}
			delete(outcomes, d.RuleID)
		}
	}

	const reference = "Case CASE-123456"
	save(number)
	check(reference, "observe", reference, map[string]string{"number": "simulated"})
	check("Case CASE-12345", "observe", "Case CASE-12345", nil)

	number.Mode = "active"
	number.Consequence = dlpJSON(map[string]string{"action": "mask", "detector": "case-number", "label": "CASE"})
	const combined = reference + " REVIEW DENY"
	for range 2 {
		save(number, review, deny)
		check(reference, "transform", "Case [CASE]", map[string]string{"number": "prepared"})
		check("REVIEW", "review", "REVIEW", map[string]string{"review": "prepared"})
		check(combined, "block", combined, map[string]string{"number": "overridden", "review": "overridden", "deny": "blocked"})
		number.Priority, deny.Priority = deny.Priority, number.Priority
	}
}
