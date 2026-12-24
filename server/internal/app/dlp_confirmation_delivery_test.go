package app

import (
	"context"
	"encoding/json"
	"testing"
)

func confirmationTransformRule() DLPRule {
	return DLPRule{
		ID: "reviewed-replacement", Revision: 7, Name: "Reviewed replacement", Mode: "active", Priority: 3,
		Condition:   dlpJSON(map[string]any{"op": "contains", "field": "prompt", "value": "alpha", "ignore_case": false, "whole_word": false}),
		Scope:       dlpJSON(map[string]string{"op": "eq", "field": "channel", "value": "browser"}),
		Consequence: dlpJSON(map[string]any{"action": "replace", "value": "alpha", "replacement": "beta", "ignore_case": false, "whole_word": false}),
		Review:      true, Message: "Review this change.",
	}
}

func TestDLPReviewTransformParticipatesInConfirmationRequirements(t *testing.T) {
	policy := defaultDLP("endpoint")
	policy.Inspection = true
	active := confirmationTransformRule()
	disabled := active
	disabled.ID, disabled.Mode = "disabled", "disabled"
	simulated := active
	simulated.ID, simulated.Mode = "simulated", "simulation"
	ordinary := active
	ordinary.ID, ordinary.Review = "ordinary", false
	policy.Rules = []DLPRule{disabled, simulated, active, ordinary}
	if err := dlpEngine(context.Background(), map[string]any{"op": "validate", "policy": policy}, nil); err != nil {
		t.Fatal("confirmation fixture is not a valid policy", err)
	}
	if !dlpHasConfirmation(policy, true) || !dlpHasConfirmation(policy, false) {
		t.Fatal("reviewed transformation omitted from required confirmation")
	}
	required := dlpConfirmationPolicy(policy)
	if len(required.Rules) != 1 || required.Rules[0].ID != active.ID || required.Rules[0].Revision != active.Revision {
		t.Fatal("confirmation preflight lost the active transformed rule")
	}
	policy.Rules = []DLPRule{disabled, simulated, ordinary}
	if dlpHasConfirmation(policy, true) || !dlpHasConfirmation(policy, false) {
		t.Fatal("inactive transformations affected active-only requirements")
	}
	policy.Rules = []DLPRule{active}
	policy.Inspection = false
	if dlpHasConfirmation(policy, true) || !dlpHasConfirmation(policy, false) {
		t.Fatal("inspection switch was ignored")
	}
}

func TestDLPReviewTransformDeliveryBlocksWithoutConfirmationCapability(t *testing.T) {
	policy := defaultDLP("endpoint")
	policy.Inspection = true
	policy.Rules = []DLPRule{confirmationTransformRule()}
	if err := dlpEngine(context.Background(), map[string]any{"op": "validate", "policy": policy}, nil); err != nil {
		t.Fatal("delivery fixture is not a valid policy", err)
	}
	settings := DLPSettings{Policy: policy, Fingerprint: dlpFingerprint(policy)}
	for _, capabilities := range [][]string{nil, {}, {"dlp-v1"}, {"dlp-v1", "dlp-native-v1"}} {
		projected := dlpDeliverySettings(settings, capabilities)
		rule := projected.Policy.Rules[0]
		var effect struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(rule.Consequence, &effect); err != nil {
			t.Fatal(err)
		}
		if effect.Action != "block" || rule.Review || rule.ID != policy.Rules[0].ID || rule.Revision != policy.Rules[0].Revision || rule.Mode != "active" {
			t.Fatal("incompatible destination retained an unconfirmed transformation")
		}
		if projected.Fingerprint == settings.Fingerprint || projected.Fingerprint != dlpFingerprint(projected.Policy) {
			t.Fatal("delivered fingerprint does not bind the fallback policy")
		}
	}
	for _, capable := range []DLPSettings{dlpDeliverySettings(settings), dlpDeliverySettings(settings, []string{"dlp-v1", "dlp-confirm-v1"})} {
		if !capable.Policy.Rules[0].Review || string(capable.Policy.Rules[0].Consequence) != string(policy.Rules[0].Consequence) || capable.Fingerprint != settings.Fingerprint {
			t.Fatal("capable destination lost the original confirmation")
		}
	}
	if !settings.Policy.Rules[0].Review || settings.Fingerprint != dlpFingerprint(settings.Policy) {
		t.Fatal("delivery projection mutated the stored policy")
	}
}
