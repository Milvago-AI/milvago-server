package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
)

func dlpRuleHasConfirmation(rule DLPRule) bool {
	// A transformed submission has the same confirmation boundary as Warn.
	// Projecting away only the review flag would silently authorize the send.
	if rule.Review {
		return true
	}
	var effect struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(rule.Consequence, &effect)
	return effect.Action == "warn"
}

func dlpHasConfirmation(policy DLPPolicy, activeOnly bool) bool {
	if activeOnly && !policy.Inspection {
		return false
	}
	return slices.ContainsFunc(policy.Rules, func(rule DLPRule) bool {
		return dlpRuleHasConfirmation(rule) && (!activeOnly || rule.Mode == "active")
	})
}

func collectDLPDetectorIDs(value any, found map[string]bool) {
	switch item := value.(type) {
	case map[string]any:
		if id, ok := item["detector"].(string); ok {
			found[id] = true
		}
		for _, child := range item {
			collectDLPDetectorIDs(child, found)
		}
	case []any:
		for _, child := range item {
			collectDLPDetectorIDs(child, found)
		}
	}
}

func dlpConsequenceDependencies(rule DLPRule, detectors map[string]json.RawMessage) []string {
	found := map[string]bool{}
	for _, raw := range []json.RawMessage{rule.Condition, rule.Consequence} {
		var value any
		_ = json.Unmarshal(raw, &value)
		collectDLPDetectorIDs(value, found)
	}
	for id := range found {
		var definition struct {
			Dictionary string `json:"dictionary"`
		}
		_ = json.Unmarshal(detectors[id], &definition)
		if definition.Dictionary != "" {
			found[definition.Dictionary] = true
		}
	}
	ids := []string{}
	for id := range found {
		ids = append(ids, id)
	}
	return ids
}

func validateDLPConsequenceChanges(ctx context.Context, before, next DLPPolicy) error {
	oldRules := map[string]DLPRule{}
	oldDefinitions := map[string]json.RawMessage{}
	definitions := map[string]json.RawMessage{}
	for _, rule := range before.Rules {
		oldRules[rule.ID] = rule
	}
	for _, detector := range before.Detectors {
		oldDefinitions[detector.ID] = detector.Definition
	}
	for _, detector := range next.Detectors {
		definitions[detector.ID] = detector.Definition
	}
	for _, rule := range next.Rules {
		previous, exists := oldRules[rule.ID]
		changed := !exists || dlpRuleBehavior(previous) != dlpRuleBehavior(rule) || previous.Message != rule.Message
		for _, id := range dlpConsequenceDependencies(rule, definitions) {
			oldJSON, _ := canonicalDLPJSON(oldDefinitions[id])
			newJSON, _ := canonicalDLPJSON(definitions[id])
			changed = changed || string(oldJSON) != string(newJSON)
		}
		// Existing advanced policies keep their behavior until the affected rule or
		// a detector it uses changes. Renaming unrelated library objects is harmless.
		if !changed || rule.Mode == "disabled" {
			continue
		}
		var result struct {
			Options struct {
				Valid bool   `json:"valid"`
				Error string `json:"error"`
			} `json:"options"`
		}
		if err := dlpEngine(ctx, map[string]any{"op": "consequences", "policy": next, "rule": rule}, &result); err != nil {
			return err
		}
		if !result.Options.Valid {
			return apiError{400, "dlp_consequence_incompatible", "The consequence is incompatible with this rule: " + strings.ReplaceAll(result.Options.Error, "_", " ") + "."}
		}
	}
	return nil
}

func dlpConfirmationPolicy(policy DLPPolicy) DLPPolicy {
	rules := []DLPRule{}
	for _, rule := range policy.Rules {
		if rule.Mode == "active" && dlpRuleHasConfirmation(rule) {
			rules = append(rules, rule)
		}
	}
	policy.Rules = rules
	return policy
}
