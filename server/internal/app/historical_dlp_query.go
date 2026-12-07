package app

import "slices"

// Preserve the exact predicates of the interactive DLP journal. Conjunctions
// of rule predicates must match one decision, not different entries in a trace.
type historicalDLPFilters struct {
	EventID     string `json:"event_id,omitempty"`
	Channel     string `json:"channel,omitempty"`
	Delivery    string `json:"delivery,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Consequence string `json:"consequence,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
}

func validateHistoricalDLPFilters(family string, filters *historicalDLPFilters, kinds []string) error {
	if family != "dlp" {
		if filters != nil {
			return errHistoricalQuery
		}
		return nil
	}
	for _, action := range kinds {
		if !slices.Contains([]string{"observe", "block", "transform", "review"}, action) {
			return errHistoricalQuery
		}
	}
	if filters == nil {
		return nil
	}
	if (filters.EventID != "" && !historicalSourceUUID(filters.EventID)) ||
		(filters.Channel != "" && !slices.Contains([]string{"browser", "native"}, filters.Channel)) ||
		(filters.Delivery != "" && !slices.Contains(dlpDeliveries, filters.Delivery)) ||
		(filters.RuleID != "" && !historicalQueryText(filters.RuleID, 100)) ||
		(filters.Mode != "" && !slices.Contains([]string{"simulation", "active"}, filters.Mode)) ||
		(filters.Consequence != "" && !slices.Contains([]string{"observe", "warn", "block", "mask", "replace"}, filters.Consequence)) ||
		(filters.Outcome != "" && !slices.Contains(dlpDecisionOutcomes, filters.Outcome)) {
		return errHistoricalQuery
	}
	return nil
}

func historicalDLPMetadataScope(q historicalQuery) bool {
	return q.Family == "dlp" && !q.Content && !q.Identity && len(q.Filters.Subjects) == 0 && len(q.Filters.Providers) == 0
}

func (f historicalDLPFilters) decisionWire() []byte {
	fields := map[string]string{}
	for key, value := range map[string]string{"rule_id": f.RuleID, "mode": f.Mode, "consequence": f.Consequence, "outcome": f.Outcome} {
		if value != "" {
			fields[key] = value
		}
	}
	if len(fields) == 0 {
		return []byte("[]")
	}
	return dlpJSON([]map[string]string{fields})
}
