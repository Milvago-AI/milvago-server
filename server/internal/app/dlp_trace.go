package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"unicode"

	"github.com/jackc/pgx/v5"
)

var dlpDecisionOutcomes = []string{"unavailable", "simulated", "matched", "blocked", "overridden", "prepared", "final_blocked", "observed", "cancelled", "observed_after_send"}
var dlpDeliveries = []string{"not_sent", "prepared", "observed", "unknown", "cancelled"}

// DLPTrace contains only engine decisions and a signed policy identity. Original
// prompt values and detector evidence never belong in the metadata journal.
type DLPTrace struct {
	Fingerprint string        `json:"fingerprint"`
	Action      string        `json:"action"`
	Delivery    string        `json:"delivery"`
	Decisions   []DLPDecision `json:"decisions"`
}

func validDLPTrace(trace *DLPTrace) bool {
	if trace == nil {
		return true
	}
	if !validDLPFingerprint(trace.Fingerprint) || !slices.Contains([]string{"observe", "block", "transform", "review"}, trace.Action) || !slices.Contains(dlpDeliveries, trace.Delivery) || len(trace.Decisions) < 1 || len(trace.Decisions) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, d := range trace.Decisions {
		if !dlpIdentifier(d.RuleID) || seen[d.RuleID] || d.RuleRevision < 1 || d.RuleRevision > 9007199254740991 || len(d.RuleName) < 1 || len(d.RuleName) > 100 || slices.ContainsFunc([]rune(d.RuleName), unicode.IsControl) || !slices.Contains([]string{"active", "simulation"}, d.Mode) || !slices.Contains([]string{"true", "unknown"}, d.Condition) || !slices.Contains([]string{"true", "unknown"}, d.Scope) || !slices.Contains([]string{"observe", "warn", "block", "mask", "replace"}, d.Consequence) || !slices.Contains(dlpDecisionOutcomes, d.Outcome) || d.Occurrences < 0 || d.Occurrences > 2048 {
			return false
		}
		seen[d.RuleID] = true
	}
	return true
}

func dlpIdentifier(value string) bool {
	if len(value) < 1 || len(value) > 100 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func deliveredDLPPolicy(r *http.Request, tx pgx.Tx, state *ingestBatchState, v V2Event) (DLPPolicy, error) {
	key := v.DLP.Fingerprint + ":" + strconv.FormatInt(v.PolicyRevision, 10)
	if cached, ok := state.dlpPolicies[key]; ok {
		return cached, nil
	}
	var policy DLPPolicy
	var raw []byte
	err := tx.QueryRow(r.Context(), `SELECT p.policy FROM dlp_policy_snapshots p JOIN dlp_device_policy_history h USING(organization_id,fingerprint) WHERE h.device_id=$1 AND h.fingerprint=$2 AND h.revision=$3`, state.device, v.DLP.Fingerprint, v.PolicyRevision).Scan(&raw)
	if err == pgx.ErrNoRows {
		return policy, bad("The DLP policy was not delivered to this installation.")
	}
	if err != nil {
		return policy, err
	}
	if json.Unmarshal(raw, &policy) != nil || policy.Domain != "endpoint" || !policy.Journal {
		return policy, bad("DLP journaling was not authorized by the signed policy.")
	}
	if state.dlpPolicies == nil {
		state.dlpPolicies = map[string]DLPPolicy{}
	}
	state.dlpPolicies[key] = policy
	return policy, nil
}

func validateDLPAttribution(policy DLPPolicy, decision DLPDecision) error {
	index := slices.IndexFunc(policy.Rules, func(rule DLPRule) bool { return rule.ID == decision.RuleID })
	if index < 0 {
		return bad("Unknown historical DLP rule.")
	}
	rule := policy.Rules[index]
	var effect struct {
		Action string `json:"action"`
	}
	if json.Unmarshal(rule.Consequence, &effect) != nil || rule.Revision != decision.RuleRevision || rule.Name != decision.RuleName || rule.Mode != decision.Mode || effect.Action != decision.Consequence {
		return bad("DLP attribution does not match the delivered rule revision.")
	}
	return nil
}

func (a *App) validateDLPEvent(r *http.Request, tx pgx.Tx, state *ingestBatchState, v V2Event) (DLPPolicy, error) {
	if v.DLP == nil {
		return DLPPolicy{}, nil
	}
	if !validDLPTrace(v.DLP) || v.Kind != "prompt" {
		return DLPPolicy{}, bad("Invalid DLP event metadata.")
	}
	policy, err := deliveredDLPPolicy(r, tx, state, v)
	if err != nil {
		return policy, err
	}
	for _, decision := range v.DLP.Decisions {
		if err := validateDLPAttribution(policy, decision); err != nil {
			return policy, err
		}
	}
	return policy, nil
}

// The same frozen attribution is projected into lists, message bubbles, details
// and exports. A historical row without evidence stays unattributed.
// Resolve the evidence inside the date-pruned point function; a runtime
// timestamp in an outer join would still lock the historical partitions.
const dlpEventDecisionsSQL = `public.retained_dlp_decisions(e.organization_id,e.device_id,e.id) dd`

const dlpTraceProjection = `(SELECT jsonb_build_object('fingerprint',dd.policy_fingerprint,'action',dd.action,'delivery',dd.delivery,'decisions',dd.decisions) FROM ` + dlpEventDecisionsSQL + ` WHERE dd.expires_at>now() ORDER BY dd.occurred_at,dd.id LIMIT 1)`

const dlpHasEvidenceProjection = `public.retained_dlp_available(e.organization_id,e.device_id,e.id)`
