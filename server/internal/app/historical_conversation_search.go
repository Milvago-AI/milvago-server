package app

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalConversationHasSearch(q historicalQuery) bool {
	return q.Family == "conversations" && q.Filters.Search != "" && !q.legacySearch
}

func historicalConversationIdentityPredicate(q historicalQuery) bool {
	return q.Filters.Conversation.hasActors() || historicalConversationHasSearch(q)
}

func historicalConversationSearchPattern(q historicalQuery) string {
	if q.Filters.Conversation.regex("query") {
		return q.Filters.Search
	}
	return regexp.QuoteMeta(q.Filters.Search)
}

// Both functions share the exact bounded point/snapshot/receipt implementation.
// Global search is OR across decision fields, independent of structured AND.
func historicalConversationDLPMatcher(global bool) (string, string, string) {
	if !global {
		return historicalConversationDLPMatchEntry, "historical_conversation_dlp_match", historicalConversationDLPMatchDefinition()
	}
	const name = "historical_conversation_dlp_global_until"
	parts := make([]string, 0, 4)
	for _, key := range []string{"rule_id", "mode", "consequence", "outcome"} {
		parts = append(parts, fmt.Sprintf(`($7::jsonb->>'%[1]s'<>'' AND decision->>'%[1]s' ~* ($7::jsonb->>'%[1]s'))`, key))
	}
	predicate := `EXISTS(SELECT 1 FROM jsonb_array_elements(c.decisions) decision WHERE ` + strings.Join(parts, " OR ") + `)`
	definition := strings.ReplaceAll(historicalConversationDLPFilterSQL, "historical_conversation_dlp_match", name)
	definition = strings.ReplaceAll(definition, "__SHAPE__", historicalDLPDecisionShapeSQL)
	definition = strings.ReplaceAll(definition, "__PREDICATE__", predicate)
	definition = strings.Replace(definition, "RETURNS boolean", "RETURNS timestamptz", 1)
	definition = strings.Replace(definition, "matched boolean:=false", "matched_until timestamptz", 1)
	definition = strings.Replace(definition, "matched:=matched OR fact.matches;", `IF fact.matches THEN matched_until:=least(coalesce(matched_until,fact.expires_at),fact.expires_at); END IF;`, 1)
	definition = strings.Replace(definition, "RETURN matched;", "RETURN matched_until;", 1)
	guard := `IF filters->'regex' <> '["rule_id","mode","consequence","outcome"]'::jsonb
 OR filters->>'rule_id'='' OR filters->>'mode' IS DISTINCT FROM filters->>'rule_id'
 OR filters->>'consequence' IS DISTINCT FROM filters->>'rule_id' OR filters->>'outcome' IS DISTINCT FROM filters->>'rule_id' THEN
 RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid historical global DLP predicate'; END IF;
 `
	definition = strings.Replace(definition, "-- Seek one hash shard", guard+"-- Seek one hash shard", 1)
	return "public." + name + "(uuid,uuid,uuid,timestamptz,text,jsonb)", name, definition
}

func historicalConversationSearchDLPWire(q historicalQuery) []byte {
	f := historicalConversationFilters{DLPRule: q.Filters.Search, DLPMode: q.Filters.Search, DLPConsequence: q.Filters.Search, DLPOutcome: q.Filters.Search,
		Regex: []string{"dlp_rule", "dlp_mode", "dlp_consequence", "dlp_outcome"}}
	return f.dlpWire()
}

// Each regex is applied to an independent bounded field, preserving anchors.
// Personal and other matches remain separate until the hostname OR is resolved.
func historicalConversationSearchSQL(q historicalQuery, args []any, snapshotPosition, floorPosition int) (string, string, []any) {
	args = append(args, q.Filters.Search)
	pattern := fmt.Sprintf("$%d::text", len(args))
	match := func(column string) string {
		if q.Filters.Conversation.regex("query") {
			return column + " ~* " + pattern
		}
		return "strpos(lower(" + column + "),lower(" + pattern + "))>0"
	}
	columns := []string{"c.provider", "c.tool", "c.model"}
	if q.Filters.Conversation.regex("query") {
		columns = append(columns, "c.kind", "c.action", "c.source", "c.effort", "c.session", "c.url", "c.platform_id", "c.decision_reason", "c.conversation_id", "c.correlation_id", "c.device_id::text", "c.id::text", "(CASE WHEN c.has_attachment THEN 'yes' ELSE 'no' END)")
		if Edition == "commercial" {
			columns = append(columns, "c.sensitivity")
		}
	}
	terms := make([]string, 0, len(columns)+2)
	for _, column := range columns {
		terms = append(terms, match(column))
	}
	if q.Filters.Conversation.regex("query") {
		terms = append(terms, "EXISTS(SELECT 1 FROM jsonb_array_elements_text(c.labels) label WHERE "+match("label")+")")
	}
	personal := []string{match("a.alias")}
	if q.Filters.Conversation.regex("query") {
		bucket := fmt.Sprintf(`(CASE WHEN c.occurred_at >= $%d::timestamptz THEN coalesce(c.collaborator_id::text,nullif('os:'||c.user_key,'os:'),'unknown') ELSE 'unknown' END)`, floorPosition)
		account := fmt.Sprintf(`(CASE WHEN c.occurred_at >= $%d::timestamptz THEN nullif('Account '||upper(substr(c.user_key,1,16)),'Account ') END)`, floorPosition)
		personal = append(personal, match(bucket), match(account))
	}
	return "coalesce((" + strings.Join(terms, " OR ") + "),false)", "coalesce((" + strings.Join(personal, " OR ") + "),false)", args
}

const historicalConversationSearchColumns = ",source,effort,session,url,platform_id,decision_reason,conversation_id,correlation_id,labels"

func historicalConversationSearchBoundedSQL() string {
	return `octet_length(c.source)<=32 AND octet_length(c.effort)<=200 AND octet_length(c.session)<=32
 AND octet_length(c.url)<=16384 AND octet_length(c.platform_id)<=1024 AND octet_length(c.decision_reason)<=4096
 AND octet_length(c.conversation_id)<=200 AND octet_length(c.correlation_id)<=200
 AND CASE WHEN jsonb_typeof(c.labels)='array' THEN octet_length(c.labels::text)<=16384 AND jsonb_array_length(c.labels)<=128
 AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(c.labels) label WHERE jsonb_typeof(label)<>'string' OR octet_length(label#>>'{}')>4096) ELSE false END
 AND octet_length(coalesce(a.alias,''))<=4096`
}

// Resolve only the selected device under the same current privacy/session frame.
// This is a transient predicate witness, never serialized or accepted from HTTP.
func historicalConversationPointQuery(r *http.Request, tx pgx.Tx, q historicalQuery, device string) (historicalQuery, error) {
	p := privacyFor(r)
	if p == nil || p.app == nil || p.session == nil {
		return historicalQuery{}, errHistoricalArtifactEvidence
	}
	if err := requireHistoricalConversationSearchMatcher(r.Context(), tx, p.app.config.RuntimeRole, q); err != nil {
		return historicalQuery{}, apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	if !historicalConversationHasSearch(q) {
		return q, nil
	}
	if p == nil || p.app == nil || p.session == nil || !historicalSourceUUID(device) {
		return historicalQuery{}, errHistoricalArtifactEvidence
	}
	var bounded bool
	var cipher string
	err := tx.QueryRow(r.Context(), `SELECT coalesce(octet_length(hostname_ciphertext),0)<=16384,
 CASE WHEN coalesce(octet_length(hostname_ciphertext),0)<=16384 THEN coalesce(hostname_ciphertext,'') ELSE '' END
 FROM public.devices WHERE organization_id=$1 AND id=$2`, p.session.OrganizationID, device).Scan(&bounded, &cipher)
	if err != nil {
		return historicalQuery{}, err
	}
	if !bounded && hasPermission(p.session.Permissions, permDevicesRead) {
		return historicalQuery{}, errHistoricalArtifactEvidence
	}
	name, err := p.app.machineName(r, p.session.OrganizationID, device, cipher)
	if err != nil {
		return historicalQuery{}, err
	}
	pattern, err := regexp.Compile("(?i)" + historicalConversationSearchPattern(q))
	if err != nil {
		return historicalQuery{}, errHistoricalArtifactEvidence
	}
	q.queryNameMatches = nil
	if name != "" && pattern.MatchString(name) {
		q.queryNameMatches = []string{device}
	}
	return q, nil
}

func requireHistoricalConversationSearchMatcher(ctx context.Context, tx pgx.Tx, role string, q historicalQuery) error {
	if q.Filters.Conversation.hasDLP() {
		if err := requireHistoricalConversationDLPMatch(ctx, tx, role); err != nil {
			return err
		}
	}
	if !historicalConversationHasSearch(q) || !q.Filters.Conversation.regex("query") {
		return nil
	}
	return requireHistoricalConversationDLPMatcher(ctx, tx, role, true)
}

func historicalConversationSearchDLPSQL(q historicalQuery, args []any, snapshotPosition int) (string, []any) {
	if !historicalConversationHasSearch(q) || !q.Filters.Conversation.regex("query") {
		return "NULL::timestamptz", args
	}
	args = append(args, historicalConversationSearchDLPWire(q))
	return fmt.Sprintf("public.historical_conversation_dlp_global_until(c.organization_id,c.device_id,c.id,c.occurred_at,$%d::text,$%d::jsonb)", snapshotPosition, len(args)), args
}

func historicalConversationSearchUntilValid(until time.Time, q historicalQuery) bool {
	return until.IsZero() || historicalConversationHasSearch(q) && q.Filters.Conversation.regex("query") && until.Year() >= 1970 && until.Year() <= 9999 && until.Nanosecond()%1000 == 0
}
