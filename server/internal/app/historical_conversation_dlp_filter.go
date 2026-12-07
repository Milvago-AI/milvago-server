package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed historical_conversation_dlp_filter.sql
var historicalConversationDLPFilterSQL string

const historicalConversationDLPMatchEntry = "public.historical_conversation_dlp_match(uuid,uuid,uuid,timestamptz,text,jsonb)"

func (f *historicalConversationFilters) hasDLP() bool {
	return f != nil && (f.DLPRule != "" || f.DLPMode != "" || f.DLPConsequence != "" || f.DLPOutcome != "")
}
func (f *historicalConversationFilters) dlpValues() map[string]string {
	return map[string]string{"dlp_rule": f.DLPRule, "dlp_mode": f.DLPMode, "dlp_consequence": f.DLPConsequence, "dlp_outcome": f.DLPOutcome}
}
func (f *historicalConversationFilters) validateDLP() error {
	for field, value := range f.dlpValues() {
		if value == "" {
			continue
		}
		if !historicalQueryText(value, 100) {
			return errHistoricalQuery
		}
		if f.regex(field) {
			if err := validateShadowRegex(value); err != nil {
				return err
			}
			continue
		}
		valid := false
		switch field {
		case "dlp_rule":
			valid = dlpIdentifier(value)
		case "dlp_mode":
			valid = slices.Contains([]string{"active", "simulation"}, value)
		case "dlp_consequence":
			valid = slices.Contains([]string{"observe", "warn", "block", "mask", "replace"}, value)
		case "dlp_outcome":
			valid = slices.Contains(dlpDecisionOutcomes, value)
		}
		if !valid {
			return errHistoricalQuery
		}
	}
	return nil
}
func (f *historicalConversationFilters) dlpWire() []byte {
	regex := []string{}
	for _, entry := range []struct{ field, key string }{{"dlp_rule", "rule_id"}, {"dlp_mode", "mode"}, {"dlp_consequence", "consequence"}, {"dlp_outcome", "outcome"}} {
		if f.regex(entry.field) {
			regex = append(regex, entry.key)
		}
	}
	wire, _ := json.Marshal(struct {
		Rule        string   `json:"rule_id"`
		Mode        string   `json:"mode"`
		Consequence string   `json:"consequence"`
		Outcome     string   `json:"outcome"`
		Regex       []string `json:"regex"`
	}{f.DLPRule, f.DLPMode, f.DLPConsequence, f.DLPOutcome, regex})
	return wire
}

// Fixed keys/parameter positions only. Literal and regex predicates are joined
// inside ONE array entry, never independent EXISTS clauses across decisions.
func historicalConversationDLPDecisionSQL(position int) string {
	terms := make([]string, 0, 4)
	for _, key := range []string{"rule_id", "mode", "consequence", "outcome"} {
		terms = append(terms, fmt.Sprintf(`($%[1]d::jsonb->>'%[2]s'='' OR CASE WHEN ($%[1]d::jsonb->'regex') ? '%[2]s' THEN decision->>'%[2]s' ~* ($%[1]d::jsonb->>'%[2]s') ELSE decision->>'%[2]s'=($%[1]d::jsonb->>'%[2]s') END)`, position, key))
	}
	return `EXISTS(SELECT 1 FROM jsonb_array_elements(c.decisions) decision WHERE ` + strings.Join(terms, " AND ") + `)`
}

func historicalConversationDLPMatchDefinition() string {
	sql := strings.ReplaceAll(historicalConversationDLPFilterSQL, "__SHAPE__", historicalDLPDecisionShapeSQL)
	return strings.ReplaceAll(sql, "__PREDICATE__", historicalConversationDLPDecisionSQL(7))
}

func requireHistoricalConversationDLPMatch(ctx context.Context, tx pgx.Tx, role string) error {
	return requireHistoricalConversationDLPMatcher(ctx, tx, role, false)
}

func requireHistoricalConversationDLPMatcher(ctx context.Context, tx pgx.Tx, role string, global bool) error {
	entry, name, definition := historicalConversationDLPMatcher(global)
	result := "bool"
	if global {
		result = "timestamptz"
	}
	if tx == nil || role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	parts := strings.Split(definition, "$match$")
	if len(parts) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var safe bool
	err := tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname=$4)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure($1)
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND NOT p.proretset AND NOT p.proleakproof AND p.prokind='f' AND p.provolatile='s' AND p.proparallel='u'
 AND p.pronargs=6 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prorettype=to_regtype($5)
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proargnames=ARRAY['tenant','device_key','event_key','event_at','original_snapshot','filters']
 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
 AND ARRAY(SELECT unnest(p.proargtypes))=ARRAY['uuid'::regtype,'uuid'::regtype,'uuid'::regtype,'timestamptz'::regtype,'text'::regtype,'jsonb'::regtype]::oid[]
 AND cardinality(p.proconfig)=3 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC','plan_cache_mode=force_custom_plan']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND has_function_privilege($3,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$3::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))`, entry, hex.EncodeToString(digest[:]), role, name, result).Scan(&safe)
	if err != nil {
		return err
	}
	if !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func initializeHistoricalConversationDLPMatchTx(ctx context.Context, tx pgx.Tx, role string) error {
	for _, global := range []bool{false, true} {
		if err := initializeHistoricalConversationDLPMatcher(ctx, tx, role, global); err != nil {
			return err
		}
	}
	return nil
}

func initializeHistoricalConversationDLPMatcher(ctx context.Context, tx pgx.Tx, role string, global bool) error {
	entry, name, definition := historicalConversationDLPMatcher(global)
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname=$1`, name).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := tx.Exec(ctx, definition); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+entry+` TO `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	return requireHistoricalConversationDLPMatcher(ctx, tx, role, global)
}
