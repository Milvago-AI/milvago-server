package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalDLPResultSQL(day time.Time) string {
	day = historicalUTCDay(day)
	// Authenticated page locators span one UTC day. The fixed range prunes the
	// calendar in generic plans, and the lateral lookup carries the entire PK.
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED(
 SELECT w.n,c.* FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,at timestamptz)) WITH ORDINALITY AS w(id,at,n)
 JOIN LATERAL(SELECT c.id,c.occurred_at,c.device_id,c.event_id,c.channel,c.policy_fingerprint,c.action,c.delivery,c.decisions,c.expires_at
 FROM public.dlp_decisions c WHERE c.organization_id=$1 AND c.id=w.id AND c.occurred_at=w.at AND c.occurred_at>=$3
 AND c.occurred_at>='%s'::timestamptz AND c.occurred_at<'%s'::timestamptz AND c.expires_at>clock_timestamp() OFFSET 0)c ON true
 ), shaped AS MATERIALIZED(SELECT c.*,`+historicalDLPDecisionShapeSQL+` bounded FROM candidates c)
 SELECT c.id::text,c.occurred_at,c.device_id::text,c.event_id::text,c.channel,c.policy_fingerprint,c.action,c.delivery,c.expires_at,
 CASE WHEN c.bounded THEN c.decisions END
 FROM shaped c WHERE CASE WHEN c.bounded THEN `+historicalDLPMatchSQL(4)+` ELSE true END ORDER BY c.n`,
		day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

func decodeHistoricalDLPDecisions(payload []byte) ([]DLPDecision, error) {
	if len(payload) == 0 || len(payload) > 128*1024 {
		return nil, errHistoricalArtifactEvidence
	}
	// Use exact JSON keys: Go's struct decoder also accepts alternate casing.
	// Unrecognized fields never become part of the typed response.
	var rows []map[string]json.RawMessage
	if json.Unmarshal(payload, &rows) != nil || rows == nil || len(rows) > 128 {
		return nil, errHistoricalArtifactEvidence
	}
	defer func() {
		for _, row := range rows {
			for _, raw := range row {
				clear(raw)
			}
		}
	}()
	decisions := make([]DLPDecision, 0, len(rows))
	for _, row := range rows {
		var d DLPDecision
		for _, field := range []struct {
			name   string
			target any
		}{
			{"rule_id", &d.RuleID}, {"rule_revision", &d.RuleRevision}, {"rule_name", &d.RuleName},
			{"mode", &d.Mode}, {"consequence", &d.Consequence}, {"condition", &d.Condition},
			{"scope", &d.Scope}, {"outcome", &d.Outcome}, {"occurrences", &d.Occurrences},
		} {
			raw := row[field.name]
			if len(raw) == 0 || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, field.target) != nil {
				return nil, errHistoricalArtifactEvidence
			}
		}
		decisions = append(decisions, d)
	}
	return decisions, nil
}

// Disclosure is authorized in the caller's interactive transaction. This
// function resolves current rows only; the caller audits and commits before
// sending any of the returned JSON.
func historicalDLPResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
	if r == nil || tx == nil {
		return nil, errHistoricalArtifactEvidence
	}
	if err := requireIndividual(r); err != nil {
		return nil, err
	}
	privacy := privacyFor(r)
	if privacy == nil || privacy.session == nil {
		return nil, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	job, _, query, plain, err := historicalInteractiveArtifacts(ctx, tx, role, privacy.session, id, page, ring)
	if err != nil {
		return nil, err
	}
	if !historicalDLPMetadataScope(query) {
		clear(plain)
		return nil, errHistoricalArtifactEvidence
	}
	locators, err := decodeHistoricalIDLocators(plain, query)
	clear(plain)
	if err != nil {
		return nil, err
	}
	if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return nil, err
	}
	if err = requireHistoricalDLPSourceEntry(ctx, tx, role); err != nil {
		return nil, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(locators)
	if err != nil {
		return nil, err
	}
	defer clear(wire)
	args := append([]any{job.Scope.Organization, wire, cutoff}, historicalDLPFilterArgs(query)...)
	rows, err := tx.Query(ctx, historicalDLPResultSQL(locators[0].At), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type currentRow struct {
		at, expires time.Time
		wire        []byte
	}
	currentRows := make([]currentRow, 0, len(locators))
	total := 2
	for rows.Next() {
		var item DLPDecisionView
		var expires time.Time
		var payload []byte
		if err = rows.Scan(&item.ID, &item.OccurredAt, &item.DeviceID, &item.EventID, &item.Channel, &item.Fingerprint, &item.Action, &item.Delivery, &expires, &payload); err != nil {
			return nil, err
		}
		if len(payload) == 0 {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
		}
		item.Decisions, err = decodeHistoricalDLPDecisions(payload)
		clear(payload)
		if err != nil {
			return nil, err
		}
		// Static shape validation does not consult current policy or rewrite names
		// from the historical revision. A legacy empty decision array stays empty.
		if !validDLPFingerprint(item.Fingerprint) || !slices.Contains([]string{"observe", "block", "transform", "review"}, item.Action) ||
			!slices.Contains(dlpDeliveries, item.Delivery) || (len(item.Decisions) > 0 &&
			!validDLPTrace(&DLPTrace{Fingerprint: item.Fingerprint, Action: item.Action, Delivery: item.Delivery, Decisions: item.Decisions})) {
			return nil, errHistoricalArtifactEvidence
		}
		item.OccurredAt = item.OccurredAt.UTC()
		value, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		separator := 0
		if len(currentRows) > 0 {
			separator = 1
		}
		if total+len(value)+separator > 1024*1024 || len(currentRows) >= len(locators) {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
		}
		total += len(value) + separator
		currentRows = append(currentRows, currentRow{at: item.OccurredAt, expires: expires, wire: value})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	cutoff, days, err := historicalEventRetentionBounds(ctx, tx, role)
	if err != nil {
		return nil, err
	}
	current, decidedAt, err := historicalInteractiveJob(ctx, tx, role, privacy.session, id, page)
	if err != nil {
		return nil, err
	}
	if current.Scope != job.Scope {
		return nil, errHistoricalArtifactEvidence
	}
	if rolling := decidedAt.UTC().AddDate(0, 0, -days); rolling.After(cutoff) {
		cutoff = rolling
	}
	var result bytes.Buffer
	result.WriteByte('[')
	count := 0
	for _, row := range currentRows {
		if row.at.Before(cutoff) || !row.expires.After(decidedAt) {
			continue
		}
		if count > 0 {
			result.WriteByte(',')
		}
		result.Write(row.wire)
		count++
	}
	result.WriteByte(']')
	return json.RawMessage(result.Bytes()), nil
}
