package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalDiscoveryView struct {
	ID            string    `json:"id"`
	DeviceID      string    `json:"device_id"`
	Scope         string    `json:"scope"`
	EntityID      string    `json:"entity_id"`
	Kind          string    `json:"kind"`
	ApplicationID string    `json:"application_id"`
	OccurredAt    time.Time `json:"occurred_at"`
}

func historicalDiscoveryResultSQL(day time.Time) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED(
 SELECT w.n,c.* FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,at timestamptz)) WITH ORDINALITY AS w(id,at,n)
 JOIN LATERAL(SELECT c.id,c.occurred_at,c.device_id,c.scope,c.entity_id,c.kind,c.application_id,c.expires_at,c.admitted_xid
 FROM public.discovery_events c WHERE c.organization_id=$1 AND c.id=w.id AND c.occurred_at=w.at AND c.occurred_at>=$3
 AND c.occurred_at>='%s'::timestamptz AND c.occurred_at<'%s'::timestamptz AND c.expires_at>clock_timestamp() OFFSET 0)c ON true
 ), shaped AS MATERIALIZED(SELECT c.*,`+historicalDiscoveryShapeSQL+` bounded FROM candidates c)
 SELECT c.id::text,c.device_id::text,c.scope,c.entity_id,c.kind,c.application_id,c.occurred_at,c.expires_at,c.bounded
 FROM shaped c WHERE CASE WHEN c.bounded THEN `+historicalDiscoveryMatchSQL(4)+` ELSE true END ORDER BY c.n`,
		day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

// The accepted snapshot is checked again during lookup. A later insertion
// cannot borrow an old artifact even when it reuses the same complete key.
// The controller must audit and commit before replying.
func historicalDiscoveryResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
	if r == nil || tx == nil {
		return nil, errHistoricalArtifactEvidence
	}
	privacy := privacyFor(r)
	if privacy == nil || privacy.session == nil {
		return nil, errHistoricalArtifactEvidence
	}
	if err := discoveryDetails(r, privacy.session); err != nil {
		return nil, err
	}
	if !hasPermission(privacy.session.Permissions, permDiscoveryRead) {
		return nil, forbidden()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	job, request, query, plain, err := historicalInteractiveArtifacts(ctx, tx, role, privacy.session, id, page, ring)
	if err != nil {
		return nil, err
	}
	if !historicalDiscoveryMetadataScope(query) {
		clear(plain)
		return nil, errHistoricalArtifactEvidence
	}
	locators, err := decodeHistoricalIDLocators(plain, query)
	clear(plain)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.discovery_events IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return nil, err
	}
	if err = requireHistoricalDiscoverySourceEntry(ctx, tx, role); err != nil {
		return nil, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return nil, err
	}
	wanted, err := json.Marshal(locators)
	if err != nil {
		return nil, err
	}
	defer clear(wanted)
	args := append([]any{job.Scope.Organization, wanted, cutoff}, historicalDiscoveryFilterArgs(query, request.Snapshot)...)
	rows, err := tx.Query(ctx, historicalDiscoveryResultSQL(locators[0].At), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type currentRow struct {
		item    historicalDiscoveryView
		expires time.Time
	}
	currentRows := make([]currentRow, 0, len(locators))
	for rows.Next() {
		var row currentRow
		var bounded bool
		v := &row.item
		if err = rows.Scan(&v.ID, &v.DeviceID, &v.Scope, &v.EntityID, &v.Kind, &v.ApplicationID, &v.OccurredAt, &row.expires, &bounded); err != nil {
			return nil, err
		}
		if !bounded || !historicalSourceUUID(v.ID) || !historicalSourceUUID(v.DeviceID) || !discoveryID(v.Scope) ||
			!discoveryID(v.EntityID) || !historicalQueryText(v.Kind, 64) ||
			(v.ApplicationID != "" && !discoveryID(v.ApplicationID)) || len(currentRows) >= len(locators) {
			return nil, errHistoricalArtifactEvidence
		}
		v.OccurredAt = v.OccurredAt.UTC()
		currentRows = append(currentRows, row)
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
	items := make([]historicalDiscoveryView, 0, len(currentRows))
	for _, row := range currentRows {
		if !row.item.OccurredAt.Before(cutoff) && row.expires.After(decidedAt) {
			items = append(items, row.item)
		}
	}
	wire, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	if len(wire) > 1024*1024 {
		return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
	}
	return json.RawMessage(wire), nil
}
