package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func decodeHistoricalHealthLocators(wire []byte, query historicalQuery) ([]historicalHealthLocator, error) {
	if query.Family != "health" || len(query.Filters.Kinds) > 0 || query.Filters.Search != "" || query.Content || query.Identity || len(query.Filters.Subjects) != 0 || len(wire) == 0 || len(wire) > 64*1024 || !utf8.Valid(wire) {
		return nil, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	tokens := 3072
	if scanHistoricalJSON(scanner, 0, &tokens) != nil {
		return nil, errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); err != io.EOF {
		return nil, errHistoricalArtifactEvidence
	}
	var locators []historicalHealthLocator
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&locators) != nil || len(locators) == 0 || len(locators) > 128 {
		return nil, errHistoricalArtifactEvidence
	}
	for index, locator := range locators {
		if !historicalSourceUUID(locator.ID) || !historicalSourceUUID(locator.Device) || locator.At.Before(query.From) || !locator.At.Before(query.Until) ||
			locator.At.Nanosecond()%1000 != 0 || !historicalUTCDay(locator.At).Equal(historicalUTCDay(locators[0].At)) {
			return nil, errHistoricalArtifactEvidence
		}
		if index > 0 {
			previous := locators[index-1]
			if locator.At.Before(previous.At) || (locator.At.Equal(previous.At) &&
				(locator.ID < previous.ID || (locator.ID == previous.ID && locator.Device <= previous.Device))) {
				return nil, errHistoricalArtifactEvidence
			}
		}
	}
	return locators, nil
}

// Resolve only the encrypted page's complete keys in one native day. Payload
// stays private and bounded; the typed whitelist below is the only JSON output.
func historicalHealthResultSQL(day time.Time) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`SELECT e.id::text,e.device_id::text,e.received_at,coalesce(e.expires_at,e.received_at+interval '30 days'),
 CASE WHEN octet_length(e.payload::text)<=131072 THEN e.payload END,
 public.identical_health_receipt(e.organization_id,e.device_id,e.id,e.payload)
 FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,device uuid,at timestamptz)) WITH ORDINALITY AS w(id,device,at,n)
 JOIN LATERAL(SELECT h.organization_id,h.id,h.device_id,h.received_at,h.expires_at,h.payload FROM public.detector_health h
 WHERE h.organization_id=$1 AND h.id=w.id AND h.device_id=w.device AND h.received_at=w.at
 AND h.received_at>=$3 AND h.received_at>='%s'::timestamptz AND h.received_at<'%s'::timestamptz
 AND coalesce(h.expires_at,h.received_at+interval '30 days')>clock_timestamp() OFFSET 0)e ON true ORDER BY w.n`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

type historicalHealthProvider struct {
	Provider    string `json:"provider"`
	Navigations int64  `json:"navigations"`
	Network     int64  `json:"prompts_network"`
	DOM         int64  `json:"prompts_dom"`
	Responses   int64  `json:"responses_dom"`
}

// Do not marshal DetectorBatch or DetectorCounters: both carry discovery fields.
// Unknown raw properties, candidate domains and source identities are ignored.
func historicalHealthMetadata(payload []byte, locator historicalHealthLocator, query historicalQuery) (json.RawMessage, bool, error) {
	var report struct {
		Tool             string             `json:"tool"`
		ExtensionVersion string             `json:"extension_version"`
		CatalogRevision  int64              `json:"catalog_revision"`
		CatalogState     string             `json:"catalog_state"`
		Start            time.Time          `json:"window_start"`
		End              time.Time          `json:"window_end"`
		Providers        []DetectorCounters `json:"providers"`
	}
	if len(payload) == 0 || len(payload) > 131072 || json.Unmarshal(payload, &report) != nil ||
		!historicalSourceUUID(locator.ID) || !historicalSourceUUID(locator.Device) ||
		!slices.Contains(browserTools, report.Tool) || len(report.ExtensionVersion) > 64 || !versionPattern.MatchString(report.ExtensionVersion) ||
		report.CatalogRevision < 0 || !slices.Contains([]string{"ok", "missing", "stale"}, report.CatalogState) ||
		report.Start.Year() < 1970 || report.Start.After(report.End) || report.End.Sub(report.Start) > 24*time.Hour || report.End.After(locator.At.Add(time.Minute)) ||
		len(report.Providers) > 128 || validateDetectorProviders(&DetectorBatch{Providers: report.Providers}) != nil {
		return nil, false, errHistoricalArtifactEvidence
	}
	if len(query.Filters.Devices) > 0 && !slices.Contains(query.Filters.Devices, locator.Device) {
		return nil, false, nil
	}
	providers := make([]historicalHealthProvider, 0, len(report.Providers))
	for _, p := range report.Providers {
		if len(query.Filters.Providers) > 0 && !slices.Contains(query.Filters.Providers, p.Provider) {
			continue
		}
		providers = append(providers, historicalHealthProvider{Provider: p.Provider, Navigations: p.Navigations, Network: p.Network, DOM: p.DOM, Responses: p.Responses})
	}
	if len(query.Filters.Providers) > 0 && len(providers) == 0 {
		return nil, false, nil
	}
	value := struct {
		ID        string                     `json:"id"`
		Device    string                     `json:"device_id"`
		Received  time.Time                  `json:"received_at"`
		Start     time.Time                  `json:"window_start"`
		End       time.Time                  `json:"window_end"`
		Tool      string                     `json:"tool"`
		Version   string                     `json:"extension_version"`
		Revision  int64                      `json:"catalog_revision"`
		State     string                     `json:"catalog_state"`
		Providers []historicalHealthProvider `json:"providers"`
	}{locator.ID, locator.Device, locator.At.UTC(), report.Start.UTC(), report.End.UTC(), report.Tool, report.ExtensionVersion, report.CatalogRevision, report.CatalogState, providers}
	wire, err := json.Marshal(value)
	return wire, err == nil, err
}

// Resolve current metadata through the actual request's privacy session and RLS.
// This is private: the controller must audit and commit before emitting JSON.
func historicalHealthResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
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
	locators, err := decodeHistoricalHealthLocators(plain, query)
	clear(plain)
	if err != nil {
		return nil, err
	}
	if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return nil, err
	}
	if err := requireHistoricalHealthSourceEntry(ctx, tx, role); err != nil {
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
	rows, err := tx.Query(ctx, historicalHealthResultSQL(locators[0].At), job.Scope.Organization, wire, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type currentRow struct {
		at      time.Time
		expires time.Time
		wire    []byte
	}
	currentRows := make([]currentRow, 0, len(locators))
	total := 2
	for rows.Next() {
		var locator historicalHealthLocator
		var expires time.Time
		var payload []byte
		var receipt bool
		if err = rows.Scan(&locator.ID, &locator.Device, &locator.At, &expires, &payload, &receipt); err != nil {
			return nil, err
		}
		if !receipt {
			clear(payload)
			return nil, errHistoricalArtifactEvidence
		}
		if len(payload) == 0 {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
		}
		value, matched, err := historicalHealthMetadata(payload, locator, query)
		clear(payload)
		if err != nil {
			return nil, err
		}
		if !matched {
			continue
		}
		separator := 0
		if len(currentRows) > 0 {
			separator = 1
		}
		if total+len(value)+separator > 1024*1024 || len(currentRows) >= 128 {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
		}
		total += len(value) + separator
		currentRows = append(currentRows, currentRow{at: locator.At, expires: expires, wire: value})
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
