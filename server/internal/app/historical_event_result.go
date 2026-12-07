package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func decodeHistoricalEventLocators(wire []byte, query historicalQuery) ([]historicalEventLocator, error) {
	if query.Family != "events" || (len(query.Filters.Subjects) > 0 && !query.Identity) || len(wire) == 0 || len(wire) > 64*1024 || !utf8.Valid(wire) {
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
	var locators []historicalEventLocator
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

// This metadata projection deliberately contains no person, machine name,
// attachment, URL, conversation identifier or source-content ciphertext. Those
// disclosures need their own current controls, never a persisted job decision.
func historicalEventResultSQL(day time.Time) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`SELECT e.occurred_at,
 CASE WHEN octet_length(e.provider)<=4096 AND octet_length(e.tool)<=4096 AND octet_length(e.model)<=4096
 THEN jsonb_build_object('id',e.id,'device_id',e.device_id,'occurred_at',e.occurred_at,'kind',e.kind,
 'provider',e.provider,'tool',e.tool,'model',e.model,'source',e.source,'action',e.action,'characters',e.characters,'policy_revision',e.policy_revision) END,
 CASE WHEN octet_length(e.provider)<=4096 AND octet_length(e.tool)<=4096 AND octet_length(e.model)<=4096
 THEN (coalesce(cardinality($4::text[]),0)=0 OR e.provider=ANY($4::text[]))
 AND (coalesce(cardinality($5::uuid[]),0)=0 OR e.device_id=ANY($5::uuid[]))
 AND (coalesce(cardinality($6::text[]),0)=0 OR e.kind=ANY($6::text[]))
 AND ($7::text='' OR strpos(lower(e.provider),lower($7))>0 OR strpos(lower(e.tool),lower($7))>0 OR strpos(lower(e.model),lower($7))>0)
 ELSE false END
 FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,device uuid,at timestamptz)) WITH ORDINALITY AS w(id,device,at,n)
 JOIN LATERAL(SELECT e.id,e.device_id,e.occurred_at,e.kind,e.provider,e.tool,e.model,e.source,e.action,e.characters,e.policy_revision
 FROM public.shadow_events e WHERE e.organization_id=$1 AND e.id=w.id AND e.device_id=w.device AND e.occurred_at=w.at
 AND e.occurred_at>=$3 AND e.occurred_at>='%s'::timestamptz AND e.occurred_at<'%s'::timestamptz OFFSET 0)e ON true ORDER BY w.n`,
		day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

// Resolve current metadata through the actual request's privacy session and RLS.
// This is private: the controller must audit and commit before emitting JSON.
func historicalEventResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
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
	locators, err := decodeHistoricalEventLocators(plain, query)
	clear(plain)
	if err != nil {
		return nil, err
	}
	if query.Identity {
		if err = privacy.app.requireHistoricalIdentityAccess(r, tx, privacy.session, query.Filters.Subjects); err != nil {
			return nil, err
		}
	}
	if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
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
	sql := historicalEventResultSQL(locators[0].At)
	args := []any{job.Scope.Organization, wire, cutoff, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search}
	if len(query.Filters.Subjects) > 0 {
		floor, e := historicalIdentityCutoff(ctx, tx)
		if e != nil {
			return nil, e
		}
		sql = historicalEventSubjectResultSQL(locators[0].At)
		args = append(args, query.Filters.Subjects, floor)
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type currentRow struct {
		at   time.Time
		wire []byte
	}
	currentRows := make([]currentRow, 0, len(locators))
	total := 2
	for rows.Next() {
		var at time.Time
		var value []byte
		var matched bool
		if err = rows.Scan(&at, &value, &matched); err != nil {
			return nil, err
		}
		if len(value) == 0 {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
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
		currentRows = append(currentRows, currentRow{at: at, wire: value})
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
	if query.Identity {
		if err = privacy.app.requireHistoricalIdentityAccess(r, tx, privacy.session, query.Filters.Subjects); err != nil {
			return nil, err
		}
		if len(query.Filters.Subjects) > 0 {
			floor, e := historicalIdentityCutoff(ctx, tx)
			if e != nil {
				return nil, e
			}
			if floor.After(cutoff) {
				cutoff = floor
			}
		}
	}
	var result bytes.Buffer
	result.WriteByte('[')
	count := 0
	for _, row := range currentRows {
		if row.at.Before(cutoff) {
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

func historicalEventSubjectResultSQL(day time.Time) string {
	sql := historicalEventResultSQL(day)
	sql = strings.Replace(sql, "e.characters,e.policy_revision\n", "e.characters,e.policy_revision,e.collaborator_id\n", 1)
	return strings.Replace(sql, "ELSE false END", "AND coalesce(e.collaborator_id=ANY($8::uuid[]),false) AND e.occurred_at>=$9::timestamptz ELSE false END", 1)
}
