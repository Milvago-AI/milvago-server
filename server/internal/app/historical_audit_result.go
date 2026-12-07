package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func decodeHistoricalAuditLocators(wire []byte, query historicalQuery) ([]historicalAuditLocator, error) {
	if query.Family != "audit" {
		return nil, errHistoricalArtifactEvidence
	}
	return decodeHistoricalIDLocators(wire, query)
}

// Audit and DLP use the same authenticated primary key geometry.
func decodeHistoricalIDLocators(wire []byte, query historicalQuery) ([]historicalAuditLocator, error) {
	if len(wire) == 0 || len(wire) > 64*1024 || !utf8.Valid(wire) {
		return nil, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(wire))
	tokens := 2048
	if scanHistoricalJSON(scanner, 0, &tokens) != nil {
		return nil, errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); err != io.EOF {
		return nil, errHistoricalArtifactEvidence
	}
	var locators []historicalAuditLocator
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&locators) != nil || len(locators) == 0 || len(locators) > historicalAuditBatchSize {
		return nil, errHistoricalArtifactEvidence
	}
	for index, locator := range locators {
		if !historicalSourceUUID(locator.ID) || locator.At.Before(query.From) || !locator.At.Before(query.Until) || locator.At.Nanosecond()%1000 != 0 ||
			!historicalUTCDay(locator.At).Equal(historicalUTCDay(locators[0].At)) {
			return nil, errHistoricalArtifactEvidence
		}
		if index > 0 {
			previous := locators[index-1]
			if locator.At.Before(previous.At) || (locator.At.Equal(previous.At) && locator.ID <= previous.ID) {
				return nil, errHistoricalArtifactEvidence
			}
		}
	}
	return locators, nil
}

func historicalAuditResultSQL(day time.Time) string {
	day = day.UTC()
	month := time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
	// Locators have already been authenticated and checked against the query.
	// Trusted month literals prune leaves in generic plans; every lookup carries
	// the complete source PK and stays dependent on at most128 wanted locators.
	return fmt.Sprintf(`SELECT a.occurred_at,CASE WHEN octet_length(a.actor)<=4096 AND octet_length(a.action)<=4096
 AND octet_length(a.target)<=4096 AND octet_length(a.details::text)<=16384
 THEN jsonb_build_object('id',a.id,'occurred_at',a.occurred_at,'actor',a.actor,'action',a.action,'target',a.target,'details',a.details) END
 FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,at timestamptz)) WITH ORDINALITY AS w(id,at,n)
 JOIN LATERAL(SELECT a.id,a.occurred_at,a.actor,a.action,a.target,a.details FROM public.audit a
 WHERE a.organization_id=$1 AND a.id=w.id AND a.occurred_at=w.at AND a.occurred_at>=$3
 AND a.occurred_at>='%s'::timestamptz AND a.occurred_at<'%s'::timestamptz OFFSET 0)a ON true ORDER BY w.n`,
		month.Format(time.RFC3339), month.AddDate(0, 1, 0).Format(time.RFC3339))
}

// Resolve current records under the runtime principal, its RLS and the pinned
// interactive authorization. A locator ciphertext is never returned directly.
// Expired/deleted facts disappear even while the result artifact is still live.
// The controller must audit and commit this same transaction before HTTP output.
func historicalAuditResultPage(ctx context.Context, tx pgx.Tx, role string, session *Session, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
	job, _, query, plain, err := historicalInteractiveArtifacts(ctx, tx, role, session, id, page, ring)
	if err != nil {
		return nil, err
	}
	locators, err := decodeHistoricalAuditLocators(plain, query)
	clear(plain)
	if err != nil {
		return nil, err
	}
	var now time.Time
	var days int
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp(),audit_retention_days FROM public.settings WHERE organization_id=$1`, job.Scope.Organization).Scan(&now, &days); err != nil {
		return nil, err
	}
	if days < 730 || days > maxDataRetentionDays || job.Scope.limit(now) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	wire, err := json.Marshal(locators)
	if err != nil {
		return nil, err
	}
	defer clear(wire)
	rows, err := tx.Query(ctx, historicalAuditResultSQL(locators[0].At), job.Scope.Organization, wire, now.UTC().AddDate(0, 0, -days))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type currentRow struct {
		at   time.Time
		wire []byte
	}
	currentRows := make([]currentRow, 0, len(locators))
	totalBytes := 2
	for rows.Next() {
		var at time.Time
		var value []byte
		if err = rows.Scan(&at, &value); err != nil {
			return nil, err
		}
		separator := 0
		if len(currentRows) > 0 {
			separator = 1
		}
		if len(value) == 0 || totalBytes+len(value)+separator > 1024*1024 || len(currentRows) >= historicalAuditBatchSize {
			return nil, apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
		}
		totalBytes += len(value) + separator
		currentRows = append(currentRows, currentRow{at: at, wire: value})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// Timed session/MFA and artifact expiry can pass while source rows are read.
	// Recheck at the final decision, still under the same policy/privacy pins.
	current, decidedAt, err := historicalInteractiveJob(ctx, tx, role, session, id, page)
	if err != nil || current.Scope != job.Scope {
		if err == nil {
			err = errHistoricalArtifactEvidence
		}
		return nil, err
	}
	// A source can expire during the row lookup itself. Apply the cutoff again
	// at the final authorization decision, before assembling response JSON.
	cutoff := decidedAt.UTC().AddDate(0, 0, -days)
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
