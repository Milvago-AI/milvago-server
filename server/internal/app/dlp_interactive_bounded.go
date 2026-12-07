package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

const dlpJournalInteractiveDays = 31
const dlpJournalPhysicalCandidates = 256

// The historical option provides access to older retained decisions. Keep
// ordinary list reads bounded and allow a continuation through sparse filters
// even when a physical batch has no matches.
func (a *App) boundedDLPJournal(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, args []any, filters, seek string, before *time.Time, limit int) error {
	if !a.historicalRegistered {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return historicalHTTPError(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.dlp_decisions IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return historicalHTTPError(err)
	}
	var ordered bool
	if err := tx.QueryRow(ctx, `SELECT `+historicalDLPOrderEvidence).Scan(&ordered); err != nil || !ordered {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	if err := boundDLPJournalPlan(ctx, tx); err != nil {
		return historicalHTTPError(err)
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, a.config.RuntimeRole)
	if err != nil {
		return historicalHTTPError(err)
	}
	var until time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&until); err != nil {
		return historicalHTTPError(err)
	}
	if from := until.UTC().AddDate(0, 0, -dlpJournalInteractiveDays); from.After(cutoff) {
		cutoff = from
	}
	orgArg := len(args) + 1
	args = append(args, s.OrganizationID, cutoff, until)
	items := make([]json.RawMessage, 0, limit)
	var at, tailAt time.Time
	var id, tailID string
	size := 2
	moreMatched := false
	remaining := dlpJournalPhysicalCandidates
	scanDay := func(day time.Time) (int, error) {
		rows, err := tx.Query(ctx, boundedDLPJournalSQL(day, orgArg, filters, seek, remaining), append(args, limit-len(items)+1)...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		var scanned int
		for rows.Next() {
			var matched bool
			var wire []byte
			if err = rows.Scan(&tailAt, &tailID, &scanned, &matched, &wire); err != nil {
				return 0, err
			}
			if !matched {
				continue
			}
			if len(items) >= limit {
				moreMatched = true
				break
			}
			var item DLPDecisionView
			if len(wire) == 0 || len(wire) > 256*1024 || json.Unmarshal(wire, &item) != nil || !historicalSourceUUID(item.ID) || item.OccurredAt.IsZero() {
				return 0, apiError{503, "dlp_result_limit", "The DLP result could not be displayed within its size limit."}
			}
			typed, err := json.Marshal(item)
			if err != nil {
				return 0, err
			}
			if size+len(typed)+1 > 1024*1024 {
				if len(items) == 0 {
					return 0, apiError{503, "dlp_result_limit", "The DLP result could not be displayed within its size limit."}
				}
				moreMatched = true
				break
			}
			size += len(typed) + 1
			at, id = item.OccurredAt, item.ID
			items = append(items, json.RawMessage(typed))
		}
		if err = rows.Err(); err != nil {
			return 0, err
		}
		if scanned < 0 || scanned > remaining || (scanned != 0 && !historicalSourceUUID(tailID)) {
			return 0, errHistoricalArtifactEvidence
		}
		return scanned, nil
	}
	start := until
	if before != nil && before.Before(start) {
		start = *before
	}
	lastDay := historicalUTCDay(cutoff)
	// One native partition per query. An unrestricted multi-leaf deep seek
	// can pick a scan-and-sort plan even with LIMIT and a valid ordered index.
	for day := historicalUTCDay(start); !day.Before(lastDay) && remaining > 0 && !moreMatched; day = day.AddDate(0, 0, -1) {
		scanned, err := scanDay(day)
		if err != nil {
			return historicalHTTPError(err)
		}
		remaining -= scanned
	}
	next := ""
	if moreMatched {
		next = encodeDLPJournalCursor(at, id)
	} else if remaining == 0 {
		next = encodeDLPJournalCursor(tailAt, tailID)
	}
	reply(w, 200, map[string]any{"items": items, "next_cursor": next})
	return nil
}

// A deep cursor inside a dense timestamp can otherwise make the optimizer
// prefer a bitmap/heap scan plus sort. These preferences are local to the
// request; the ordered native index has already been verified.
func boundDLPJournalPlan(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SET LOCAL enable_indexscan=on; SET LOCAL enable_seqscan=off;
 SET LOCAL enable_bitmapscan=off; SET LOCAL enable_sort=off; SET LOCAL enable_incremental_sort=off; SET LOCAL jit=off`)
	return err
}

func encodeDLPJournalCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString(dlpJSON(map[string]any{"at": at, "id": id}))
}

// filters and seek are built only from fixed predicates and integer bind
// positions in dlpDecisions. The tenant, bounds, and every filter value are
// bound. The physical limit precedes all optional predicates and JSON checks.
func boundedDLPJournalSQL(day time.Time, orgArg int, filters, seek string, remaining int) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at
 FROM public.dlp_decisions WHERE organization_id=$%[1]d::uuid AND occurred_at>=$%[2]d::timestamptz AND occurred_at<=$%[3]d::timestamptz %[5]s
 AND occurred_at>='%[8]s'::timestamptz AND occurred_at<'%[9]s'::timestamptz
 ORDER BY occurred_at DESC,id DESC LIMIT %[7]d
 ), boundary AS (
 SELECT occurred_at,id,count(*) OVER() scanned FROM candidates ORDER BY occurred_at,id LIMIT 1
 ), matches AS MATERIALIZED (
 SELECT * FROM candidates WHERE %[6]s ORDER BY occurred_at DESC,id DESC LIMIT $%[4]d
 ) SELECT b.occurred_at,b.id::text,b.scanned,(m.id IS NOT NULL),
 CASE WHEN jsonb_typeof(m.decisions)='array' AND octet_length(m.decisions::text)<=131072 THEN
 jsonb_build_object('id',m.id,'occurred_at',m.occurred_at,'channel',m.channel,'policy_fingerprint',m.policy_fingerprint,
 'device_id',m.device_id,'event_id',m.event_id,'action',m.action,'delivery',m.delivery,'decisions',m.decisions) END
 FROM boundary b LEFT JOIN matches m ON true ORDER BY m.occurred_at DESC,m.id DESC`,
		orgArg, orgArg+1, orgArg+2, orgArg+3, seek, filters, remaining, day.Format(time.RFC3339), day.AddDate(0, 0, 1).Format(time.RFC3339))
}
