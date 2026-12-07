package app

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"time"
)

const historicalConversationContextIndexSQL = `SELECT EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE c.oid=to_regclass('public.shadow_events_conversation_scope_headers') AND i.indrelid='public.shadow_events'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique AND i.indexprs IS NULL AND a.amname='btree'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.shadow_events'::regclass)
 AND i.indnkeyatts=7 AND i.indnatts=12
 AND ARRAY(SELECT x.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(n,p) JOIN pg_attribute x ON x.attrelid=i.indrelid AND x.attnum=k.n ORDER BY k.p)
 =ARRAY['organization_id','device_id','source','tool','provider','occurred_at','id','kind','conversation_id','correlation_id','characters','collaborator_id']
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indoption) k(n) WHERE n<>0)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indclass) k(n) JOIN pg_opclass o ON o.oid=k.n WHERE NOT o.opcdefault)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indcollation) WITH ORDINALITY d(oid,n)
 JOIN unnest(i.indkey) WITH ORDINALITY k(attnum,n) USING(n)
 JOIN pg_attribute x ON x.attrelid=i.indrelid AND x.attnum=k.attnum WHERE d.oid<>x.attcollation)
 AND regexp_replace(pg_get_expr(i.indpred,i.indrelid),'[[:space:]()]','','g')=$1)`

func historicalConversationContextWindow(job historicalJob) historicalQuery {
	from := job.Created.UTC().AddDate(0, 0, -maxDataRetentionDays)
	if from.Before(time.Unix(0, 0)) {
		from = time.Unix(0, 0).UTC()
	}
	return historicalQuery{Version: 1, Family: "conversations", From: from, Until: job.Created.UTC()}
}

// This index completes the scope prefix before the chronological cursor. A
// weakened or absent index must not turn an old-thread lookup into a day scan.
func requireHistoricalConversationContextIndex(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	err := tx.QueryRow(ctx, historicalConversationContextIndexSQL,
		`NOTkind='navigation'::textANDconversation_id=''::textANDcorrelation_id=''::text`).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalConversationContextProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $8::boolean IS FALSE AND $9::timestamptz IS NOT NULL AND $10::uuid IS NOT NULL`
	if resume {
		seek = `AND $8::boolean IS TRUE AND (e.occurred_at,e.id)>($9::timestamptz,$10::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT e.organization_id,e.device_id,e.id,e.occurred_at FROM public.shadow_events e
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.source=$3 AND e.tool=$4 AND e.provider=$5
 AND e.occurred_at>=$6 AND e.occurred_at<$7 AND e.occurred_at>='%s'::timestamptz AND e.occurred_at<'%s'::timestamptz
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='') %s
 ORDER BY e.organization_id,e.device_id,e.source,e.tool,e.provider,e.occurred_at,e.id LIMIT 128)
 SELECT c.id::text,c.device_id::text,c.occurred_at,r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$11::pg_snapshot),false)
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.event_registry r
 WHERE r.organization_id=c.organization_id AND r.device_id=c.device_id AND r.event_id=c.id OFFSET 0)r ON true
 ORDER BY c.occurred_at,c.id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// The witness must be an authenticated selected fact from this exact job. It
// authorizes only its device/source/tool/provider context, and the original
// receipt snapshot excludes events admitted after the request was accepted.
// Context remains private: it is not a wider set of visible search results.
func historicalConversationContextBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, root []byte, witness historicalConversationFactTokens, cursor historicalEventCursor) (historicalConversationSourceFrame, error) {
	var empty historicalConversationSourceFrame
	if tx == nil || job.Query.Family != "conversations" || job.State != "running" || job.Pages != 0 || job.Checkpoint == 0 {
		return empty, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return empty, err
	}
	var authority string
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3),clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease).Scan(&authority, &now); err != nil {
		return empty, err
	}
	if authority != job.Scope.Authority {
		return empty, errHistoricalArtifactEvidence
	}
	if err := pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return empty, err
	}
	if err := requireHistoricalEventSource(ctx, tx, role); err != nil {
		return empty, err
	}
	if err := requireHistoricalConversationContextIndex(ctx, tx); err != nil {
		return empty, err
	}
	present, err := lockHistoricalConversationFacts(ctx, tx)
	if err != nil {
		return empty, err
	}
	if !present {
		return empty, errHistoricalArtifactEvidence
	}
	plain, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return empty, err
	}
	request, q, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil {
		return empty, err
	}
	if _, err = historicalConversationSelectedCompletion(now, root, job, q); err != nil {
		return empty, err
	}
	var sequence uint32
	var cipher []byte
	err = tx.QueryRow(ctx, `SELECT checkpoint_index,CASE WHEN octet_length(fact_cipher) BETWEEN 29 AND 16412 THEN fact_cipher END
 FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, job.Scope.Organization, job.Scope.Job, witness.Scope[:], witness.Event[:]).Scan(&sequence, &cipher)
	if err != nil {
		return empty, err
	}
	if sequence == 0 || sequence > job.Checkpoint {
		return empty, errHistoricalArtifactEvidence
	}
	selected, err := openHistoricalConversationFact(now, root, job.Scope, q, witness, sequence, cipher)
	clear(cipher)
	if err != nil {
		return empty, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return empty, err
	}
	if selected.At.Before(cutoff) {
		return empty, errHistoricalArtifactEvidence
	}
	if len(q.Filters.Subjects) > 0 {
		floor, e := historicalIdentityCutoff(ctx, tx)
		if e != nil {
			return empty, e
		}
		if selected.At.Before(floor) {
			return empty, errHistoricalArtifactEvidence
		}
	}
	window := historicalConversationContextWindow(job)
	if !historicalEventCursorValid(cursor, window) || cursor.Set && cursor.Device != selected.Device {
		return empty, errHistoricalArtifactEvidence
	}
	if cursor.Day.IsZero() {
		cursor.Day = historicalUTCDay(window.From)
	}
	if cursor.Day.Before(historicalUTCDay(cutoff)) {
		cursor = historicalEventCursor{Day: historicalUTCDay(cutoff)}
	}
	if !cursor.Day.Before(window.Until) {
		end := historicalUTCDay(window.Until)
		if end.Before(window.Until) {
			end = end.Add(24 * time.Hour)
		}
		return historicalConversationSourceFrame{Next: historicalEventCursor{Day: end, Done: true}}, nil
	}
	probe := historicalEventProbe{}
	// Empty scope/day probes read no event candidates. Amortize their durable
	// checkpoint and authority checks, but stop at the first nonempty day so
	// the 128-candidate frame and single-partition fact lookup remain intact.
	for emptyDays := 0; emptyDays < 128; emptyDays++ {
		from, until := cursor.Day, cursor.Day.Add(24*time.Hour)
		if window.From.After(from) {
			from = window.From
		}
		if cutoff.After(from) {
			from = cutoff
		}
		if window.Until.Before(until) {
			until = window.Until
		}
		after, id := cursor.After, cursor.ID
		if !cursor.Set {
			after = from
			id = "00000000-0000-0000-0000-000000000000"
		}
		rows, err := tx.Query(ctx, historicalConversationContextProbeSQL(cursor.Day, cursor.Set), job.Scope.Organization, selected.Device, selected.Source, selected.Tool, selected.Provider, from, until, cursor.Set, after, id, request.Snapshot)
		if err != nil {
			return empty, err
		}
		for rows.Next() {
			var locator historicalEventLocator
			var receipt, visible bool
			if err = rows.Scan(&locator.ID, &locator.Device, &locator.At, &receipt, &visible); err != nil {
				rows.Close()
				return empty, err
			}
			if !receipt || probe.Scanned >= 128 || !historicalSourceUUID(locator.ID) || locator.Device != selected.Device {
				rows.Close()
				return empty, errHistoricalArtifactEvidence
			}
			probe.Scanned++
			if visible {
				probe.Locators = append(probe.Locators, locator)
			}
			cursor.After, cursor.ID, cursor.Device, cursor.Set = locator.At.UTC(), locator.ID, locator.Device, true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return empty, err
		}
		if probe.Scanned < 128 {
			cursor = historicalEventCursor{Day: cursor.Day.Add(24 * time.Hour)}
			cursor.Done = !cursor.Day.Before(window.Until)
		}
		if probe.Scanned > 0 || cursor.Done {
			break
		}
	}
	probe.Next = cursor
	frame, err := resolveHistoricalConversationFrame(ctx, tx, role, job, window, cutoff, probe)
	if err != nil {
		return empty, err
	}
	for _, f := range frame.Facts {
		if f.Device != selected.Device || f.Source != selected.Source || f.Tool != selected.Tool || f.Provider != selected.Provider {
			return empty, errHistoricalArtifactEvidence
		}
	}
	return frame, nil
}
