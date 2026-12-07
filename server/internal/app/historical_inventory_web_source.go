package app

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalInventoryWebDelta struct {
	Provider string    `json:"provider"`
	Device   string    `json:"device"`
	Visits   int64     `json:"visits"`
	Blocked  int64     `json:"blocked"`
	FirstAt  time.Time `json:"first_at"`
	LastAt   time.Time `json:"last_at"`
}

type historicalInventoryWebBatch struct {
	Scanned int
	Deltas  []historicalInventoryWebDelta
	Next    historicalEventCursor
}

// This is one internal contribution lane, not the inventory result. Labels,
// current visibility and exact device/account counts across lanes require a
// separate merge/publication contract.
func historicalInventoryWebScope(q historicalQuery) bool {
	return q.Family == "inventory" && !q.Content && !q.Identity && len(q.Filters.Subjects) == 0 &&
		len(q.Filters.Kinds) == 0 && q.Filters.Search == "" && q.Filters.DLP == nil && q.Filters.Discovery == nil
}

const historicalInventoryWebOrderSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('public.shadow_events_presence_history_order') AND i.indrelid='public.shadow_events'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indexprs IS NULL
 AND pg_get_expr(i.indpred,i.indrelid)='(detector = ''presence''::text)'
 AND c.relkind='I' AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0,0]::smallint[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op
 WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops','uuid_ops']
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.shadow_events'::regclass)
 AND i.indnkeyatts=4 AND i.indnatts=4 AND NOT i.indisunique
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','occurred_at','id','device_id'])
 AND NOT EXISTS(SELECT 1 FROM pg_partition_tree('public.shadow_events'::regclass) tree
 WHERE NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=tree.relid AND t.tgname='register_shadow_event'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_shadow_event()')))`

func requireHistoricalInventoryWebSource(ctx context.Context, tx pgx.Tx, role string) error {
	if err := requireHistoricalEventSource(ctx, tx, role); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, historicalInventoryWebOrderSQL).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalInventoryWebProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL AND $7::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id,device_id)>($5::timestamptz,$6::uuid,$7::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,device_id,id,occurred_at,provider,action FROM public.shadow_events
 WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 AND detector='presence' %s
 ORDER BY organization_id,occurred_at,id,device_id LIMIT 128
 ), matched AS MATERIALIZED (
 SELECT c.id,c.device_id,c.occurred_at,c.provider,c.action,
 r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at receipt,
 octet_length(c.provider) BETWEEN 1 AND 253 bounded,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$8::pg_snapshot),false)
 AND (coalesce(cardinality($9::text[]),0)=0 OR c.provider=ANY($9::text[]))
 AND (coalesce(cardinality($10::uuid[]),0)=0 OR c.device_id=ANY($10::uuid[])) selected
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.event_registry r
 WHERE r.organization_id=c.organization_id AND r.device_id=c.device_id AND r.event_id=c.id OFFSET 0)r ON true
 ) SELECT id::text,device_id::text,occurred_at,receipt,bounded,
 CASE WHEN receipt AND bounded AND selected THEN provider END,action='blocked'
 FROM matched ORDER BY occurred_at,id,device_id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// Private one-day work for an admitted inventory job. Reads neither identity
// nor payload. The caller must merge only after successful completion of this
// frame and keep any staging state scoped to the live lease.
func historicalInventoryWebCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, cursor historicalEventCursor) (historicalInventoryWebBatch, error) {
	var probe historicalInventoryWebBatch
	if tx == nil || !historicalInventoryWebScope(query) || !historicalSnapshotValid(snapshot) || !historicalEventCursorValid(cursor, query) {
		return probe, errHistoricalArtifactEvidence
	}
	summary := query.summary()
	if summary.Family != job.Query.Family || !summary.From.Equal(job.Query.From) || !summary.Until.Equal(job.Query.Until) ||
		summary.Content != job.Query.Content || summary.Identity != job.Query.Identity {
		return probe, errHistoricalArtifactEvidence
	}
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return probe, err
	}
	var stamp string
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3),clock_timestamp()`,
		job.Scope.Organization, job.Scope.Job, job.Lease).Scan(&stamp, &now); err != nil {
		return probe, err
	}
	if stamp != job.Scope.Authority || query.validate(now) != nil {
		return probe, errHistoricalArtifactEvidence
	}
	if err := pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return probe, err
	}
	if err := requireHistoricalInventoryWebSource(ctx, tx, role); err != nil {
		return probe, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return probe, err
	}
	if cursor.Day.IsZero() {
		cursor.Day = historicalUTCDay(query.From)
	}
	if cursor.Day.Before(historicalUTCDay(cutoff)) {
		cursor = historicalEventCursor{Day: historicalUTCDay(cutoff)}
	}
	if !cursor.Day.Before(query.Until) {
		end := historicalUTCDay(query.Until)
		if end.Before(query.Until) {
			end = end.Add(24 * time.Hour)
		}
		probe.Next = historicalEventCursor{Day: end, Done: true}
		return probe, nil
	}
	from := cursor.Day
	if query.From.After(from) {
		from = query.From
	}
	if cutoff.After(from) {
		from = cutoff
	}
	until := cursor.Day.Add(24 * time.Hour)
	if query.Until.Before(until) {
		until = query.Until
	}
	after, id, device := cursor.After, cursor.ID, cursor.Device
	if !cursor.Set {
		after, id = from, "00000000-0000-0000-0000-000000000000"
		device = id
	}
	rows, err := tx.Query(ctx, historicalInventoryWebProbeSQL(cursor.Day, cursor.Set), job.Scope.Organization, from, until, cursor.Set, after, id, device, snapshot,
		query.Filters.Providers, query.Filters.Devices)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	type group struct{ provider, device string }
	groups := make(map[group]int)
	for rows.Next() {
		var locator historicalEventLocator
		var receipt, bounded, blocked bool
		var provider *string
		if err = rows.Scan(&locator.ID, &locator.Device, &locator.At, &receipt, &bounded, &provider, &blocked); err != nil {
			return historicalInventoryWebBatch{}, err
		}
		if !receipt || !bounded || !historicalSourceUUID(locator.ID) || !historicalSourceUUID(locator.Device) || probe.Scanned >= 128 {
			return historicalInventoryWebBatch{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if provider != nil {
			if !historicalQueryText(*provider, 253) {
				return historicalInventoryWebBatch{}, errHistoricalArtifactEvidence
			}
			key := group{*provider, locator.Device}
			index, found := groups[key]
			if !found {
				index = len(probe.Deltas)
				groups[key] = index
				probe.Deltas = append(probe.Deltas, historicalInventoryWebDelta{Provider: *provider, Device: locator.Device, FirstAt: locator.At.UTC()})
			}
			delta := &probe.Deltas[index]
			delta.Visits++
			if blocked {
				delta.Blocked++
			}
			delta.LastAt = locator.At.UTC()
		}
		cursor.After, cursor.ID, cursor.Device, cursor.Set = locator.At.UTC(), locator.ID, locator.Device, true
	}
	if err = rows.Err(); err != nil {
		return historicalInventoryWebBatch{}, err
	}
	if probe.Scanned < 128 {
		cursor = historicalEventCursor{Day: cursor.Day.Add(24 * time.Hour)}
		cursor.Done = !cursor.Day.Before(query.Until)
	}
	probe.Next = cursor
	return probe, nil
}
