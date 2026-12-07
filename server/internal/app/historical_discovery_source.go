package app

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// The existing journal index is (org ASC,time DESC,id DESC). The org equality
// permits a backward scan for the complete ascending temporal cursor.
const historicalDiscoveryOrderSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('public.discovery_events_order') AND i.indrelid='public.discovery_events'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL
 AND c.relkind='I' AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,3,3]::smallint[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op
 WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops']
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.discovery_events'::regclass)
 AND i.indnkeyatts=3 AND i.indnatts=3 AND NOT i.indisunique
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','occurred_at','id'])`

func requireHistoricalDiscoverySource(ctx context.Context, tx pgx.Tx, role string) error {
	if err := requireHistoricalDiscoveryAdmission(ctx, tx, role); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, historicalDiscoveryOrderSQL).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

const historicalDiscoveryShapeSQL = `(admitted_xid>='3'::xid8 AND octet_length(scope) BETWEEN 1 AND 160
 AND octet_length(entity_id) BETWEEN 1 AND 160 AND octet_length(kind) BETWEEN 1 AND 64 AND octet_length(application_id)<=160)`

// Keep the snapshot and optional predicates identical at current disclosure.
func historicalDiscoveryMatchSQL(first int) string {
	return fmt.Sprintf(`pg_visible_in_snapshot(c.admitted_xid,$%[1]d::pg_snapshot)
 AND c.expires_at>clock_timestamp()
 AND (coalesce(cardinality($%[2]d::uuid[]),0)=0 OR c.device_id=ANY($%[2]d::uuid[]))
 AND (coalesce(cardinality($%[3]d::text[]),0)=0 OR c.kind=ANY($%[3]d::text[]))
 AND ($%[4]d::text='' OR c.application_id=$%[4]d::text) AND ($%[5]d::text='' OR c.scope=$%[5]d::text) AND ($%[6]d::text='' OR c.entity_id=$%[6]d::text)
 AND ($%[7]d::text='' OR strpos(lower(c.application_id),lower($%[7]d))>0 OR strpos(lower(c.kind),lower($%[7]d))>0 OR strpos(lower(c.scope),lower($%[7]d))>0)`, first, first+1, first+2, first+3, first+4, first+5, first+6)
}

func historicalDiscoveryFilterArgs(query historicalQuery, snapshot string) []any {
	var filters historicalDiscoveryFilters
	if query.Filters.Discovery != nil {
		filters = *query.Filters.Discovery
	}
	return []any{snapshot, query.Filters.Devices, query.Filters.Kinds, filters.ApplicationID, filters.Scope, filters.EntityID, query.Filters.Search}
}

func historicalDiscoveryProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id)>($5::timestamptz,$6::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT id,occurred_at,device_id,scope,entity_id,kind,application_id,expires_at,admitted_xid
 FROM public.discovery_events WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s ORDER BY organization_id,occurred_at,id LIMIT 128
 ), shaped AS MATERIALIZED (
 SELECT c.*,`+historicalDiscoveryShapeSQL+` bounded
 FROM candidates c
 ) SELECT c.id::text,c.occurred_at,c.bounded,
 CASE WHEN c.bounded THEN `+historicalDiscoveryMatchSQL(7)+`
 ELSE false END FROM shaped c ORDER BY c.occurred_at,c.id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// Private metadata source. Neither discovery evidence nor display labels are
// read in this owner frame. A locator alone cannot disclose a source row.
func historicalDiscoveryCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, cursor historicalAuditCursor) (historicalAuditProbe, error) {
	var probe historicalAuditProbe
	if tx == nil || !historicalDiscoveryMetadataScope(query) || !historicalSnapshotValid(snapshot) || !historicalAuditCursorValid(cursor, query) {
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
	var devices bool
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3),clock_timestamp(),
 EXISTS(SELECT 1 FROM public.effective_access(j.actor_id,j.organization_id) a WHERE 'devices.read'=ANY(a.permissions))
 FROM public.historical_jobs j WHERE j.organization_id=$1 AND j.job_id=$2 AND j.lease_id=$3 AND j.actor_id=$4`,
		job.Scope.Organization, job.Scope.Job, job.Lease, job.Scope.Actor).Scan(&stamp, &now, &devices); err != nil {
		return probe, err
	}
	if !devices || stamp != job.Scope.Authority || query.validate(now) != nil {
		return probe, errHistoricalArtifactEvidence
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.discovery_events IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return probe, err
	}
	if err := requireHistoricalDiscoverySource(ctx, tx, role); err != nil {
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
		cursor = historicalAuditCursor{Day: historicalUTCDay(cutoff)}
	}
	if !cursor.Day.Before(query.Until) {
		end := historicalUTCDay(query.Until)
		if end.Before(query.Until) {
			end = end.Add(24 * time.Hour)
		}
		probe.Next = historicalAuditCursor{Day: end, Done: true}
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
	after, id := cursor.After, cursor.ID
	if !cursor.Set {
		after, id = from, "00000000-0000-0000-0000-000000000000"
	}
	args := append([]any{job.Scope.Organization, from, until, cursor.Set, after, id}, historicalDiscoveryFilterArgs(query, snapshot)...)
	rows, err := tx.Query(ctx, historicalDiscoveryProbeSQL(cursor.Day, cursor.Set), args...)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	for rows.Next() {
		var locator historicalAuditLocator
		var bounded, matched bool
		if err = rows.Scan(&locator.ID, &locator.At, &bounded, &matched); err != nil {
			return historicalAuditProbe{}, err
		}
		if !bounded || !historicalSourceUUID(locator.ID) || probe.Scanned >= historicalAuditBatchSize {
			return historicalAuditProbe{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if matched {
			probe.Locators = append(probe.Locators, locator)
		}
		cursor.After, cursor.ID, cursor.Set = locator.At.UTC(), locator.ID, true
	}
	if err = rows.Err(); err != nil {
		return historicalAuditProbe{}, err
	}
	if probe.Scanned < historicalAuditBatchSize {
		cursor = historicalAuditCursor{Day: cursor.Day.Add(24 * time.Hour)}
		cursor.Done = !cursor.Day.Before(query.Until)
	}
	probe.Next = cursor
	return probe, nil
}
