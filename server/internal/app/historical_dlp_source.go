package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalDLPProbe struct {
	Scanned  int
	Locators []historicalAuditLocator
	Next     historicalAuditCursor
}

const historicalDLPOrderEvidence = `EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('public.dlp_decisions_history_order') AND i.indrelid='public.dlp_decisions'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL
 AND c.relkind='I' AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0]::smallint[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op
 WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops']
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.dlp_decisions'::regclass)
 AND i.indnkeyatts=3 AND i.indnatts=3 AND NOT i.indisunique
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','occurred_at','id'])`

const historicalDLPSourceEvidenceSQL = `SELECT
 (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) FROM pg_class WHERE oid=to_regclass('public.dlp_decisions'))
 AND EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='dlp_decisions' AND complete)
 AND EXISTS(SELECT 1 FROM public.storage_backfills WHERE task='dlp_registry_v1' AND completed)
 AND EXISTS(SELECT 1 FROM public.storage_backfills WHERE task='dlp_event_time_v1' AND completed)
 AND (SELECT pg_get_partkeydef('public.dlp_decisions'::regclass)='RANGE (occurred_at)')
 AND (SELECT pg_get_partkeydef('public.dlp_registry'::regclass)='HASH (organization_id, id)')
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid='public.dlp_registry'::regclass AND k.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY v(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=v.attnum ORDER BY v.n)=ARRAY['organization_id','id'])
 AND ` + historicalDLPOrderEvidence + `
 AND NOT EXISTS(SELECT 1 FROM pg_partition_tree('public.dlp_decisions'::regclass) tree
 WHERE NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=tree.relid AND t.tgname='register_dlp_decision'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0
 AND t.tgqual IS NULL AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.register_dlp_decision()')))

 AND (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.dlp_decisions'::regclass)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 FROM pg_class c WHERE c.oid=to_regclass('public.dlp_registry'))
 AND (SELECT count(*)=17 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner))
 FROM pg_class c WHERE c.oid IN(SELECT 'public.dlp_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.dlp_registry'::regclass))
 AND (SELECT count(*)=17 AND bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()')
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN(SELECT 'public.dlp_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.dlp_registry'::regclass))
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.dlp_decisions'::regclass AND t.tgname='register_dlp_decision'
 AND NOT t.tgisinternal AND t.tgparentid=0 AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_dlp_decision()'))

 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_dlp_decision()')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.dlp_registry'::regclass)
 AND p.prosecdef AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner)
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2)`

func historicalDLPHookDigest() (string, error) {
	parts := strings.Split(dlpRegistrySQL, "$register$")
	if len(parts) != 3 {
		return "", errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	return hex.EncodeToString(digest[:]), nil
}

func requireHistoricalDLPSource(ctx context.Context, tx pgx.Tx, role string) error {
	digest, err := historicalDLPHookDigest()
	if err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, historicalDLPSourceEvidenceSQL, role, digest).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return validateDLPEventLinkReference(ctx, tx, "public")
}

// The decision receipt is keyed by tenant/id even for standalone decisions.
// Cap physical rows before all optional predicates and JSON containment.
const historicalDLPDecisionShapeSQL = `CASE WHEN jsonb_typeof(c.decisions)='array' THEN jsonb_array_length(c.decisions)<=128
 AND octet_length(c.decisions::text)<=131072 ELSE false END`

// Only internal parameter positions are interpolated. Filter values are always
// bound, with the same predicates for admission and current disclosure.
func historicalDLPMatchSQL(first int) string {
	return fmt.Sprintf(`c.expires_at>clock_timestamp() AND c.channel IN ('browser','native')
 AND (coalesce(cardinality($%[1]d::uuid[]),0)=0 OR coalesce(c.device_id=ANY($%[1]d::uuid[]),false))
 AND (coalesce(cardinality($%[2]d::text[]),0)=0 OR c.action=ANY($%[2]d::text[]))
 AND ($%[3]d::text='' OR coalesce(c.event_id=nullif($%[3]d::text,'')::uuid,false))
 AND ($%[4]d::text='' OR c.channel=$%[4]d::text) AND ($%[5]d::text='' OR c.delivery=$%[5]d::text)
 AND ($%[6]d::jsonb='[]'::jsonb OR c.decisions @> $%[6]d::jsonb)
 AND ($%[7]d::text='' OR strpos(lower(c.channel),lower($%[7]d))>0 OR strpos(lower(c.action),lower($%[7]d))>0 OR strpos(lower(c.delivery),lower($%[7]d))>0)`, first, first+1, first+2, first+3, first+4, first+5, first+6)
}

func historicalDLPFilterArgs(query historicalQuery) []any {
	var filters historicalDLPFilters
	if query.Filters.DLP != nil {
		filters = *query.Filters.DLP
	}
	return []any{query.Filters.Devices, query.Filters.Kinds, filters.EventID, filters.Channel, filters.Delivery, filters.decisionWire(), query.Filters.Search}
}

func historicalDLPProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id)>($5::timestamptz,$6::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,id,occurred_at,device_id,event_id,channel,action,delivery,decisions,expires_at
 FROM public.dlp_decisions WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s ORDER BY organization_id,occurred_at,id LIMIT 128
 ), shaped AS MATERIALIZED (
 SELECT c.*,`+historicalDLPDecisionShapeSQL+` bounded FROM candidates c
 ) SELECT c.id::text,c.occurred_at,r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$7::pg_snapshot),false),c.bounded,
 CASE WHEN c.bounded THEN `+historicalDLPMatchSQL(8)+`
 ELSE false END
 FROM shaped c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.dlp_registry r
 WHERE r.organization_id=c.organization_id AND r.id=c.id OFFSET 0)r ON true ORDER BY c.occurred_at,c.id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// Private metadata-only source probe. It publishes no values or identifiers to
// HTTP. Content, identity and subject predicates require separate disclosure
// adapters. Devices and typed DLP predicates are applied after the source cap.
func historicalDLPCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, retainedAfter time.Time, cursor historicalAuditCursor) (historicalDLPProbe, error) {
	var probe historicalDLPProbe
	if tx == nil || !historicalDLPMetadataScope(query) ||
		!historicalSnapshotValid(snapshot) || !historicalAuditCursorValid(cursor, query) || retainedAfter.Year() < 1970 || retainedAfter.Nanosecond()%1000 != 0 {
		return probe, errHistoricalArtifactEvidence
	}
	if summary := query.summary(); summary.Family != job.Query.Family || !summary.From.Equal(job.Query.From) || !summary.Until.Equal(job.Query.Until) || summary.Content != job.Query.Content || summary.Identity != job.Query.Identity {
		return probe, errHistoricalArtifactEvidence
	}
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return probe, err
	}
	var stamp string
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3),clock_timestamp()`, job.Scope.Organization, job.Scope.Job, job.Lease).Scan(&stamp, &now); err != nil {
		return probe, err
	}
	if stamp != job.Scope.Authority || retainedAfter.After(now) || query.validate(now) != nil {
		return probe, errHistoricalArtifactEvidence
	}
	if err := pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return probe, err
	}
	if err := requireHistoricalDLPSource(ctx, tx, role); err != nil {
		return probe, err
	}
	currentCutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return probe, err
	}
	if currentCutoff.After(retainedAfter) {
		retainedAfter = currentCutoff
	}
	if cursor.Day.IsZero() {
		cursor.Day = historicalUTCDay(query.From)
	}
	if cursor.Day.Before(historicalUTCDay(retainedAfter)) {
		cursor = historicalAuditCursor{Day: historicalUTCDay(retainedAfter)}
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
	if retainedAfter.After(from) {
		from = retainedAfter
	}
	until := cursor.Day.Add(24 * time.Hour)
	if query.Until.Before(until) {
		until = query.Until
	}
	after, id := cursor.After, cursor.ID
	if !cursor.Set {
		after = from
		id = "00000000-0000-0000-0000-000000000000"
	}
	args := append([]any{job.Scope.Organization, from, until, cursor.Set, after, id, snapshot}, historicalDLPFilterArgs(query)...)
	rows, err := tx.Query(ctx, historicalDLPProbeSQL(cursor.Day, cursor.Set), args...)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	for rows.Next() {
		var locator historicalAuditLocator
		var receipt, visible, bounded, matched bool
		if err = rows.Scan(&locator.ID, &locator.At, &receipt, &visible, &bounded, &matched); err != nil {
			return historicalDLPProbe{}, err
		}
		if !receipt || !bounded || !historicalSourceUUID(locator.ID) || probe.Scanned >= 128 {
			return historicalDLPProbe{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if visible && matched {
			probe.Locators = append(probe.Locators, locator)
		}
		cursor.After, cursor.ID, cursor.Set = locator.At.UTC(), locator.ID, true
	}
	if err = rows.Err(); err != nil {
		return historicalDLPProbe{}, err
	}
	if probe.Scanned < 128 {
		cursor = historicalAuditCursor{Day: cursor.Day.Add(24 * time.Hour)}
		cursor.Done = !cursor.Day.Before(query.Until)
	}
	probe.Next = cursor
	return probe, nil
}
