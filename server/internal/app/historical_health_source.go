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

type historicalHealthCursor struct {
	Day    time.Time `json:"day"`
	After  time.Time `json:"after"`
	ID     string    `json:"id"`
	Device string    `json:"device"`
	Set    bool      `json:"set"`
	Done   bool      `json:"done"`
}

type historicalHealthLocator struct {
	ID     string    `json:"id"`
	Device string    `json:"device"`
	At     time.Time `json:"at"`
}

type historicalHealthProbe struct {
	Scanned  int
	Locators []historicalHealthLocator
	Next     historicalHealthCursor
}

func historicalHealthCursorValid(cursor historicalHealthCursor, query historicalQuery) bool {
	base := historicalAuditCursor{Day: cursor.Day, After: cursor.After, ID: cursor.ID, Set: cursor.Set, Done: cursor.Done}
	return historicalAuditCursorValid(base, query) && ((cursor.Set && historicalSourceUUID(cursor.Device)) || (!cursor.Set && cursor.Device == ""))
}

const historicalHealthSourceEvidenceSQL = `SELECT
 (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) FROM pg_class WHERE oid=to_regclass('public.detector_health'))
 AND EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='detector_health' AND complete)
 AND EXISTS(SELECT 1 FROM public.storage_backfills WHERE task='health_registry_v1' AND completed)
 AND (SELECT pg_get_partkeydef('public.detector_health'::regclass)='RANGE (received_at)')
 AND (SELECT pg_get_partkeydef('public.ingest_registry'::regclass)='HASH (organization_id, device_id)')
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid='public.ingest_registry'::regclass AND k.contype='p'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY v(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=v.attnum ORDER BY v.n)=ARRAY['family','organization_id','device_id','fact_id'])
 AND EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('public.detector_health_history_order') AND i.indrelid='public.detector_health'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL
 AND c.relkind='I' AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0,0]::smallint[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op
 WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops','uuid_ops']
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.detector_health'::regclass)
 AND i.indnkeyatts=4 AND i.indnatts=4 AND NOT i.indisunique
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','received_at','id','device_id'])
 AND NOT EXISTS(SELECT 1 FROM pg_partition_tree('public.detector_health'::regclass) tree
 WHERE NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=tree.relid AND t.tgname='register_retained_ingest'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=1
 AND t.tgargs=decode('6865616c746800','hex') AND t.tgqual IS NULL AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.register_retained_ingest()')))

 AND (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.detector_health'::regclass)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 FROM pg_class c WHERE c.oid=to_regclass('public.ingest_registry'))
 AND (SELECT count(*)=17 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner))
 FROM pg_class c WHERE c.oid IN(SELECT 'public.ingest_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.ingest_registry'::regclass))
 AND (SELECT count(*)=17 AND bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()')
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN(SELECT 'public.ingest_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.ingest_registry'::regclass))
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.detector_health'::regclass AND t.tgname='register_retained_ingest'
 AND NOT t.tgisinternal AND t.tgparentid=0 AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=1 AND t.tgargs=decode('6865616c746800','hex') AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_retained_ingest()'))

 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.identical_health_receipt(uuid,uuid,uuid,jsonb)')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.ingest_registry'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.prokind='f' AND p.prorettype='boolean'::regtype AND NOT p.proretset AND NOT p.proleakproof
 AND p.provolatile='s' AND p.proparallel='u' AND p.pronargs=4 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND has_function_privilege($1,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$3)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_retained_ingest()')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.ingest_registry'::regclass)
 AND p.prosecdef AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner)
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2)`

func historicalHealthHookDigest() (string, error) {
	parts := strings.Split(ingestRegistrySQL, "$register$")
	if len(parts) != 3 {
		return "", errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	return hex.EncodeToString(digest[:]), nil
}

func historicalHealthReceiptDigest() (string, error) {
	parts := strings.Split(ingestRegistrySQL, "$receipt$")
	if len(parts) != 3 {
		return "", errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	return hex.EncodeToString(digest[:]), nil
}

func requireHistoricalHealthSource(ctx context.Context, tx pgx.Tx, role string) error {
	digest, err := historicalHealthHookDigest()
	if err != nil {
		return err
	}
	receipt, err := historicalHealthReceiptDigest()
	if err != nil {
		return err
	}
	var ready bool
	if err = tx.QueryRow(ctx, historicalHealthSourceEvidenceSQL, role, digest, receipt).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

// Cap physical reports before optional provider/device predicates, receipt
// enrichment and JSON inspection. A source batch touches one UTC day only.
func historicalHealthProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL AND $7::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (received_at,id,device_id)>($5::timestamptz,$6::uuid,$7::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,device_id,id,received_at,expires_at,payload FROM public.detector_health
 WHERE organization_id=$1 AND received_at>='%s'::timestamptz AND received_at<'%s'::timestamptz
 AND received_at>=$2 AND received_at<$3 %s
 ORDER BY organization_id,received_at,id,device_id LIMIT 128
 ) SELECT c.id::text,c.device_id::text,c.received_at,
 r.admitted_xid IS NOT NULL AND r.occurred_at=c.received_at AND r.fingerprint=sha256(convert_to(c.payload::text,'UTF8')),
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$8::pg_snapshot),false),
 octet_length(c.payload::text)<=131072 AND CASE WHEN c.payload->'providers' IS NULL OR c.payload->'providers'='null'::jsonb THEN true
 WHEN jsonb_typeof(c.payload->'providers')='array' THEN jsonb_array_length(c.payload->'providers')<=128 ELSE false END,
 CASE WHEN octet_length(c.payload::text)<=131072 THEN
 coalesce(c.expires_at,c.received_at+interval '30 days')>clock_timestamp()
 AND (coalesce(cardinality($10::uuid[]),0)=0 OR c.device_id=ANY($10::uuid[]))
 AND (coalesce(cardinality($9::text[]),0)=0 OR CASE WHEN jsonb_typeof(c.payload->'providers')='array'
 THEN EXISTS(SELECT 1 FROM jsonb_array_elements(c.payload->'providers') WITH ORDINALITY p(value,n)
 WHERE n<=128 AND jsonb_typeof(p.value->'provider')='string' AND p.value->>'provider'=ANY($9::text[])) ELSE false END)
 ELSE false END
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at,fingerprint FROM public.ingest_registry r
 WHERE r.family='health' AND r.organization_id=c.organization_id AND r.device_id=c.device_id AND r.fact_id=c.id OFFSET 0)r ON true
 ORDER BY c.received_at,c.id,c.device_id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// Private metadata-only source probe. It publishes no values or identifiers to
// HTTP. Content, identity and subject predicates require separate disclosure
// adapters; unsupported kind/search semantics are also rejected explicitly.
func historicalHealthCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, retainedAfter time.Time, cursor historicalHealthCursor) (historicalHealthProbe, error) {
	var probe historicalHealthProbe
	if tx == nil || query.Family != "health" || len(query.Filters.Kinds) > 0 || query.Filters.Search != "" || query.Content || query.Identity || len(query.Filters.Subjects) > 0 ||
		!historicalSnapshotValid(snapshot) || !historicalHealthCursorValid(cursor, query) || retainedAfter.Year() < 1970 || retainedAfter.Nanosecond()%1000 != 0 {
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
	if err := requireHistoricalHealthSource(ctx, tx, role); err != nil {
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
		cursor = historicalHealthCursor{Day: historicalUTCDay(retainedAfter)}
	}
	if !cursor.Day.Before(query.Until) {
		end := historicalUTCDay(query.Until)
		if end.Before(query.Until) {
			end = end.Add(24 * time.Hour)
		}
		probe.Next = historicalHealthCursor{Day: end, Done: true}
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
	after, id, device := cursor.After, cursor.ID, cursor.Device
	if !cursor.Set {
		after = from
		id = "00000000-0000-0000-0000-000000000000"
		device = id
	}
	rows, err := tx.Query(ctx, historicalHealthProbeSQL(cursor.Day, cursor.Set), job.Scope.Organization, from, until, cursor.Set, after, id, device, snapshot, query.Filters.Providers, query.Filters.Devices)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	for rows.Next() {
		var locator historicalHealthLocator
		var receipt, visible, bounded, matched bool
		if err = rows.Scan(&locator.ID, &locator.Device, &locator.At, &receipt, &visible, &bounded, &matched); err != nil {
			return historicalHealthProbe{}, err
		}
		if !receipt || !bounded || !historicalSourceUUID(locator.ID) || !historicalSourceUUID(locator.Device) || probe.Scanned >= 128 {
			return historicalHealthProbe{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if visible && matched {
			probe.Locators = append(probe.Locators, locator)
		}
		cursor.After, cursor.ID, cursor.Device, cursor.Set = locator.At.UTC(), locator.ID, locator.Device, true
	}
	if err = rows.Err(); err != nil {
		return historicalHealthProbe{}, err
	}
	if probe.Scanned < 128 {
		cursor = historicalHealthCursor{Day: cursor.Day.Add(24 * time.Hour)}
		cursor.Done = !cursor.Day.Before(query.Until)
	}
	probe.Next = cursor
	return probe, nil
}
