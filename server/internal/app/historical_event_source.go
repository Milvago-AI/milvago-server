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

type historicalEventCursor struct {
	Day              time.Time `json:"day"`
	After            time.Time `json:"after"`
	ID               string    `json:"id"`
	Device           string    `json:"device"`
	Set              bool      `json:"set"`
	Done             bool      `json:"done"`
	IdentityEarliest time.Time `json:"identity_earliest,omitzero"`
	SearchDLPUntil   time.Time `json:"search_dlp_until,omitzero"`
}

type historicalEventLocator struct {
	ID               string     `json:"id"`
	Device           string     `json:"device"`
	At               time.Time  `json:"at"`
	ActorMaterial    bool       `json:"-"`
	SearchOther      bool       `json:"-"`
	SearchPerson     bool       `json:"-"`
	SearchIdentified bool       `json:"-"`
	SearchDLPUntil   *time.Time `json:"-"`
}

type historicalEventProbe struct {
	Scanned  int
	Locators []historicalEventLocator
	Next     historicalEventCursor
}

func historicalEventCursorValid(cursor historicalEventCursor, query historicalQuery) bool {
	base := historicalAuditCursor{Day: cursor.Day, After: cursor.After, ID: cursor.ID, Set: cursor.Set, Done: cursor.Done}
	return historicalAuditCursorValid(base, query) && historicalConversationActorTimeValid(cursor.IdentityEarliest, query) && historicalConversationSearchUntilValid(cursor.SearchDLPUntil, query) && ((cursor.Set && historicalSourceUUID(cursor.Device)) || (!cursor.Set && cursor.Device == ""))
}

const historicalEventSourceEvidenceSQL = `SELECT
 (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) FROM pg_class WHERE oid=to_regclass('public.shadow_events'))
 AND EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='shadow_events' AND complete)
 AND (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.shadow_events'::regclass)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 FROM pg_class c WHERE c.oid=to_regclass('public.event_registry'))
 AND (SELECT count(*)=17 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner))
 FROM pg_class c WHERE c.oid IN(SELECT 'public.event_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.event_registry'::regclass))
 AND (SELECT count(*)=17 AND bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()')
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN(SELECT 'public.event_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.event_registry'::regclass))
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.shadow_events'::regclass AND t.tgname='register_shadow_event'
 AND NOT t.tgisinternal AND t.tgparentid=0 AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_shadow_event()'))
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_shadow_event()')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.event_registry'::regclass)
 AND p.prosecdef AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner)
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2)`

func requireHistoricalEventSource(ctx context.Context, tx pgx.Tx, role string) error {
	parts := strings.Split(eventRegistrySQL, "$register$")
	if len(parts) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var ready bool
	err := tx.QueryRow(ctx, historicalEventSourceEvidenceSQL, role, hex.EncodeToString(digest[:])).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

// Cap physical candidates before optional filters and receipt enrichment. The
// complete cursor includes device: two devices can legitimately share an ID.
func historicalEventProbeSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL AND $7::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id,device_id)>($5::timestamptz,$6::uuid,$7::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,device_id,id,occurred_at,provider,kind,tool,model FROM public.shadow_events
 WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s
 ORDER BY organization_id,occurred_at,id,device_id LIMIT 128
 ) SELECT c.id::text,c.device_id::text,c.occurred_at,r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$8::pg_snapshot),false),
 octet_length(c.provider)<=4096 AND octet_length(c.kind)<=4096 AND octet_length(c.tool)<=4096 AND octet_length(c.model)<=4096,
 CASE WHEN octet_length(c.provider)<=4096 AND octet_length(c.kind)<=4096 AND octet_length(c.tool)<=4096 AND octet_length(c.model)<=4096
 THEN (coalesce(cardinality($9::text[]),0)=0 OR c.provider=ANY($9::text[]))
 AND (coalesce(cardinality($10::uuid[]),0)=0 OR c.device_id=ANY($10::uuid[]))
 AND (coalesce(cardinality($11::text[]),0)=0 OR c.kind=ANY($11::text[]))
 AND ($12::text='' OR strpos(lower(c.provider),lower($12))>0 OR strpos(lower(c.tool),lower($12))>0 OR strpos(lower(c.model),lower($12))>0)
 ELSE false END
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.event_registry r
 WHERE r.organization_id=c.organization_id AND r.device_id=c.device_id AND r.event_id=c.id OFFSET 0)r ON true
 ORDER BY c.occurred_at,c.id,c.device_id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

// Private metadata-only source probe. It publishes no values or identifiers to
// HTTP. Content-enabled jobs still store only locators; their separate API
// reauthorizes each disclosure. Subject predicates use the current identity floor.
func historicalEventCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, retainedAfter time.Time, cursor historicalEventCursor) (historicalEventProbe, error) {
	return historicalFactCandidateBatch(ctx, tx, role, job, query, snapshot, retainedAfter, cursor, "events")
}

// Both sources use the same physical cursor and admission-receipt boundary.
// The expected family is supplied by the typed adapter, never by a request.
func historicalFactCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, retainedAfter time.Time, cursor historicalEventCursor, family string) (historicalEventProbe, error) {
	var probe historicalEventProbe
	if tx == nil || (family != "events" && family != "conversations") || query.Family != family || (len(query.Filters.Subjects) > 0 && !query.Identity) ||
		!historicalSnapshotValid(snapshot) || !historicalEventCursorValid(cursor, query) || retainedAfter.Year() < 1970 || retainedAfter.Nanosecond()%1000 != 0 {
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
	if err := requireHistoricalEventSource(ctx, tx, role); err != nil {
		return probe, err
	}
	if query.Filters.Conversation.hasDLP() || historicalConversationHasSearch(query) && query.Filters.Conversation.regex("query") {
		if err := requireHistoricalDLPSource(ctx, tx, role); err != nil {
			return probe, err
		}
		if err := requireHistoricalConversationDLPMatch(ctx, tx, role); err != nil {
			return probe, err
		}
	}
	if err := requireHistoricalConversationSearchMatcher(ctx, tx, role, query); err != nil {
		return probe, err
	}
	currentCutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return probe, err
	}
	var identityFloor time.Time
	if query.Identity || historicalConversationIdentityPredicate(query) {
		floor, e := historicalIdentityCutoff(ctx, tx)
		if e != nil {
			return probe, e
		}
		identityFloor = floor
		if len(query.Filters.Subjects) > 0 && floor.After(currentCutoff) {
			currentCutoff = floor
		}
	}
	if currentCutoff.After(retainedAfter) {
		retainedAfter = currentCutoff
	}
	if cursor.Day.IsZero() {
		cursor.Day = historicalUTCDay(query.From)
	}
	if cursor.Day.Before(historicalUTCDay(retainedAfter)) {
		cursor = historicalEventCursor{Day: historicalUTCDay(retainedAfter), IdentityEarliest: cursor.IdentityEarliest, SearchDLPUntil: cursor.SearchDLPUntil}
	}
	if !cursor.Day.Before(query.Until) {
		end := historicalUTCDay(query.Until)
		if end.Before(query.Until) {
			end = end.Add(24 * time.Hour)
		}
		probe.Next = historicalEventCursor{Day: end, Done: true, IdentityEarliest: cursor.IdentityEarliest, SearchDLPUntil: cursor.SearchDLPUntil}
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
	sql := historicalEventProbeSQL(cursor.Day, cursor.Set)
	args := []any{job.Scope.Organization, from, until, cursor.Set, after, id, device, snapshot, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search}
	if family == "conversations" && query.Filters.Conversation != nil {
		sql, args = historicalConversationFilteredProbeSQL(cursor.Day, cursor.Set, query, args, identityFloor)
	} else if len(query.Filters.Subjects) > 0 {
		sql = historicalEventSubjectProbeSQL(cursor.Day, cursor.Set)
		args = append(args, query.Filters.Subjects)
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	for rows.Next() {
		var locator historicalEventLocator
		var receipt, visible, bounded, matched bool
		dest := []any{&locator.ID, &locator.Device, &locator.At, &receipt, &visible, &bounded, &matched}
		if historicalConversationIdentityPredicate(query) {
			dest = append(dest, &locator.ActorMaterial)
		}
		if historicalConversationHasSearch(query) {
			dest = append(dest, &locator.SearchOther, &locator.SearchPerson, &locator.SearchIdentified, &locator.SearchDLPUntil)
		}
		if err = rows.Scan(dest...); err != nil {
			return historicalEventProbe{}, err
		}
		if !receipt || !bounded || !historicalSourceUUID(locator.ID) || !historicalSourceUUID(locator.Device) || probe.Scanned >= 128 {
			return historicalEventProbe{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if visible && matched {
			probe.Locators = append(probe.Locators, locator)
		}
		cursor.After, cursor.ID, cursor.Device, cursor.Set = locator.At.UTC(), locator.ID, locator.Device, true
	}
	if err = rows.Err(); err != nil {
		return historicalEventProbe{}, err
	}
	if probe.Scanned < 128 {
		cursor = historicalEventCursor{Day: cursor.Day.Add(24 * time.Hour), IdentityEarliest: cursor.IdentityEarliest, SearchDLPUntil: cursor.SearchDLPUntil}
		cursor.Done = !cursor.Day.Before(query.Until)
	}
	probe.Next = cursor
	return probe, nil
}

// The candidate cap remains before the optional subject predicate and receipt lookup.
func historicalEventSubjectProbeSQL(day time.Time, resume bool) string {
	sql := historicalEventProbeSQL(day, resume)
	sql = strings.Replace(sql, "occurred_at,provider,kind,tool,model FROM", "occurred_at,provider,kind,tool,model,collaborator_id FROM", 1)
	return strings.Replace(sql, "ELSE false END", "AND coalesce(c.collaborator_id=ANY($13::uuid[]),false) ELSE false END", 1)
}
