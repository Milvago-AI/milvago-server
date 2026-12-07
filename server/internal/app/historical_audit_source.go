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

const historicalAuditBatchSize = 128

// Source cursors are authenticated inside the job's encrypted cursor artifact.
// They are never accepted from an HTTP query or used as authorization evidence.
type historicalAuditCursor struct {
	Day   time.Time `json:"day"`
	After time.Time `json:"after"`
	ID    string    `json:"id"`
	Set   bool      `json:"set"`
	Done  bool      `json:"done"`
}

type historicalAuditLocator struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

type historicalAuditProbe struct {
	Scanned  int
	Locators []historicalAuditLocator
	Next     historicalAuditCursor
}

func historicalSourceUUID(value string) bool {
	// Migrated facts may have the all-zero UUID; cursor syntax must not silently
	// exclude that legitimate key at an inclusive range's first timestamp.
	if len(value) != 36 || value != strings.ToLower(value) || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(decoded) == 16
}

func historicalUTCDay(at time.Time) time.Time {
	at = at.UTC()
	return time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
}

func historicalAuditCursorValid(cursor historicalAuditCursor, query historicalQuery) bool {
	if cursor.Day.IsZero() {
		return !cursor.Set && !cursor.Done && cursor.ID == "" && cursor.After.IsZero()
	}
	if !cursor.Day.Equal(historicalUTCDay(cursor.Day)) || cursor.Day.Before(historicalUTCDay(query.From)) {
		return false
	}
	end := historicalUTCDay(query.Until)
	if end.Before(query.Until) {
		end = end.Add(24 * time.Hour)
	}
	if cursor.Done {
		return cursor.Day.Equal(end) && !cursor.Set && cursor.ID == "" && cursor.After.IsZero()
	}
	if !cursor.Day.Before(query.Until) {
		return false
	}
	if !cursor.Set {
		return cursor.ID == "" && cursor.After.IsZero()
	}
	return historicalSourceUUID(cursor.ID) && !cursor.After.Before(query.From) && !cursor.After.Before(cursor.Day) &&
		cursor.After.Before(cursor.Day.Add(24*time.Hour)) && cursor.After.Before(query.Until) && cursor.After.Nanosecond()%1000 == 0
}

func requireHistoricalAuditSource(ctx context.Context, tx pgx.Tx, role string) error {
	parts := strings.Split(auditRegistrySQL, "$register$")
	if len(parts) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var ready bool
	err := tx.QueryRow(ctx, `SELECT
 (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) FROM pg_class WHERE oid=to_regclass('public.audit'))
 AND EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='audit' AND complete)
 AND (SELECT relkind='p' AND relpersistence='p' AND relrowsecurity AND relforcerowsecurity
 AND relowner=(SELECT relowner FROM pg_class WHERE oid='public.audit'::regclass)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 FROM pg_class c WHERE c.oid=to_regclass('public.audit_registry'))
 AND (SELECT count(*)=17 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner))
 FROM pg_class c WHERE c.oid IN(SELECT 'public.audit_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.audit_registry'::regclass))
 AND (SELECT count(*)=17 AND bool_and(a.atttypid='xid8'::regtype AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='pg_current_xact_id()')
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attname='admitted_xid' AND NOT a.attisdropped AND a.attrelid IN(SELECT 'public.audit_registry'::regclass UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent='public.audit_registry'::regclass))
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.audit'::regclass AND t.tgname='register_audit_fact'
 AND NOT t.tgisinternal AND t.tgparentid=0 AND t.tgenabled='O' AND t.tgtype=7 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_audit_fact()'))
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_audit_fact()')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.audit_registry'::regclass)
 AND p.prosecdef AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner)
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2)`, role, hex.EncodeToString(digest[:])).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalAuditProbeSQL(day time.Time, resume bool) string {
	day = day.UTC()
	month := time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
	// A parameter-controlled OR prevents a generic plan from putting the cursor
	// tuple in its index condition. Keep two closed shapes so resume never scans
	// the already visited prefix. Parameter guards retain one typed argument ABI.
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id)>($5::timestamptz,$6::uuid)`
	}
	// Trusted UTC month literals prune the physical month even for a generic
	// prepared plan. User filters stay bound parameters and follow the source cap.
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,id,occurred_at,actor,action,target FROM public.audit
 WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s
 ORDER BY occurred_at,id LIMIT %d
 ) SELECT c.id::text,c.occurred_at,r.admitted_xid IS NOT NULL,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$7::pg_snapshot),false),
 octet_length(c.actor)<=4096 AND octet_length(c.action)<=4096 AND octet_length(c.target)<=4096,
 CASE WHEN octet_length(c.actor)<=4096 AND octet_length(c.action)<=4096 AND octet_length(c.target)<=4096
 THEN (coalesce(cardinality($8::text[]),0)=0 OR c.action=ANY($8::text[])) AND
 ($9::text='' OR strpos(lower(c.actor),lower($9))>0 OR strpos(lower(c.action),lower($9))>0 OR strpos(lower(c.target),lower($9))>0)
 ELSE false END
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid FROM public.audit_registry r
 WHERE r.id=c.id AND r.organization_id=c.organization_id OFFSET 0)r ON true
 ORDER BY c.occurred_at,c.id`, month.Format(time.RFC3339), month.AddDate(0, 1, 0).Format(time.RFC3339), seek, historicalAuditBatchSize)
}

// This is a bounded locator probe, not a public result renderer. The caller
// supplies a current trusted retention cutoff and an authenticated request's
// snapshot, publishes its cursor in this same authorized transaction, and must
// resolve current disclosure before returning any referenced fact to a user.
func historicalAuditCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, retainedAfter time.Time, cursor historicalAuditCursor) (historicalAuditProbe, error) {
	var probe historicalAuditProbe
	if tx == nil || query.Family != "audit" || query.Content || len(query.Filters.Providers) > 0 || len(query.Filters.Devices) > 0 || len(query.Filters.Subjects) > 0 ||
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
	if err := requireHistoricalAuditSource(ctx, tx, role); err != nil {
		return probe, err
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
	rows, err := tx.Query(ctx, historicalAuditProbeSQL(cursor.Day, cursor.Set), job.Scope.Organization, from, until, cursor.Set, after, id, snapshot, query.Filters.Kinds, query.Filters.Search)
	if err != nil {
		return probe, err
	}
	defer rows.Close()
	for rows.Next() {
		var locator historicalAuditLocator
		var receipt, visible, bounded, matched bool
		if err = rows.Scan(&locator.ID, &locator.At, &receipt, &visible, &bounded, &matched); err != nil {
			return historicalAuditProbe{}, err
		}
		if !receipt || !bounded || !historicalSourceUUID(locator.ID) || probe.Scanned >= historicalAuditBatchSize {
			return historicalAuditProbe{}, errHistoricalArtifactEvidence
		}
		probe.Scanned++
		if visible && matched {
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
