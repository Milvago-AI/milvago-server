package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retention increases must not resurrect the prefix frozen by an earlier,
// shorter policy. Check the existing floor contract without repairing it or
// accepting a caller's cutoff as authority.
func historicalEventReadCutoff(ctx context.Context, tx pgx.Tx, role string) (time.Time, error) {
	cutoff, _, err := historicalEventRetentionBounds(ctx, tx, role)
	return cutoff, err
}

func historicalEventRetentionBounds(ctx context.Context, tx pgx.Tx, role string) (time.Time, int, error) {
	var cutoff time.Time
	if err := requireHistoricalEventRetention(ctx, tx, role); err != nil {
		return cutoff, 0, err
	}
	var days int
	err := tx.QueryRow(ctx, `SELECT greatest(public.conversation_retained_after(),clock_timestamp()-s.retention_days*interval '24 hours'),s.retention_days
 FROM public.settings s WHERE s.organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid`).Scan(&cutoff, &days)
	if err == nil && (days < 1 || days > maxDataRetentionDays) {
		err = errHistoricalArtifactEvidence
	}
	return cutoff, days, err
}

func requireHistoricalEventRetention(ctx context.Context, tx pgx.Tx, role string) error {
	retained := strings.Split(conversationReadEligibilitySQL, "$retained$")
	advance := strings.Split(conversationReadEligibilitySQL, "$advance$")
	if len(retained) != 3 || len(advance) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := func(body string) string {
		value := sha256.Sum256([]byte(strings.ReplaceAll(body, "\r\n", "\n")))
		return hex.EncodeToString(value[:])
	}
	const policy = `(organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid)`
	var ready bool
	err := tx.QueryRow(ctx, `SELECT
 (SELECT c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND (SELECT count(*)=2 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT count(*)=1 AND bool_and(p.polname='tenant' AND p.polcmd='*' AND p.polpermissive
 AND p.polroles=ARRAY[0::oid] AND pg_get_expr(p.polqual,p.polrelid)=$4 AND pg_get_expr(p.polwithcheck,p.polrelid)=$4)
 FROM pg_policy p WHERE p.polrelid=c.oid)
 FROM pg_class c WHERE c.oid=to_regclass('public.conversation_read_floors'))
 AND (SELECT count(*)=2 AND bool_and(p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.prokind='f' AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.prorettype=CASE WHEN p.oid=to_regprocedure('public.conversation_retained_after()') THEN 'timestamptz'::regtype ELSE 'trigger'::regtype END
 AND p.provolatile=CASE WHEN p.oid=to_regprocedure('public.conversation_retained_after()') THEN 's'::"char" ELSE 'v'::"char" END
 AND cardinality(p.proconfig)=3 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off']
 AND has_function_privilege($1,p.oid,'EXECUTE')=(p.oid=to_regprocedure('public.conversation_retained_after()'))
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(p.oid=to_regprocedure('public.conversation_retained_after()') AND a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=
 CASE WHEN p.oid=to_regprocedure('public.conversation_retained_after()') THEN $2 ELSE $3 END)
 FROM pg_proc p WHERE p.oid IN(to_regprocedure('public.conversation_retained_after()'),to_regprocedure('public.advance_conversation_read_floor()')))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.settings'::regclass AND tgname='conversation_read_floor'
 AND tgfoid=to_regprocedure('public.advance_conversation_read_floor()') AND NOT tgisinternal AND tgenabled='O'
 AND tgtype=17 AND NOT tgdeferrable AND tgqual IS NULL AND tgnargs=0
 AND ARRAY(SELECT unnest(tgattr))=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='public.settings'::regclass AND attname='retention_days')]::smallint[])`,
		role, digest(retained[1]), digest(advance[1]), policy).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}
