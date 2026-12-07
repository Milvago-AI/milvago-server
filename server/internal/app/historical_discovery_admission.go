package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Only the published native relation may receive a provenance column. Legacy
// conversion copies complete rows between two schemas; never alter one side.
const historicalDiscoveryNativeSQL = `SELECT
 EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='discovery_events' AND complete AND copy_complete)
 AND to_regclass('milvago_storage.discovery_events') IS NULL
 AND EXISTS(SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('public.discovery_events')
 AND c.relkind='p' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND pg_get_partkeydef(c.oid)='RANGE (occurred_at)'
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p' AND k.convalidated
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','id','occurred_at'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.confrelid='public.devices'::regclass
 AND k.contype='f' AND k.conparentid=0 AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','id']))`

const historicalDiscoveryAdmissionBody = `BEGIN
 IF TG_OP='INSERT' THEN
  NEW.admitted_xid:=pg_current_xact_id();
 ELSIF (NEW.organization_id,NEW.id,NEW.device_id,NEW.scope,NEW.entity_id,NEW.kind,NEW.application_id,NEW.occurred_at,NEW.admitted_xid)
 IS DISTINCT FROM (OLD.organization_id,OLD.id,OLD.device_id,OLD.scope,OLD.entity_id,OLD.kind,OLD.application_id,OLD.occurred_at,OLD.admitted_xid) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='discovery event admission is immutable';
 END IF;
 RETURN NEW;
END`

const historicalDiscoveryAdmissionEvidenceSQL = `SELECT
 EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_discovery_event_admission()')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.discovery_events'::regclass)
 AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=1 AND p.proconfig @> ARRAY['search_path=pg_catalog']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner))
 AND (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='register_discovery_event_admission')
 AND NOT has_table_privilege($1,'public.discovery_events','TRIGGER,TRUNCATE')
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.discovery_events'::regclass AND t.tgname='register_discovery_event_admission' AND t.tgparentid=0)
 AND NOT EXISTS(
  SELECT 1 FROM pg_partition_tree('public.discovery_events'::regclass) tree
  JOIN pg_class c ON c.oid=tree.relid
  WHERE NOT(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
   AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.discovery_events'::regclass)
   AND ((tree.level=0 AND c.relkind='p') OR (tree.level=1 AND tree.isleaf AND c.relkind='r'
    AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRIGGER,TRUNCATE')
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
    AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner))))
  OR NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='admitted_xid'
   AND a.attnum>0 AND NOT a.attisdropped AND a.atttypid='xid8'::regtype AND a.attnotnull
   AND NOT a.atthasdef AND a.attgenerated='' AND a.attidentity='' AND (NOT a.atthasmissing OR a.attmissingval::text='{3}'))
  OR NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND t.tgname='register_discovery_event_admission'
   AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0
   AND t.tgqual IS NULL AND NOT t.tgdeferrable
   AND t.tgfoid=to_regprocedure('public.register_discovery_event_admission()')))`

func requireHistoricalDiscoveryNative(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, historicalDiscoveryNativeSQL).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalDiscoveryAdmissionDigest() string {
	digest := sha256.Sum256([]byte(strings.ReplaceAll(historicalDiscoveryAdmissionBody, "\r\n", "\n")))
	return hex.EncodeToString(digest[:])
}

func requireHistoricalDiscoveryAdmission(ctx context.Context, tx pgx.Tx, role string) error {
	if err := requireHistoricalDiscoveryNative(ctx, tx); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, historicalDiscoveryAdmissionEvidenceSQL, role, historicalDiscoveryAdmissionDigest()).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return errHistoricalArtifactEvidence
	}
	return nil
}

// Explicit owner stage, shared with the calendar and legacy cutover lock. The
// constant legacy value is read from PostgreSQL's missing-value metadata; the
// default is removed in the same transaction so new writes need the trigger.
func initializeHistoricalDiscoveryAdmission(ctx context.Context, pool *pgxpool.Pool, role string) error {
	if pool == nil {
		return errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	if err = requireHistoricalDiscoveryNative(ctx, tx); err != nil {
		return err
	}
	var owner bool
	if err = tx.QueryRow(ctx, `SELECT relowner=current_user::regrole FROM pg_class WHERE oid='public.discovery_events'::regclass`).Scan(&owner); err != nil || !owner {
		return errHistoricalArtifactEvidence
	}
	var existing bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.discovery_events'::regclass AND attname='admitted_xid' AND NOT attisdropped)
 OR EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname='register_discovery_event_admission')
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.discovery_events'::regclass AND tgname='register_discovery_event_admission')`).Scan(&existing); err != nil {
		return err
	}
	if !existing {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.discovery_events ADD COLUMN admitted_xid xid8 NOT NULL DEFAULT '3'::xid8;
 ALTER TABLE public.discovery_events ALTER COLUMN admitted_xid DROP DEFAULT;
 CREATE FUNCTION public.register_discovery_event_admission() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY INVOKER PARALLEL UNSAFE SET search_path=pg_catalog
 AS $admission$`+historicalDiscoveryAdmissionBody+`$admission$;
 REVOKE ALL ON FUNCTION public.register_discovery_event_admission() FROM PUBLIC;
 CREATE TRIGGER register_discovery_event_admission BEFORE INSERT OR UPDATE ON public.discovery_events
 FOR EACH ROW EXECUTE FUNCTION public.register_discovery_event_admission()`); err != nil {
			return err
		}
	}
	if err = requireHistoricalDiscoveryAdmission(ctx, tx, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
