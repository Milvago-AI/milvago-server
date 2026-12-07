package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_read_eligibility.sql
var conversationReadEligibilitySQL string

func initializeConversationReadEligibility(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	// The legacy API also needs visibility bounds when no projector is installed.
	if projectorRole != "" {
		var present bool
		if err := tx.QueryRow(ctx, `SELECT to_regrole($1) IS NOT NULL`, projectorRole).Scan(&present); err != nil {
			return err
		}
		if !present {
			projectorRole = ""
		}
	}
	if err := initializeBoundedReadMigration(ctx, tx, conversationReadEligibilitySQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if role == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.conversation_read_bounds(uuid),public.conversation_retained_after(),public.advance_conversation_read_floor() FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.conversation_read_floors FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.conversation_eligible_metadata FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT SELECT ON public.conversation_eligible_metadata TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.conversation_retained_after() TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT c.relowner=current_user::regrole AND c.relkind='v'
 AND c.reloptions @> ARRAY['security_invoker=true','security_barrier=true'] AND cardinality(c.reloptions)=2
 AND NOT coalesce(has_table_privilege(to_regrole(nullif($2,'')),c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES'),false)
 AND NOT coalesce(has_any_column_privilege(to_regrole(nullif($2,'')),c.oid,'SELECT,INSERT,UPDATE,REFERENCES'),false)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
 WHERE a.grantee<>c.relowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='SELECT' AND NOT a.is_grantable))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) p WHERE a.attrelid=c.oid
 AND p.grantee<>c.relowner AND NOT(p.grantee=$1::regrole AND p.privilege_type='SELECT' AND NOT p.is_grantable))
 FROM pg_class c WHERE c.oid='public.conversation_eligible_metadata'::regclass)
 AND (SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT coalesce(has_function_privilege(to_regrole(nullif($2,'')),p.oid,'EXECUTE'),false)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.conversation_read_bounds(uuid)'::regprocedure)`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("conversation eligibility has incompatible ownership, visibility or privileges")
	}
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=2 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=c.oid AND attname='organization_id' AND atttypid='uuid'::regtype AND attnotnull AND NOT atthasdef)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=c.oid AND attname='retained_after' AND atttypid='timestamptz'::regtype AND attnotnull AND NOT atthasdef)
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='conversation_read_floors')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) p WHERE a.attrelid=c.oid AND p.grantee<>c.relowner)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
 AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=1 AND i.indnatts=1
 AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.oid AND attname='organization_id')]::smallint[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.organizations'::regclass
 AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
 AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.oid AND attname='organization_id')]::smallint[]
 AND k.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=k.confrelid AND attname='id')]::smallint[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='c' AND k.convalidated AND pg_get_expr(k.conbin,k.conrelid)='isfinite(retained_after)')
 FROM pg_class c WHERE c.oid='public.conversation_read_floors'::regclass)
 AND (SELECT count(*)=2 AND bool_and(p.proowner=current_user::regrole AND p.prosecdef AND NOT p.proisstrict AND p.proparallel='u'
 AND NOT p.proretset AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND p.prorettype=CASE WHEN p.oid='public.conversation_retained_after()'::regprocedure THEN 'timestamptz'::regtype ELSE 'trigger'::regtype END
 AND p.provolatile=CASE WHEN p.oid='public.conversation_retained_after()'::regprocedure THEN 's'::"char" ELSE 'v'::"char" END
 AND NOT coalesce(has_function_privilege(to_regrole(nullif($2,'')),p.oid,'EXECUTE'),false)
 AND has_function_privilege($1,p.oid,'EXECUTE')=(p.oid='public.conversation_retained_after()'::regprocedure)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT(p.oid='public.conversation_retained_after()'::regprocedure AND a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 FROM pg_proc p WHERE p.oid IN ('public.conversation_retained_after()'::regprocedure,'public.advance_conversation_read_floor()'::regprocedure))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.settings'::regclass AND tgname='conversation_read_floor'
 AND tgfoid='public.advance_conversation_read_floor()'::regprocedure AND NOT tgisinternal AND tgenabled='O'
 AND tgtype=17 AND NOT tgdeferrable AND tgqual IS NULL AND tgnargs=0
 AND ARRAY(SELECT unnest(tgattr))=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='public.settings'::regclass AND attname='retention_days')]::smallint[])`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("conversation retention floor has incompatible storage, trigger or privileges")
	}
	return nil
}
