package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_locks.sql
var conversationGlobalLocksSQL string

// Installation stays separate until the global publisher, retirement and
// coverage consumers can adopt the same coordination protocol together.
func initializeConversationGlobalLocksCatalog(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid global conversation principals")
	}
	var nativeConfigured bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)') IS NOT NULL
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_extension WHERE extname='milvago_lockcheck')`).Scan(&nativeConfigured); err != nil {
		return err
	}
	if nativeConfigured {
		if err := validatePostgresNativeSupport(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
	}
	if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalLocksSQL); err != nil {
		return err
	}
	if err := validateConversationGlobalRetirementIntent(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	signatures := []string{
		"conversation_global_locks_held(uuid,uuid[])",
		"try_conversation_global_scope(uuid,boolean)",
		"try_conversation_global_devices(uuid,uuid[],integer)",
		"lock_conversation_global_retirement(uuid)",
		"request_conversation_global_retirement(uuid,uuid)",
		"release_conversation_global_retirement(uuid,uuid)",
	}
	for _, signature := range signatures {
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		if signature == "conversation_global_locks_held(uuid,uuid[])" || signature == "try_conversation_global_scope(uuid,boolean)" || signature == "try_conversation_global_devices(uuid,uuid[],integer)" {
			if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+signature+` TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=6 AND bool_and((p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND has_function_privilege($3,p.oid,'EXECUTE')=(s.signature=ANY(ARRAY['conversation_global_locks_held(uuid,uuid[])','try_conversation_global_scope(uuid,boolean)','try_conversation_global_devices(uuid,uuid[],integer)']))
 AND (s.signature=ANY(ARRAY['conversation_global_locks_held(uuid,uuid[])','try_conversation_global_scope(uuid,boolean)','try_conversation_global_devices(uuid,uuid[],integer)']) OR NOT EXISTS(
 SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')) IS TRUE)
 FROM unnest($1::text[]) s(signature) JOIN pg_proc p ON p.oid=to_regprocedure('public.'||s.signature)`, signatures, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation coordinators have incompatible ownership or privileges")
	}
	return nil
}

func validateConversationGlobalRetirementIntent(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	const table = "public.conversation_global_retirement_intent"
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+table+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT SELECT ON `+table+` TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT (c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT array_agg(a.attname::text||'/'||a.atttypid::regtype::text||'/'||a.attnotnull::text ORDER BY a.attnum)=ARRAY['organization_id/uuid/true','lease_token/uuid/true','lease_until/timestamp with time zone/true']
 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
 AND NOT EXISTS(SELECT 1 FROM pg_attrdef d WHERE d.adrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='p' AND NOT k.condeferrable AND k.convalidated
 AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.oid AND attname='organization_id')]::smallint[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND NOT k.condeferrable AND k.convalidated AND k.confrelid='public.organizations'::regclass AND k.confdeltype='c'
 AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.oid AND attname='organization_id')]::smallint[]
 AND k.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=k.confrelid AND attname='id')]::smallint[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='c' AND k.convalidated AND pg_get_constraintdef(k.oid)='CHECK (isfinite(lease_until))')
 AND (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid] AND polqual IS NOT NULL AND polwithcheck IS NOT NULL) FROM pg_policy WHERE polrelid=c.oid)
 AND NOT has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege($1,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 AND has_table_privilege($2,c.oid,'SELECT') AND NOT has_table_privilege($2,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege($2,c.oid,'INSERT,UPDATE,REFERENCES')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='SELECT'))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) p WHERE a.attrelid=c.oid AND a.attnum>0 AND p.grantee<>c.relowner)) IS TRUE
 FROM pg_class c WHERE c.oid='public.conversation_global_retirement_intent'::regclass`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation retirement intent has incompatible storage or privileges")
	}
	return nil
}

func initializeConversationGlobalLocks(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		return initializeConversationGlobalLocksCatalog(ctx, tx, runtimeRole, projectorRole)
	})
}
