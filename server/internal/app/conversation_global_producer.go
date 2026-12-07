package app

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

func initializeConversationGlobalProducer(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	// Retained grace facts can still change through bounded maintenance. Only
	// shadow's global view extends this age guard; all other families keep it.
	_, source, found := strings.Cut(readmodelOutboxSQL, "CREATE OR REPLACE FUNCTION public.queue_readmodel_change()")
	source, _, ended := strings.Cut(source, "CREATE OR REPLACE FUNCTION public.forget_device_readmodel_work()")
	const guard = "IF bucket+interval '1 hour'<=statement_timestamp()-1095*interval '24 hours' THEN CONTINUE; END IF;"
	const parentGuard = "IF scoped AND NOT EXISTS(SELECT 1 FROM public.devices d WHERE d.organization_id=tenant AND d.id=device) THEN CONTINUE; END IF;"
	if !found || !ended || strings.Count(source, guard) != 1 || strings.Count(source, parentGuard) != 1 {
		return errors.New("global conversation producer source contract changed")
	}
	source = "CREATE OR REPLACE FUNCTION public.queue_readmodel_change()" + strings.Replace(source, guard, "IF family<>'shadow' AND bucket+interval '1 hour'<=statement_timestamp()-1095*interval '24 hours' THEN CONTINUE; END IF;", 1)
	// Source DML already holds a root RowExclusiveLock when a row trigger runs.
	// Never wait for the organization scope here: a retiring owner may hold it
	// while waiting for that root. A fresh producer must abort and retry instead.
	// An already coordinated producer may finish after an intent is committed.
	source = strings.Replace(source, parentGuard, parentGuard+`
  IF family='shadow' THEN
   IF EXISTS(SELECT 1 FROM public.conversation_global_retirement_intent i WHERE i.organization_id=tenant AND i.lease_until>clock_timestamp()) THEN
    IF NOT public.conversation_global_locks_held(tenant,ARRAY[]::uuid[]) THEN
     RAISE EXCEPTION USING ERRCODE='55P03',CONSTRAINT='milvago_conversation_retirement',MESSAGE='conversation source retirement is pending';
    END IF;
   ELSIF NOT public.try_conversation_global_scope(tenant,false) THEN
    RAISE EXCEPTION USING ERRCODE='55P03',CONSTRAINT='milvago_conversation_retirement',MESSAGE='conversation source retirement is pending';
   END IF;
  END IF;`, 1)
	if err := initializeBoundedReadMigration(ctx, tx, source); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.queue_readmodel_change() FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND NOT p.proisstrict AND p.provolatile='v' AND p.proparallel='u' AND p.prorettype='trigger'::regtype
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE
 FROM pg_proc p WHERE p.oid='public.queue_readmodel_change()'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation producer has incompatible privileges")
	}
	return nil
}
