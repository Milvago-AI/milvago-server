package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_order.sql
var conversationGlobalOrderSQL string

func initializeConversationGlobalOrder(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalRowsCatalog(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalOrderSQL); err != nil {
			return err
		}
		const signature = "public.conversation_global_neighbor(uuid,uuid,text,text,text,timestamptz,text,integer)"
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($3)`, runtimeRole, projectorRole, signature).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("global conversation order has incompatible ownership or privileges")
		}
		return nil
	})
}
