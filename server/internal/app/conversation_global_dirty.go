package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_dirty.sql
var conversationGlobalDirtySQL string

func initializeConversationGlobalDirtyDays(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalCoverage(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalDirtySQL); err != nil {
			return err
		}
		// A missing or incomplete upgrade must fail before consumers can use this
		// reader. Its initializer never builds an index over live queue partitions.
		index := conversationGlobalIndex{"readmodel_work_conversation_device", []string{"organization_id", "device_id", "bucket_start"}, nil, `family='shadow' AND device_scoped AND (dirty_models&2)=2`}
		if err := validateConversationGlobalIndexContract(ctx, tx, "readmodel_work", index); err != nil {
			return err
		}
		for _, signature := range []string{"public.conversation_global_dirty_days(uuid,uuid)", "public.conversation_global_dirty_hours(uuid,uuid)"} {
			for _, role := range []string{runtimeRole, projectorRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND NOT p.proretset AND p.prorettype='timestamptz[]'::regtype AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($3)`, runtimeRole, projectorRole, signature).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation dirty reader has incompatible ownership or privileges")
			}
		}
		return nil
	})
}
