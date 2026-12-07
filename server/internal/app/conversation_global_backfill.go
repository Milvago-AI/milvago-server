package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed conversation_global_backfill.sql
var conversationGlobalBackfillSQL string

func initializeConversationGlobalBackfill(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalWorker(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalBackfillSQL); err != nil {
			return err
		}
		for _, signature := range []string{"conversation_global_source_floor(uuid)", "conversation_global_source_bounds(uuid)"} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`; GRANT EXECUTE ON FUNCTION public.`+signature+` TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
				return err
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.prorows=CASE WHEN p.proretset THEN 1 ELSE 0 END
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE'))) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($3)`, runtimeRole, projectorRole, "public."+signature).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation source calendar has incompatible ownership, privileges or cardinality")
			}
		}
		return nil
	})
}

func conversationGlobalBackfillBatch(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time, limit int) (readmodelBackfillPass, error) {
	return shadowBackfillBatch(ctx, pool, org, day, limit, "conversation_global_v3")
}
