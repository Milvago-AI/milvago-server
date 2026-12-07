package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed conversation_global_coverage.sql
var conversationGlobalCoverageSQL string

func initializeConversationGlobalCoverage(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalBackfill(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalCoverageSQL); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.certify_conversation_global_coverage(uuid) FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`; GRANT EXECUTE ON FUNCTION public.certify_conversation_global_coverage(uuid) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE'))) IS TRUE
 FROM pg_proc p WHERE p.oid='public.certify_conversation_global_coverage(uuid)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("global conversation coverage entry has incompatible privileges")
		}
		return nil
	})
}

func nextConversationGlobalBackfillDay(ctx context.Context, pool *pgxpool.Pool, org string) (time.Time, error) {
	var day time.Time
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return day, err
	}
	defer rollbackReadmodelWork(tx)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, org).Scan(&held); err != nil {
		return day, err
	}
	if !held {
		return day, pgx.ErrNoRows
	}
	err = tx.QueryRow(ctx, `SELECT d.day FROM public.conversation_global_source_bounds($1) b
 CROSS JOIN LATERAL generate_series(b.covered_from,b.covered_to-interval '24 hours',interval '24 hours') d(day)
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills c WHERE c.organization_id=$1 AND c.model='conversation_global_v3'
 AND c.day=(d.day AT TIME ZONE 'UTC')::date AND c.completed AND c.enumeration='device_hours_routes_v1')
 OR NOT EXISTS(SELECT 1 FROM public.readmodel_backfills p WHERE p.organization_id=$1 AND p.model='presence_v2'
 AND p.day=(d.day AT TIME ZONE 'UTC')::date AND p.completed AND p.enumeration='device_hours_v1')
 ORDER BY d.day DESC LIMIT 1`, org).Scan(&day)
	return day, err
}

func certifyConversationGlobalCoverage(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	var held bool
	if err = tx.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, org).Scan(&held); err != nil {
		return false, err
	}
	if !held {
		return false, nil
	}
	var ready bool
	if err = tx.QueryRow(ctx, `SELECT public.certify_conversation_global_coverage($1)`, org).Scan(&ready); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return ready, nil
}
