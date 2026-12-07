package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_health_classify.sql
var readmodelHealthClassifySQL string

func initializeReadmodelHealthClassify(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health classification principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthClassifySQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.classify_health_provider_reports(uuid,jsonb),
 public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.proisstrict AND NOT p.proretset AND p.prorettype='bigint'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND cardinality(p.proconfig)=2
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.classify_health_provider_reports(uuid,jsonb)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health classification has incompatible function authority")
	}
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.provolatile='i' AND p.proparallel='s'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.procost=1
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health boundary arithmetic has incompatible function authority")
	}
	return nil
}
