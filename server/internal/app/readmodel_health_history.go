package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_health_history.sql
var readmodelHealthHistorySQL string

func initializeReadmodelHealthHistory(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid historical health principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthHistorySQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.read_health_provider_history(uuid,timestamptz,timestamptz) TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='s' AND p.proparallel='u'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=4096 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND cardinality(p.proconfig)=3
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC','jit=off']
 AND has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid='public.read_health_provider_history(uuid,timestamptz,timestamptz)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("historical health reader has incompatible authority")
	}
	return nil
}
