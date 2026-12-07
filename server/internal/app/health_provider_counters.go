package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed health_provider_counters.sql
var healthProviderCountersSQL string

func initializeHealthProviderCounters(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health provider principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, healthProviderCountersSQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.health_provider_counters(jsonb) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.provolatile='i' AND p.proparallel='s'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=128 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid='public.health_provider_counters(jsonb)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health provider counter parser has incompatible authority")
	}
	return nil
}
