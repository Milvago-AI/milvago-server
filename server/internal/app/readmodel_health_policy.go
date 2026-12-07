package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_health_policy.sql
var readmodelHealthPolicySQL string

func initializeReadmodelHealthPolicy(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health projection policy principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthPolicySQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.readmodel_health_privacy_level(uuid) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.readmodel_health_privacy_level(uuid) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='s' AND p.proparallel='u'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid='public.readmodel_health_privacy_level(uuid)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection policy has incompatible authority")
	}
	return nil
}

type readmodelHealthPolicy struct {
	Hours    int
	Revision int64
	LockedBy string
}

func readReadmodelHealthPolicy(ctx context.Context, tx pgx.Tx, org string) (readmodelHealthPolicy, error) {
	app := &App{}
	policy, err := app.readPrivacyWith(ctx, tx, org, func(ctx context.Context, tx pgx.Tx, tenant string) ([]byte, int64, error) {
		if _, err := tx.Exec(ctx, sqlSetOrganizationContext, tenant); err != nil {
			return nil, 0, err
		}
		var raw []byte
		var revision int64
		err := tx.QueryRow(ctx, `SELECT configuration,revision FROM public.readmodel_health_privacy_level($1)`, tenant).Scan(&raw, &revision)
		return raw, revision, err
	})
	if err == nil && (policy.Config.HealthWindowHours < 1 || policy.Config.HealthWindowHours > 168) {
		err = errors.New("invalid health projection observation window")
	}
	return readmodelHealthPolicy{policy.Config.HealthWindowHours, policy.Revision, policy.LockedBy}, err
}
