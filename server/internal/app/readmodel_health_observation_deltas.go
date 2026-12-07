package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_health_observation_deltas.sql
var readmodelHealthObservationDeltasSQL string

func requireHealthProviderObservationWriters(ctx context.Context, tx pgx.Tx, org string) (bool, error) {
	if err := prepareHealthProviderPublication(ctx, tx, org); err != nil {
		return false, err
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT to_regprocedure('public.require_health_provider_observation_writers()') IS NOT NULL`).Scan(&active); err != nil {
		return false, err
	}
	if active {
		_, err := tx.Exec(ctx, `SELECT public.require_health_provider_observation_writers()`)
		return true, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE public.health_provider_observations IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, err
	}
	var unsafe bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND (confrelid='public.health_provider_observations'::regclass
 OR confrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)))
 OR EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND (tgrelid='public.health_provider_observations'::regclass
 OR tgrelid IN(SELECT inhrelid FROM pg_inherits WHERE inhparent='public.health_provider_observations'::regclass)))`).Scan(&unsafe); err != nil {
		return false, err
	}
	if unsafe {
		return false, errors.New("health observations have unsupported dependent artifacts")
	}
	return false, nil
}

// Every caller takes the cache lease before claiming source hours or derived
// rows. Partial installation must never acknowledge work through the old path.
func prepareHealthProviderPublication(ctx context.Context, tx pgx.Tx, org string) error {
	var installed int
	if err := tx.QueryRow(ctx, `SELECT
 (to_regclass('public.health_provider_epochs') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_device_totals') IS NOT NULL)::integer+
 (to_regclass('public.health_provider_totals') IS NOT NULL)::integer+
 (to_regprocedure('public.prepare_health_provider_epoch(uuid,integer)') IS NOT NULL)::integer+
 (to_regprocedure('public.classify_health_provider_reports(uuid,jsonb)') IS NOT NULL)::integer+
 (to_regprocedure('public.require_health_provider_observation_writers()') IS NOT NULL)::integer+
 (to_regprocedure('public.project_health_provider_observations()') IS NOT NULL)::integer+
 (to_regprocedure('public.health_provider_state(timestamptz,timestamptz,timestamptz,timestamptz,timestamptz,integer,integer,timestamptz)') IS NOT NULL)::integer`).Scan(&installed); err != nil {
		return err
	}
	if installed == 0 {
		return nil
	}
	if installed != 8 {
		return errors.New("health provider publication protocol is incomplete")
	}
	policy, err := readReadmodelHealthPolicy(ctx, tx, org)
	if err != nil {
		return err
	}
	var generation int64
	if err = tx.QueryRow(ctx, `SELECT generation FROM public.prepare_health_provider_epoch($1,$2)`, org, policy.Hours).Scan(&generation); err != nil {
		return err
	}
	if generation < 1 {
		return errors.New("health provider publication generation unavailable")
	}
	return nil
}

func initializeReadmodelHealthObservationDeltas(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health observation delta principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthObservationDeltasSQL); err != nil {
		return err
	}
	for _, signature := range []string{"require_health_provider_observation_writers()", "project_health_provider_observations()"} {
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(p.proowner=current_user::regrole AND p.proparallel='u'
 AND p.prosecdef=(p.prorettype='trigger'::regtype) AND NOT p.proisstrict AND NOT p.proretset
 AND p.provolatile='v' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_proc p WHERE p.oid=ANY(ARRAY['public.require_health_provider_observation_writers()'::regprocedure,
 'public.project_health_provider_observations()'::regprocedure])`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health observation delta functions have incompatible authority")
	}
	_, err := tx.Exec(ctx, `SELECT public.require_health_provider_observation_writers()`)
	return err
}
