package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_health_epoch.sql
var readmodelHealthEpochSQL string

// Explicit while aggregate publication, transition repair and coverage are being
// implemented. An epoch starts building and is never itself a readiness proof.
func initializeReadmodelHealthEpoch(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid health epoch principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthEpochSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err := restrictConversationGlobalRelation(ctx, tx, "public.health_provider_epochs", roles); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name:    "health_provider_epochs",
		columns: []string{"organization_id", "generation", "window_hours", "data_days", "business_floor", "phase", "barrier_at", "updated_at"},
		keys:    []string{"organization_id"},
		checks: []string{`generation>0`, `window_hours BETWEEN 1 AND 168`, `data_days BETWEEN 1 AND 1095`, `isfinite(business_floor)`,
			`phase IN ('building','ready')`, `isfinite(barrier_at)`, `isfinite(updated_at)`, `business_floor IS NULL OR business_floor<=updated_at`},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}, roles); err != nil {
		return err
	}
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.prepare_health_provider_epoch(uuid,integer) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.prepare_health_provider_epoch(uuid,integer) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND cardinality(p.proconfig)=2
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid='public.prepare_health_provider_epoch(uuid,integer)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health epoch has incompatible function authority")
	}
	return nil
}

type healthProviderEpochPass struct {
	Generation       int64
	Changed, Waiting bool
}

func prepareHealthProviderEpoch(ctx context.Context, pool *pgxpool.Pool, org string) (pass healthProviderEpochPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) {
		return pass, errors.New("invalid health epoch organization")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = healthProviderEpochPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthProviderEpochPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	policy, err := readReadmodelHealthPolicy(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if err = tx.QueryRow(ctx, `SELECT generation,changed FROM public.prepare_health_provider_epoch($1,$2)`, org, policy.Hours).Scan(&pass.Generation, &pass.Changed); err != nil {
		return pass, err
	}
	if pass.Generation < 1 {
		return pass, errors.New("invalid health epoch generation")
	}
	if err = tx.Commit(ctx); err != nil {
		return pass, err
	}
	return pass, nil
}
