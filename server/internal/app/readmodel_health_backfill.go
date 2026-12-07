package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_health_backfill.sql
var readmodelHealthBackfillSQL string

func initializeHealthProjectionBackfill(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthBackfillSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err := restrictConversationGlobalRelation(ctx, tx, "public.health_projection_backfills", roles); err != nil {
		return err
	}
	if err := validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name: "health_projection_backfills", columns: []string{"organization_id", "day", "device_id", "report_id", "received_at", "cursor_set", "complete", "updated_at"},
		keys: []string{"organization_id", "day"}, checks: []string{"isfinite(day)", "isfinite(received_at)", "isfinite(updated_at)", "NOT cursor_set OR (received_at>=day::timestamp AT TIME ZONE 'UTC' AND received_at<(day+1)::timestamp AT TIME ZONE 'UTC')"},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}, roles); err != nil {
		return err
	}
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.enqueue_health_projection_backfill(uuid,date,integer) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.enqueue_health_projection_backfill(uuid,date,integer) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
		return err
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.proisstrict AND p.proretset AND p.prorettype='record'::regtype AND p.prorows=1 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND cardinality(p.proconfig)=4
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off','TimeZone=UTC']
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid='public.enqueue_health_projection_backfill(uuid,date,integer)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("health backfill has incompatible function authority")
	}
	return nil
}

type healthBackfillPass struct {
	Reports           int
	Complete, Waiting bool
}

// A day is complete only after a final empty seek. New concurrent sources stay
// covered by the producer; this cursor itself makes no publication claim.
func enqueueHealthProjectionBackfill(ctx context.Context, pool *pgxpool.Pool, org string, day time.Time, maximum int) (pass healthBackfillPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || day.IsZero() || !day.Equal(day.UTC().Truncate(24*time.Hour)) || maximum < 1 || maximum > 32 {
		return pass, errors.New("invalid health backfill scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = healthBackfillPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthBackfillPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if errors.Is(err, pgx.ErrNoRows) {
		return pass, nil
	}
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	if err = requireReadmodelHealthProducer(ctx, tx); err != nil {
		return pass, err
	}
	if err = tx.QueryRow(ctx, `SELECT reports,complete FROM public.enqueue_health_projection_backfill($1,$2,$3)`, org, day, maximum).Scan(&pass.Reports, &pass.Complete); err != nil {
		return pass, err
	}
	if pass.Reports < 0 || pass.Reports > maximum {
		return healthBackfillPass{}, errors.New("health backfill exceeded its report bound")
	}
	if err = tx.Commit(ctx); err != nil {
		return healthBackfillPass{}, err
	}
	return pass, nil
}
