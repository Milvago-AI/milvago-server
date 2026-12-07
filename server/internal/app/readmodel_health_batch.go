package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_health_batch.sql
var readmodelHealthBatchSQL string

const maxHealthPublicationPage = 48

const healthProjectionBackoffSQL = `UPDATE public.readmodel_work w
 SET available_at=clock_timestamp()+make_interval(secs=>least(60,1<<least(w.attempts,6))),attempts=least(16,w.attempts+1)
 WHERE w.organization_id=$1 AND w.device_id=$2 AND w.device_scoped AND w.family='health' AND w.bucket_start=$3`

func initializeHealthProjectionBatch(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHealthBatchSQL); err != nil {
		return err
	}
	for _, role := range []string{runtimeRole, projectorRole} {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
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
 FROM pg_proc p WHERE p.oid='public.publish_health_projection_hours(uuid,uuid[],timestamptz[],integer)'::regprocedure`, runtimeRole, projectorRole).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("health batch has incompatible function authority")
	}
	return nil
}

type healthProjectionBatchPass struct {
	Claimed, Completed, Reports int
	Candidates                  int64
	Deferred, Waiting           bool
}

// The report budget is shared by all claimed hours, rather than multiplied by
// the number of devices. Empty hours can be acknowledged in the same commit.
func processHealthProjectionMany(ctx context.Context, pool *pgxpool.Pool, org string, hours, maximum int) (pass healthProjectionBatchPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || hours < 1 || hours > maxHealthPublicationPage || maximum < 1 || maximum > maxHealthPublicationPage {
		return pass, errors.New("invalid health batch scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil && !pass.Deferred {
			pass = healthProjectionBatchPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthProjectionBatchPass{Waiting: true}, nil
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
	if err = prepareHealthProviderPublication(ctx, tx, org); err != nil {
		return pass, err
	}
	claims, err := claimReadmodelBatchFamily(ctx, tx, org, hours, 0, false, "health")
	if err != nil || len(claims) == 0 {
		return pass, err
	}
	devices := make([]string, 0, len(claims))
	starts := make([]time.Time, 0, len(claims))
	for _, claim := range claims {
		devices = append(devices, claim.Bucket.DeviceID)
		starts = append(starts, claim.Bucket.Start)
	}
	if _, err = tx.Exec(ctx, `SAVEPOINT health_many_publish`); err != nil {
		return pass, err
	}
	err = tx.QueryRow(ctx, `SELECT reports,candidates,completed FROM public.publish_health_projection_hours($1,$2::uuid[],$3::timestamptz[],$4)`, org, devices, starts, maximum).Scan(&pass.Reports, &pass.Candidates, &pass.Completed)
	if err != nil {
		if _, recoveryErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_many_publish; RELEASE SAVEPOINT health_many_publish`); recoveryErr != nil {
			return pass, errors.Join(err, recoveryErr)
		}
		for _, claim := range claims {
			tag, recoveryErr := tx.Exec(ctx, healthProjectionBackoffSQL, org, claim.Bucket.DeviceID, claim.Bucket.Start)
			if recoveryErr != nil {
				return pass, errors.Join(err, recoveryErr)
			}
			if tag.RowsAffected() != 1 {
				return pass, errors.Join(err, errors.New("health retry lost its claimed hour"))
			}
		}
		if recoveryErr := tx.Commit(ctx); recoveryErr != nil {
			return pass, errors.Join(err, recoveryErr)
		}
		return healthProjectionBatchPass{Claimed: len(claims), Deferred: true}, err
	}
	if pass.Reports < 0 || pass.Reports > maximum || pass.Candidates < 0 || pass.Candidates > int64(maximum*128) || pass.Completed < 0 || pass.Completed > len(claims) {
		return healthProjectionBatchPass{}, errors.New("health batch exceeded its publication bound")
	}
	pass.Claimed = len(claims)
	if err = tx.Commit(ctx); err != nil {
		return healthProjectionBatchPass{}, err
	}
	return pass, nil
}
