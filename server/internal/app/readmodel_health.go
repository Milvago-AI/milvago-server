package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_health.sql
var readmodelHealthSQL string

// Publication is explicit until historical backfill, expiry and retirement are
// qualified. The compatibility source projection stays installed during adoption.
func initializeReadmodelHealth(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	ready, err := identityBindingProtocolAvailable(ctx, tx)
	if err != nil {
		return err
	}
	if !ready || runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("health projection requires its independent current protocol")
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT NOT(rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND rolconnlimit BETWEEN 2 AND 4 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 AND NOT pg_has_role(oid,(SELECT relowner FROM pg_class WHERE oid='public.detector_health'::regclass),'MEMBER')
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.oid IN('public.detector_health'::regclass,'public.detector_candidate_observations'::regclass)
 AND (has_table_privilege(pg_roles.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
 OR has_any_column_privilege(pg_roles.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
 FROM pg_roles WHERE rolname=$1`, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection requires its restricted independent principal")
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(c.relkind='p' AND c.relpersistence='p'
 AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
 AND pg_get_partkeydef(c.oid)='RANGE (received_at)') FROM pg_class c
 WHERE c.oid IN('public.detector_health'::regclass,'public.detector_candidate_observations'::regclass)`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection sources require their native protected storage")
	}
	// The shared outbox is already installed by the foundation. Reinstalling it
	// here would overwrite the active global shadow producer during adoption.
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_work') IS NOT NULL
 AND to_regprocedure('public.queue_readmodel_change()') IS NOT NULL`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection requires its current outbox foundation")
	}
	if err = initializeBoundedReadMigration(ctx, tx, readmodelHealthSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err = restrictConversationGlobalRelation(ctx, tx, "public.health_projection_work", roles); err != nil {
		return err
	}
	if err = validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name: "health_projection_work", columns: []string{"organization_id", "device_id", "report_id", "received_at", "bucket_start", "queued_at"},
		keys:    []string{"organization_id", "device_id", "report_id", "received_at"},
		checks:  []string{`isfinite(received_at)`, `isfinite(queued_at)`, `bucket_start=date_trunc('hour',received_at,'UTC')`},
		foreign: []conversationGlobalForeignKey{{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}},
	}, roles); err != nil {
		return err
	}
	if err = validateConversationGlobalIndexContract(ctx, tx, "health_projection_work", conversationGlobalIndex{
		"health_projection_work_bucket", []string{"organization_id", "device_id", "bucket_start", "received_at", "report_id"}, nil, "",
	}); err != nil {
		return err
	}
	if err = validateConversationGlobalIndexContract(ctx, tx, "health_projection_work", conversationGlobalIndex{
		"health_projection_work_retirement", []string{"organization_id", "bucket_start", "device_id", "received_at", "report_id"}, nil, "",
	}); err != nil {
		return err
	}
	for _, signature := range []string{"queue_health_projection_hour()", "queue_health_projection_report()", "publish_health_projection_reports(uuid,uuid,timestamptz,integer)"} {
		for _, role := range roles {
			if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.publish_health_projection_reports(uuid,uuid,timestamptz,integer) TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
		return err
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)=3 AND bool_and(p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off']
 AND p.proisstrict=(p.pronargs=4) AND p.proretset=(p.pronargs=4)
 AND p.prorettype=CASE WHEN p.pronargs=4 THEN 'record'::regtype ELSE 'trigger'::regtype END
 AND cardinality(p.proconfig)=CASE WHEN p.pronargs=4 THEN 4 ELSE 3 END
 AND (p.pronargs<>4 OR (p.prorows=1 AND p.proconfig @> ARRAY['TimeZone=UTC']))
 AND NOT has_function_privilege($1,p.oid,'EXECUTE')
 AND has_function_privilege($2,p.oid,'EXECUTE')=(p.pronargs=4)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(p.pronargs=4 AND a.grantee=$2::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 FROM pg_proc p WHERE p.oid IN('public.queue_health_projection_hour()'::regprocedure,'public.queue_health_projection_report()'::regprocedure,
 'public.publish_health_projection_reports(uuid,uuid,timestamptz,integer)'::regprocedure)`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection has incompatible function authority")
	}
	if err = requireReadmodelHealthProducer(ctx, tx); err != nil {
		return err
	}
	if err = initializeHealthProjectionBackfill(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err = initializeHealthProviderCounters(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err = initializeHealthProviderObservations(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err = initializeReadmodelHealthPolicy(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	return initializeHealthProjectionBatch(ctx, tx, runtimeRole, projectorRole)
}

func requireReadmodelHealthProducer(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_hour_fence'
 AND tgfoid='public.queue_health_projection_hour()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=31
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='health_projection_report_queue'
 AND tgfoid='public.queue_health_projection_report()'::regprocedure AND NOT tgisinternal AND tgenabled='O' AND tgtype=29
 AND NOT tgdeferrable AND tgnargs=0 AND tgqual IS NULL AND cardinality(tgattr)=0)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.detector_health'::regclass AND tgname='queue_readmodel_change' AND NOT tgisinternal)`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("health projection producer order is unavailable")
	}
	return nil
}

type healthProjectionPass struct {
	Claimed, Complete, Deferred, Waiting bool
	Reports                              int
	Candidates                           int64
}

// A committed partial pass keeps the coalesced hour marker. Each report page,
// its real projection and any final acknowledgement share one transaction.
func processHealthProjectionBatch(ctx context.Context, pool *pgxpool.Pool, org string, maximum int) (pass healthProjectionPass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) || maximum < 1 || maximum > 32 {
		return pass, errors.New("invalid health projection scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil && !pass.Deferred {
			pass = healthProjectionPass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthProjectionPass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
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
	claims, err := claimReadmodelBatchFamily(ctx, tx, org, 1, 0, false, "health")
	if err != nil || len(claims) == 0 {
		return pass, err
	}
	bucket := claims[0].Bucket
	if _, err = tx.Exec(ctx, `SAVEPOINT health_publish`); err != nil {
		return pass, err
	}
	err = tx.QueryRow(ctx, `SELECT reports,candidates,complete FROM public.publish_health_projection_reports($1,$2,$3,$4)`, org, bucket.DeviceID, bucket.Start, maximum).Scan(&pass.Reports, &pass.Candidates, &pass.Complete)
	if err != nil {
		if _, recoveryErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT health_publish; RELEASE SAVEPOINT health_publish`); recoveryErr != nil {
			return pass, errors.Join(err, recoveryErr)
		}
		if _, recoveryErr := tx.Exec(ctx, `UPDATE public.readmodel_work SET available_at=clock_timestamp()+make_interval(secs=>least(60,1<<least(attempts,6))),attempts=least(16,attempts+1)
 WHERE organization_id=$1 AND device_id=$2 AND device_scoped AND family='health' AND bucket_start=$3`, org, bucket.DeviceID, bucket.Start); recoveryErr != nil {
			return pass, errors.Join(err, recoveryErr)
		}
		if recoveryErr := tx.Commit(ctx); recoveryErr != nil {
			return pass, errors.Join(err, recoveryErr)
		}
		return healthProjectionPass{Claimed: true, Deferred: true}, err
	}
	if pass.Reports < 0 || pass.Reports > maximum || pass.Candidates < 0 || pass.Candidates > int64(maximum*128) {
		return healthProjectionPass{}, errors.New("health projection exceeded its report bound")
	}
	pass.Claimed = true
	if err = tx.Commit(ctx); err != nil {
		return healthProjectionPass{}, err
	}
	return pass, nil
}
