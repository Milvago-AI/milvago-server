package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var healthStorageTables = [...]string{"detector_health", "detector_candidate_observations"}

func initializeHealthStorageGroup(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('detector_health'),('detector_candidate_observations') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_health_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT (SELECT count(*)=2 FROM milvago_storage.temporal_backfills WHERE relation IN ('detector_health','detector_candidate_observations') AND complete)
 AND (SELECT count(*)=2 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE
 (i.inhparent=to_regclass('public.detector_health') AND c.relname='detector_health_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD'))
 OR (i.inhparent=to_regclass('public.detector_candidate_observations') AND c.relname='detector_candidate_observations_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD')))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_health_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_health_storage_ready() TO `+role); err != nil {
		return err
	}
	partitioned, err := healthGroupPartitioned(ctx, tx)
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	for _, table := range healthStorageTables {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err = tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM PUBLIC,`+role+`; CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON `+qualified+` FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	return nil
}

func healthGroupPartitioned(ctx context.Context, tx pgx.Tx) (bool, error) {
	health, err := storageRelationPartitioned(ctx, tx, healthStorageTables[0])
	if err != nil {
		return false, err
	}
	projection, err := storageRelationPartitioned(ctx, tx, healthStorageTables[1])
	if err != nil {
		return false, err
	}
	if health != projection {
		return false, errors.New("health storage has an inconsistent cutover")
	}
	return health, nil
}

func resumeHealthStorageGroup(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid health partition horizon")
	}
	// New reports are routed by server reception time, not their observation
	// window. The copy below prepares older days when retained rows need them;
	// a long retention policy does not require years of empty partitions.
	pastDays = 1
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	for _, table := range healthStorageTables {
		if err := prepareFactStorageCopy(ctx, pool, table, role); err != nil {
			return err
		}
		for offset := -pastDays; offset <= 7; offset++ {
			if err := prepareFactStorageDay(ctx, pool, table, day.AddDate(0, 0, offset)); err != nil {
				return err
			}
		}
		for {
			done, err := factStorageCopyBatch(ctx, pool, table, 500)
			if err != nil {
				return err
			}
			if done {
				break
			}
		}
		if err := analyzeCopiedStorageRelation(ctx, pool, table); err != nil {
			return err
		}
	}
	return cutoverHealthStorageGroup(ctx, pool, role)
}

func cutoverHealthStorageGroup(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := healthGroupPartitioned(ctx, tx)
	if err != nil {
		return err
	}
	if !partitioned {
		var complete, safeLegacy bool
		if err = tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(copy_complete) FROM milvago_storage.temporal_backfills WHERE relation IN ('detector_health','detector_candidate_observations')`).Scan(&complete); err != nil {
			return err
		}
		if !complete {
			return errors.New("health storage copy is incomplete")
		}
		if err = tx.QueryRow(ctx, `SELECT nspowner=current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy'`).Scan(&safeLegacy); err != nil || !safeLegacy {
			return errors.New("legacy storage schema must belong to the migration principal")
		}
		for _, table := range healthStorageTables {
			if err = validateFactStorageParent(ctx, tx, "milvago_storage", table); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role+`; LOCK TABLE public.detector_health,public.detector_candidate_observations IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var unsupported bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f'
 AND confrelid IN ('public.detector_health'::regclass,'public.detector_candidate_observations'::regclass)
 AND conrelid<>'public.detector_candidate_observations'::regclass)`).Scan(&unsupported); err != nil {
			return err
		}
		if unsupported {
			return errors.New("health storage has an unsupported incoming reference")
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.detector_candidate_observations SET SCHEMA milvago_legacy;
ALTER TABLE public.detector_health SET SCHEMA milvago_legacy;
ALTER TABLE milvago_storage.detector_health SET SCHEMA public;
ALTER TABLE milvago_storage.detector_candidate_observations SET SCHEMA public;
DROP TABLE milvago_legacy.detector_candidate_observations;
DROP TABLE milvago_legacy.detector_health;
CREATE TRIGGER detector_health_window_times BEFORE INSERT OR UPDATE ON public.detector_health FOR EACH ROW EXECUTE FUNCTION public.detector_health_window_times();
CREATE TRIGGER business_fact_expiry BEFORE INSERT ON public.detector_health FOR EACH ROW EXECUTE FUNCTION public.business_fact_expiry('received_at');
CREATE TRIGGER register_retained_ingest BEFORE INSERT OR UPDATE ON public.detector_health FOR EACH ROW EXECUTE FUNCTION public.register_retained_ingest('health');`); err != nil {
			return err
		}
		if err = initializeInventoryProjection(ctx, tx, role); err != nil {
			return err
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		for _, table := range healthStorageTables {
			overflow := pgx.Identifier{"milvago_storage", table + "_overflow"}.Sanitize()
			if _, err = tx.Exec(ctx, `CREATE TABLE `+overflow+` PARTITION OF public.`+pgx.Identifier{table}.Sanitize()+` DEFAULT;
ALTER TABLE `+overflow+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+overflow+` FORCE ROW LEVEL SECURITY;
REVOKE ALL ON `+overflow+` FROM PUBLIC,`+role+`;
CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON `+overflow+` FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
				return err
			}
		}
	}
	for _, table := range healthStorageTables {
		if err = validateFactStorageParent(ctx, tx, "public", table); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.detector_health TO `+role+`; GRANT SELECT ON public.detector_candidate_observations TO `+role+`;
UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation IN ('detector_health','detector_candidate_observations')`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
