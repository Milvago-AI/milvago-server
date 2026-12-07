package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeLegacyStorage(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('events') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_legacy_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='events' AND complete)
 AND EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass('public.events') AND c.relname='events_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD'))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_legacy_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_legacy_storage_ready() TO `+role); err != nil {
		return err
	}
	partitioned, err := storageRelationPartitioned(ctx, tx, "events")
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `REVOKE ALL ON public.events FROM PUBLIC,`+role+`; CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON public.events FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`)
	return err
}

func resumeLegacyStorage(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid legacy partition horizon")
	}
	if err := prepareFactStorageCopy(ctx, pool, "events", role); err != nil {
		return err
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	for offset := -pastDays; offset <= 7; offset++ {
		if err := prepareFactStorageDay(ctx, pool, "events", day.AddDate(0, 0, offset)); err != nil {
			return err
		}
	}
	for {
		done, err := factStorageCopyBatch(ctx, pool, "events", 500)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err := analyzeCopiedStorageRelation(ctx, pool, "events"); err != nil {
		return err
	}
	return cutoverLegacyStorage(ctx, pool, role)
}

func cutoverLegacyStorage(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, "events")
	if err != nil {
		return err
	}
	if !partitioned {
		var complete, safeLegacy bool
		if err = tx.QueryRow(ctx, `SELECT copy_complete FROM milvago_storage.temporal_backfills WHERE relation='events' FOR UPDATE`).Scan(&complete); err != nil {
			return err
		}
		if !complete {
			return errors.New("legacy event copy is incomplete")
		}
		if err = validateFactStorageParent(ctx, tx, "milvago_storage", "events"); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT nspowner=current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy'`).Scan(&safeLegacy); err != nil || !safeLegacy {
			return errors.New("legacy storage schema must belong to the migration principal")
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role+`; LOCK TABLE public.events IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var unsupported bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.events'::regclass)`).Scan(&unsupported); err != nil {
			return err
		}
		if unsupported {
			return errors.New("legacy events have an unsupported incoming reference")
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.events SET SCHEMA milvago_legacy;
ALTER TABLE milvago_storage.events SET SCHEMA public;
DROP TABLE milvago_legacy.events;
CREATE TRIGGER register_retained_ingest BEFORE INSERT OR UPDATE ON public.events FOR EACH ROW EXECUTE FUNCTION public.register_retained_ingest('legacy');
CREATE TABLE milvago_storage.events_overflow PARTITION OF public.events DEFAULT;
ALTER TABLE milvago_storage.events_overflow ENABLE ROW LEVEL SECURITY; ALTER TABLE milvago_storage.events_overflow FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.events_overflow FROM PUBLIC,`+role); err != nil {
			return err
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON milvago_storage.events_overflow FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	if err = validateFactStorageParent(ctx, tx, "public", "events"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT,INSERT,UPDATE,DELETE ON public.events TO `+role+`; UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation='events'`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
