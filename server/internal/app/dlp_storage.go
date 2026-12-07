package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeDLPStorage(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('dlp_decisions') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_dlp_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='dlp_decisions' AND complete)
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('public.dlp_decisions')
 AND conname='dlp_decisions_event_time_fk' AND contype='f' AND convalidated
 AND confrelid=to_regclass('public.dlp_event_links') AND cardinality(conkey)=6 AND confdeltype='c')
 AND EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass('public.dlp_decisions') AND c.relname='dlp_decisions_d'||to_char(now() AT TIME ZONE 'UTC','YYYYMMDD'))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_dlp_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_dlp_storage_ready() TO `+role); err != nil {
		return err
	}
	partitioned, err := storageRelationPartitioned(ctx, tx, "dlp_decisions")
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `REVOKE ALL ON public.dlp_decisions FROM PUBLIC,`+role+`; CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON public.dlp_decisions FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`)
	return err
}

func resumeDLPStorage(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid DLP partition horizon")
	}
	if err := prepareFactStorageCopy(ctx, pool, "dlp_decisions", role); err != nil {
		return err
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	for offset := -pastDays; offset <= 7; offset++ {
		if err := prepareFactStorageDay(ctx, pool, "dlp_decisions", day.AddDate(0, 0, offset)); err != nil {
			return err
		}
	}
	for {
		done, err := factStorageCopyBatch(ctx, pool, "dlp_decisions", 500)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err := analyzeCopiedStorageRelation(ctx, pool, "dlp_decisions"); err != nil {
		return err
	}
	if err := cutoverDLPStorage(ctx, pool, role); err != nil {
		return err
	}
	return finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "dlp_link_decision")
	})
}

func cutoverDLPStorage(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, "dlp_decisions")
	if err != nil {
		return err
	}
	if !partitioned {
		var complete, safeLegacy bool
		if err = tx.QueryRow(ctx, `SELECT copy_complete FROM milvago_storage.temporal_backfills WHERE relation='dlp_decisions' FOR UPDATE`).Scan(&complete); err != nil {
			return err
		}
		if !complete {
			return errors.New("DLP decision copy is incomplete")
		}
		if err = validateFactStorageParent(ctx, tx, "milvago_storage", "dlp_decisions"); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT nspowner=current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy'`).Scan(&safeLegacy); err != nil || !safeLegacy {
			return errors.New("legacy storage schema must belong to the migration principal")
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role+`; LOCK TABLE public.dlp_decisions IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var unsupported bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.dlp_decisions'::regclass)`).Scan(&unsupported); err != nil {
			return err
		}
		if unsupported {
			return errors.New("DLP decisions have an unsupported incoming reference")
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.dlp_decisions SET SCHEMA milvago_legacy;
ALTER TABLE milvago_storage.dlp_decisions SET SCHEMA public;
DROP TABLE milvago_legacy.dlp_decisions;
CREATE TRIGGER bind_event_fact_time BEFORE INSERT OR UPDATE ON public.dlp_decisions FOR EACH ROW EXECUTE FUNCTION public.bind_event_fact_time('dlp');
CREATE TRIGGER register_dlp_decision BEFORE INSERT OR UPDATE ON public.dlp_decisions FOR EACH ROW EXECUTE FUNCTION public.register_dlp_decision();
CREATE TABLE milvago_storage.dlp_decisions_overflow PARTITION OF public.dlp_decisions DEFAULT;
ALTER TABLE milvago_storage.dlp_decisions_overflow ENABLE ROW LEVEL SECURITY; ALTER TABLE milvago_storage.dlp_decisions_overflow FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.dlp_decisions_overflow FROM PUBLIC,`+role); err != nil {
			return err
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON milvago_storage.dlp_decisions_overflow FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	if err = validateFactStorageParent(ctx, tx, "public", "dlp_decisions"); err != nil {
		return err
	}
	if err = validateDLPEventLinkReference(ctx, tx, "public"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `REVOKE ALL ON public.dlp_decisions FROM PUBLIC,`+role+`; GRANT SELECT,INSERT,UPDATE,DELETE ON public.dlp_decisions TO `+role+`; UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation='dlp_decisions'`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
