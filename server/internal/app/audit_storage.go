package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func initializeAuditStorage(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `INSERT INTO milvago_storage.temporal_backfills(relation) VALUES('audit') ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.milvago_audit_storage_ready() RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $ready$
 SELECT EXISTS(SELECT 1 FROM milvago_storage.temporal_backfills WHERE relation='audit' AND complete)
 AND EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass('public.audit') AND c.relname='audit_m'||to_char(now() AT TIME ZONE 'UTC','YYYYMM'))
$ready$;
REVOKE ALL ON FUNCTION public.milvago_audit_storage_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.milvago_audit_storage_ready() TO `+role); err != nil {
		return err
	}
	partitioned, err := storageRelationPartitioned(ctx, tx, "audit")
	if err != nil || partitioned {
		return err
	}
	var owner string
	if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	for _, table := range []string{"audit", "privacy_audit_outbox"} {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err = tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM PUBLIC,`+role+`; CREATE OR REPLACE TRIGGER temporal_copy_fence BEFORE INSERT OR UPDATE OR DELETE ON `+qualified+` FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	return nil
}

func createAuditMonth(ctx context.Context, tx pgx.Tx, parent string, at time.Time) error {
	if parent != "public.audit" && parent != "milvago_storage.audit" {
		return errors.New("invalid audit storage parent")
	}
	at = at.UTC()
	start := time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := "audit_m" + start.Format("200601")
	qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
	var attached bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent=to_regclass($2))`, "milvago_storage."+name, parent).Scan(&attached); err != nil {
		return err
	}
	if !attached {
		if _, err := tx.Exec(ctx, `CREATE TABLE `+qualified+` PARTITION OF `+parent+` FOR VALUES FROM ('`+start.Format(time.RFC3339)+`') TO ('`+end.Format(time.RFC3339)+`'); ALTER TABLE `+qualified+` ENABLE ROW LEVEL SECURITY; ALTER TABLE `+qualified+` FORCE ROW LEVEL SECURITY; REVOKE ALL ON `+qualified+` FROM PUBLIC`); err != nil {
			return err
		}
		if err := initializeFactLeafVacuum(ctx, tx, qualified, "audit"); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT pg_get_expr(c.relpartbound,c.oid)=$2 AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass($3)) AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "milvago_storage."+name, fmt.Sprintf("FOR VALUES FROM ('%s') TO ('%s')", start.Format("2006-01-02 15:04:05-07"), end.Format("2006-01-02 15:04:05-07")), parent).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("audit month has an incompatible bound or security definition")
	}
	return nil
}

func resumeAuditStorage(ctx context.Context, pool *pgxpool.Pool, role string, pastDays int) error {
	if pastDays < 1 || pastDays > maxDataRetentionDays {
		return errors.New("invalid audit partition horizon")
	}
	if err := prepareFactStorageCopy(ctx, pool, "audit", role); err != nil {
		return err
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	pastMonths := 37
	if pastDays == 1 {
		pastMonths = 1
	}
	for offset := -pastMonths; offset <= 3; offset++ {
		if err := prepareFactStorageDay(ctx, pool, "audit", month.AddDate(0, offset, 0)); err != nil {
			return err
		}
	}
	for {
		done, err := factStorageCopyBatch(ctx, pool, "audit", 500)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	if err := analyzeCopiedStorageRelation(ctx, pool, "audit"); err != nil {
		return err
	}
	if err := cutoverAuditStorage(ctx, pool, role); err != nil {
		return err
	}
	return finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "audit_update_report")
	})
}

func cutoverAuditStorage(ctx context.Context, pool *pgxpool.Pool, role string) error {
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	partitioned, err := storageRelationPartitioned(ctx, tx, "audit")
	if err != nil {
		return err
	}
	if !partitioned {
		var complete, safeLegacy bool
		if err = tx.QueryRow(ctx, `SELECT copy_complete FROM milvago_storage.temporal_backfills WHERE relation='audit' FOR UPDATE`).Scan(&complete); err != nil {
			return err
		}
		if !complete {
			return errors.New("audit copy is incomplete")
		}
		if err = validateFactStorageParent(ctx, tx, "milvago_storage", "audit"); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT nspowner=current_user::regrole FROM pg_namespace WHERE nspname='milvago_legacy'`).Scan(&safeLegacy); err != nil || !safeLegacy {
			return errors.New("legacy storage schema must belong to the migration principal")
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON SCHEMA milvago_legacy FROM PUBLIC,`+role+`; LOCK TABLE public.audit,public.privacy_audit_outbox IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		var unsupported bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.audit'::regclass AND conrelid<>'public.privacy_audit_outbox'::regclass)`).Scan(&unsupported); err != nil {
			return err
		}
		if unsupported {
			return errors.New("audit storage has an unsupported incoming reference")
		}
		type reference struct {
			Name                string
			Columns, Referenced []string
			Action              string
		}
		rows, err := tx.Query(ctx, `SELECT k.conname,
 ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n),
 ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n),k.confdeltype::text
 FROM pg_constraint k WHERE k.contype='f' AND k.conrelid='public.privacy_audit_outbox'::regclass AND k.confrelid='public.audit'::regclass`)
		if err != nil {
			return err
		}
		references, err := pgx.CollectRows(rows, pgx.RowToStructByPos[reference])
		if err != nil {
			return err
		}
		for _, reference := range references {
			if reference.Action != "c" || (strings.Join(reference.Columns, ",") != "organization_id,audit_id" && strings.Join(reference.Columns, ",") != "organization_id,audit_id,audit_occurred_at") || (strings.Join(reference.Referenced, ",") != "organization_id,id" && strings.Join(reference.Referenced, ",") != "organization_id,id,occurred_at") {
				return errors.New("incompatible audit outbox reference")
			}
			if _, err = tx.Exec(ctx, `ALTER TABLE public.privacy_audit_outbox DROP CONSTRAINT `+pgx.Identifier{reference.Name}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.privacy_audit_outbox ADD CONSTRAINT privacy_audit_fact_time_fk FOREIGN KEY(organization_id,audit_id,audit_occurred_at) REFERENCES milvago_storage.audit(organization_id,id,occurred_at) ON DELETE CASCADE NOT VALID;
ALTER TABLE public.audit SET SCHEMA milvago_legacy; ALTER TABLE milvago_storage.audit SET SCHEMA public; DROP TABLE milvago_legacy.audit;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_audit_change();
DROP TRIGGER temporal_copy_fence ON public.privacy_audit_outbox;
CREATE TABLE milvago_storage.audit_overflow PARTITION OF public.audit DEFAULT;
ALTER TABLE milvago_storage.audit_overflow ENABLE ROW LEVEL SECURITY; ALTER TABLE milvago_storage.audit_overflow FORCE ROW LEVEL SECURITY;
REVOKE ALL ON milvago_storage.audit_overflow FROM PUBLIC,`+role); err != nil {
			return err
		}
		if err = initializeAuditRegistry(ctx, tx, role); err != nil {
			return err
		}
		var owner string
		if err = tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `CREATE TRIGGER reject_unprepared_partition BEFORE INSERT OR UPDATE ON milvago_storage.audit_overflow FOR EACH ROW EXECUTE FUNCTION public.reject_unprepared_partition(`+quoteLiteral(owner)+`)`); err != nil {
			return err
		}
	}
	if err = validateFactStorageParent(ctx, tx, "public", "audit"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `REVOKE ALL ON public.audit,public.privacy_audit_outbox FROM PUBLIC,`+role+`; GRANT SELECT,INSERT,DELETE ON public.audit TO `+role+`; GRANT SELECT,INSERT,UPDATE,DELETE ON public.privacy_audit_outbox TO `+role+`; UPDATE milvago_storage.temporal_backfills SET complete=true,updated_at=clock_timestamp() WHERE relation='audit'`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
