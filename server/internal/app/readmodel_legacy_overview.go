package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_legacy_overview.sql
var legacyOverviewSQL string

const legacyOverviewCatalogSQL = `WITH source AS (
 SELECT relowner FROM pg_class WHERE oid=to_regclass('public.events')
), tables AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('readmodel_legacy_overview_buckets','readmodel_legacy_overview_rows','readmodel_legacy_overview_coverage')
), entries AS (
 SELECT to_regprocedure(signature) id,volatility,private_entry FROM (VALUES
 ('public.publish_legacy_overview_hours(uuid,uuid[],timestamptz[])','v',true),
 ('public.enqueue_legacy_overview_day(uuid,timestamptz,integer)','v',true),
 ('public.next_legacy_overview_day(uuid)','s',true),
 ('public.purge_legacy_overview(uuid,integer)','v',true),
 ('public.read_legacy_overview(uuid,timestamptz,timestamptz)','s',true),
 ('public.require_legacy_overview_producer()','s',false)) e(signature,volatility,private_entry)
)
SELECT EXISTS(SELECT 1 FROM tables) OR EXISTS(SELECT 1 FROM entries WHERE id IS NOT NULL),
 (SELECT count(*)=3 AND bool_and(c.relowner=(SELECT relowner FROM source) AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND CASE WHEN c.relname='readmodel_legacy_overview_coverage' THEN c.relkind='r'
 ELSE c.relkind='p' AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid) END) FROM tables c)
 AND (SELECT count(*)=6 AND bool_and(p.oid IS NOT NULL AND p.proowner=(SELECT relowner FROM source)
  AND p.prosecdef=e.private_entry AND p.proisstrict=e.private_entry AND p.provolatile=e.volatility::"char" AND p.proparallel='u'
  AND p.prokind='f' AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
  AND cardinality(p.proconfig)=4 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','jit=off','TimeZone=UTC',
   CASE WHEN e.private_entry THEN 'plan_cache_mode=force_custom_plan' ELSE 'plan_cache_mode=auto' END]
  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 FROM entries e LEFT JOIN pg_proc p ON p.oid=e.id)
 AND EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.events_overview_device_time') AND i.indrelid='public.events'::regclass
 AND i.indisvalid AND i.indisready AND NOT i.indisunique AND a.amname='btree' AND i.indnkeyatts=3 AND i.indnatts=5
 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','device_id','occurred_at','provider','action'])
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.events'::regclass AND t.tgname='queue_readmodel_change'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29 AND t.tgnargs=1 AND t.tgqual IS NULL AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.queue_readmodel_change()') AND t.tgargs=convert_to('legacy','UTF8')||decode('00','hex'))`

type legacyOverviewQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func legacyOverviewInstalled(ctx context.Context, query legacyOverviewQueryer) (bool, error) {
	var installed, ready bool
	if err := query.QueryRow(ctx, legacyOverviewCatalogSQL).Scan(&installed, &ready); err != nil {
		return false, err
	}
	if installed && !ready {
		return false, errors.New("legacy overview protocol is incomplete")
	}
	return installed, nil
}

func prepareProductionLegacyOverviewIndex(ctx context.Context, pool *pgxpool.Pool) error {
	return finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "legacy_overview")
	})
}

func initializeLegacyOverview(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid legacy overview principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, legacyOverviewSQL); err != nil {
		return err
	}
	runtime, projector := pgx.Identifier{runtimeRole}.Sanitize(), pgx.Identifier{projectorRole}.Sanitize()
	for _, table := range []string{"readmodel_legacy_overview_buckets", "readmodel_legacy_overview_rows", "readmodel_legacy_overview_coverage"} {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+runtime+`,`+projector); err != nil {
			return err
		}
		var safe bool
		keys := []string{"organization_id", "device_id", "bucket_start"}
		if table == "readmodel_legacy_overview_rows" {
			keys = append(keys, "provider", "action")
		}
		if table == "readmodel_legacy_overview_coverage" {
			keys = []string{"organization_id", "day"}
		}
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
  AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$1)
  AND NOT has_any_column_privilege($2,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
  AND NOT has_any_column_privilege($3,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
  AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid
   WHERE k.conrelid=c.oid AND k.contype='p' AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready
   AND i.indnkeyatts=cardinality($5::text[]) AND i.indnatts=cardinality($5::text[])
   AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY q(attnum,n)
   JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=q.attnum ORDER BY q.n)=$5::text[])
  FROM pg_class c WHERE c.oid=to_regclass($4)`, table, runtimeRole, projectorRole, qualified, keys).Scan(&safe); err != nil || !safe {
			return errors.Join(errors.New("legacy overview table has incompatible authority"), err)
		}
		references := []struct {
			table         string
			keys, targets []string
		}{
			{"organizations", []string{"organization_id"}, []string{"id"}},
		}
		if table == "readmodel_legacy_overview_buckets" {
			references = append(references, struct {
				table         string
				keys, targets []string
			}{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}})
		} else if table == "readmodel_legacy_overview_rows" {
			references = []struct {
				table         string
				keys, targets []string
			}{
				{"readmodel_legacy_overview_buckets", []string{"organization_id", "device_id", "bucket_start"}, []string{"organization_id", "device_id", "bucket_start"}},
			}
		}
		for _, reference := range references {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass($1)
    AND k.contype='f' AND k.conparentid=0 AND k.confrelid=to_regclass($2) AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
    AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY q(attnum,n)
     JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=q.attnum ORDER BY q.n)=$3::text[]
    AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY q(attnum,n)
     JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=q.attnum ORDER BY q.n)=$4::text[])`,
				qualified, pgx.Identifier{"public", reference.table}.Sanitize(), reference.keys, reference.targets).Scan(&safe); err != nil || !safe {
				return errors.Join(errors.New("legacy overview table has incompatible deletion dependencies"), err)
			}
		}
		if table == "readmodel_legacy_overview_coverage" {
			continue
		}
		for n := range 16 {
			leaf := pgx.Identifier{"milvago_storage", fmt.Sprintf("%s_h%02d", table, n)}.Sanitize()
			if _, err := tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+runtime+`,`+projector); err != nil {
				return err
			}
			if err := initializeFactLeafVacuum(ctx, tx, leaf, table); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
    AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_expr(c.relpartbound,c.oid)=$2
    AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($3))
    AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
    FROM pg_class c WHERE c.oid=to_regclass($1)`, leaf, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), qualified).Scan(&safe); err != nil || !safe {
				return errors.Join(errors.New("legacy overview partition has incompatible bounds or authority"), err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER queue_readmodel_change AFTER INSERT OR UPDATE OR DELETE ON public.events
  FOR EACH ROW EXECUTE FUNCTION public.queue_readmodel_change('legacy');
  REVOKE ALL ON FUNCTION public.require_legacy_overview_producer() FROM `+runtime+`,`+projector+`;
  REVOKE ALL ON FUNCTION public.publish_legacy_overview_hours(uuid,uuid[],timestamptz[]),public.enqueue_legacy_overview_day(uuid,timestamptz,integer),
  public.purge_legacy_overview(uuid,integer),public.next_legacy_overview_day(uuid) FROM `+runtime+`;
  REVOKE ALL ON FUNCTION public.read_legacy_overview(uuid,timestamptz,timestamptz) FROM `+projector+`;
  GRANT EXECUTE ON FUNCTION public.publish_legacy_overview_hours(uuid,uuid[],timestamptz[]),public.enqueue_legacy_overview_day(uuid,timestamptz,integer),
  public.purge_legacy_overview(uuid,integer),public.next_legacy_overview_day(uuid) TO `+projector+`;
  GRANT EXECUTE ON FUNCTION public.read_legacy_overview(uuid,timestamptz,timestamptz) TO `+runtime); err != nil {
		return err
	}
	if installed, err := legacyOverviewInstalled(ctx, tx); err != nil || !installed {
		return errors.Join(errors.New("legacy overview installation did not complete"), err)
	}
	return initializeReadmodelProjectorMode(ctx, tx, projectorRole, true)
}

func publishLegacyOverviewBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid legacy overview batch")
	}
	org := buckets[0].OrganizationID
	devices := make([]string, 0, len(buckets))
	starts := make([]time.Time, 0, len(buckets))
	for _, b := range buckets {
		if b.OrganizationID != org || !b.DeviceScoped || b.Family != "legacy" || !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(b.DeviceID) || b.Start.IsZero() || !b.Start.Equal(b.Start.UTC().Truncate(time.Hour)) {
			return errors.New("invalid legacy overview bucket")
		}
		devices = append(devices, b.DeviceID)
		starts = append(starts, b.Start)
	}
	_, err := tx.Exec(ctx, `SELECT public.publish_legacy_overview_hours($1,$2::uuid[],$3::timestamptz[])`, org, devices, starts)
	return err
}

func processLegacyOverviewBatch(ctx context.Context, pool *pgxpool.Pool, org string) (readmodelBatchPass, error) {
	installed, err := legacyOverviewInstalled(ctx, pool)
	if err != nil || !installed {
		return readmodelBatchPass{}, err
	}
	return processReadmodelBatchSelected(ctx, pool, org, 64, 100, false, "legacy", publishLegacyOverviewBuckets)
}

func maintainLegacyOverview(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	installed, err := legacyOverviewInstalled(ctx, pool)
	if err != nil || !installed {
		return false, err
	}
	tx, err := beginReadmodelWork(ctx, pool, org)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	var removed int
	if err = tx.QueryRow(ctx, `SELECT public.purge_legacy_overview($1,128)`, org).Scan(&removed); err != nil {
		return false, err
	}
	var day *time.Time
	err = tx.QueryRow(ctx, `SELECT public.next_legacy_overview_day($1)`, org).Scan(&day)
	// The queue worker can operate only through bounded private entries. Do not
	// grant it direct access to coverage or source tables for scheduling.
	if err != nil {
		return false, err
	}
	worked := removed > 0
	if day != nil {
		var roots int
		var queued int64
		var completed bool
		if err = tx.QueryRow(ctx, `SELECT roots,queued,completed FROM public.enqueue_legacy_overview_day($1,$2,16)`, org, *day).Scan(&roots, &queued, &completed); err != nil {
			return false, err
		}
		worked = worked || roots > 0 || queued > 0 || completed
	}
	return worked, tx.Commit(ctx)
}

func runLegacyOverviewLoops(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, maintenance bool) {
	if maintenance {
		pace := readmodelBackfillPacer{}
		runProjectionLoop(ctx, pool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			if !pace.allow(org, time.Now()) {
				return false, nil
			}
			return maintainLegacyOverview(work, pool, org)
		})
		return
	}
	runProjectionLoop(ctx, pool, log, 50*time.Millisecond, func(work context.Context, org string) (bool, error) {
		pass, err := processLegacyOverviewBatch(work, pool, org)
		return pass.Claimed > 0, err
	})
}
