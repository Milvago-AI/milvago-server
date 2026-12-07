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

//go:embed readmodel_discovery_current.sql
var discoveryCurrentSQL string

const discoveryCurrentCatalogSQL = `WITH source AS (
 SELECT relowner FROM pg_class WHERE oid=to_regclass('public.discovery_identifications')
), tables AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('readmodel_discovery_current_work','readmodel_discovery_current_buckets','readmodel_discovery_current_rows','readmodel_discovery_current_coverage')
), entries AS (
 SELECT to_regprocedure(signature) id,volatility,private_entry,is_strict FROM (VALUES
 ('public.publish_discovery_current_devices(uuid,uuid[])','v',true,true),
 ('public.maintain_discovery_current(uuid,integer)','v',true,true),
 ('public.read_discovery_current_scopes(uuid,text[],boolean)','s',true,true),
 ('public.read_discovery_current_keys(uuid,text,text,integer)','s',true,true),
 ('public.require_discovery_current_producer()','s',false,false),
 ('public.queue_discovery_current_change()','v',true,false)) e(signature,volatility,private_entry,is_strict)
)
SELECT EXISTS(SELECT 1 FROM tables) OR EXISTS(SELECT 1 FROM entries WHERE id IS NOT NULL),
 (SELECT count(*)=4 AND bool_and(c.relowner=(SELECT relowner FROM source) AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND CASE WHEN c.relname='readmodel_discovery_current_coverage' THEN c.relkind='r'
 ELSE c.relkind='p' AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid) END) FROM tables c)
 AND (SELECT count(*)=6 AND bool_and(p.oid IS NOT NULL AND p.proowner=(SELECT relowner FROM source)
  AND p.prosecdef=e.private_entry AND p.proisstrict=e.is_strict AND p.provolatile=e.volatility::"char" AND p.proparallel='u'
  AND p.prokind='f' AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
  AND cardinality(p.proconfig)=4 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','jit=off','TimeZone=UTC',
   CASE WHEN e.is_strict THEN 'plan_cache_mode=force_custom_plan' ELSE 'plan_cache_mode=auto' END]
  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 FROM entries e LEFT JOIN pg_proc p ON p.oid=e.id)
 AND (SELECT count(*)=3 AND bool_and(i.indisvalid AND i.indisready) FROM pg_index i
 WHERE i.indexrelid=ANY(ARRAY[to_regclass('public.readmodel_discovery_current_work_due'),
 to_regclass('public.readmodel_discovery_current_expiry'),to_regclass('public.readmodel_discovery_current_application')]))
 AND (SELECT count(*)=2 FROM pg_trigger t WHERE t.tgrelid=ANY(ARRAY['public.discovery_identifications'::regclass,'public.discovery_events'::regclass])
 AND t.tgname='queue_discovery_current_change' AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29 AND t.tgnargs=0
 AND t.tgqual IS NULL AND NOT t.tgdeferrable AND t.tgfoid=to_regprocedure('public.queue_discovery_current_change()') AND t.tgargs=''::bytea)`

type discoveryCurrentQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func discoveryCurrentInstalled(ctx context.Context, query discoveryCurrentQueryer) (bool, error) {
	var installed, ready bool
	if err := query.QueryRow(ctx, discoveryCurrentCatalogSQL).Scan(&installed, &ready); err != nil {
		return false, err
	}
	if installed && !ready {
		return false, errors.New("current discovery protocol is incomplete")
	}
	return installed, nil
}

func initializeDiscoveryCurrent(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid current discovery principals")
	}
	var sourceSafe bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND (SELECT count(*)=2 AND bool_and(a.attcollation='pg_catalog.default'::regcollation)
 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname IN('application_id','scope') AND NOT a.attisdropped)
 FROM pg_class c WHERE c.oid='public.discovery_identifications'::regclass`).Scan(&sourceSafe); err != nil || !sourceSafe {
		return errors.Join(errors.New("current discovery requires owned tenant storage and default text collation"), err)
	}
	if err := initializeBoundedReadMigration(ctx, tx, discoveryCurrentSQL); err != nil {
		return err
	}
	runtime, projector := pgx.Identifier{runtimeRole}.Sanitize(), pgx.Identifier{projectorRole}.Sanitize()
	for _, table := range []string{"readmodel_discovery_current_work", "readmodel_discovery_current_buckets", "readmodel_discovery_current_rows", "readmodel_discovery_current_coverage"} {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+runtime+`,`+projector); err != nil {
			return err
		}
		var safe bool
		keys := []string{"organization_id", "device_id"}
		if table == "readmodel_discovery_current_rows" {
			keys = append(keys, "application_id", "scope")
		}
		if table == "readmodel_discovery_current_work" {
			keys = []string{"organization_id", "device_id", "device_scoped", "family", "bucket_start"}
		}
		if table == "readmodel_discovery_current_coverage" {
			keys = []string{"organization_id"}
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
			return errors.Join(errors.New("current discovery table has incompatible authority"), err)
		}
		references := []struct {
			table         string
			keys, targets []string
		}{
			{"organizations", []string{"organization_id"}, []string{"id"}},
		}
		if table == "readmodel_discovery_current_buckets" || table == "readmodel_discovery_current_work" {
			references = append(references, struct {
				table         string
				keys, targets []string
			}{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}})
		} else if table == "readmodel_discovery_current_rows" {
			references = []struct {
				table         string
				keys, targets []string
			}{
				{"readmodel_discovery_current_buckets", []string{"organization_id", "device_id"}, []string{"organization_id", "device_id"}},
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
				return errors.Join(errors.New("current discovery table has incompatible deletion dependencies"), err)
			}
		}
		if table == "readmodel_discovery_current_coverage" {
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
				return errors.Join(errors.New("current discovery partition has incompatible bounds or authority"), err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER queue_discovery_current_change AFTER INSERT OR UPDATE OR DELETE ON public.discovery_identifications
 FOR EACH ROW EXECUTE FUNCTION public.queue_discovery_current_change();
 CREATE OR REPLACE TRIGGER queue_discovery_current_change AFTER INSERT OR UPDATE OR DELETE ON public.discovery_events
 FOR EACH ROW EXECUTE FUNCTION public.queue_discovery_current_change();
 REVOKE ALL ON FUNCTION public.queue_discovery_current_change(),public.require_discovery_current_producer() FROM `+runtime+`,`+projector+`;
 REVOKE ALL ON FUNCTION public.publish_discovery_current_devices(uuid,uuid[]),public.maintain_discovery_current(uuid,integer) FROM `+runtime+`;
 REVOKE ALL ON FUNCTION public.read_discovery_current_scopes(uuid,text[],boolean),public.read_discovery_current_keys(uuid,text,text,integer) FROM `+projector+`;
 GRANT SELECT,INSERT,UPDATE,DELETE ON public.readmodel_discovery_current_work TO `+projector+`;
 GRANT EXECUTE ON FUNCTION public.publish_discovery_current_devices(uuid,uuid[]),public.maintain_discovery_current(uuid,integer) TO `+projector+`;
 GRANT EXECUTE ON FUNCTION public.read_discovery_current_scopes(uuid,text[],boolean),public.read_discovery_current_keys(uuid,text,text,integer) TO `+runtime); err != nil {
		return err
	}

	if installed, err := discoveryCurrentInstalled(ctx, tx); err != nil || !installed {
		return errors.Join(errors.New("current discovery installation did not complete"), err)
	}
	return initializeReadmodelProjectorMode(ctx, tx, projectorRole, true)
}

func publishDiscoveryCurrentBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid current discovery batch")
	}
	org := buckets[0].OrganizationID
	devices := make([]string, 0, len(buckets))
	for _, b := range buckets {
		if b.OrganizationID != org || !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(b.DeviceID) ||
			!b.DeviceScoped || b.Family != "discovery" || !b.Start.Equal(time.Unix(0, 0)) {
			return errors.New("invalid current discovery bucket")
		}
		devices = append(devices, b.DeviceID)
	}
	_, err := tx.Exec(ctx, `SELECT public.publish_discovery_current_devices($1,$2::uuid[])`, org, devices)
	return err
}

func processDiscoveryCurrentBatch(ctx context.Context, pool *pgxpool.Pool, org string) (readmodelBatchPass, error) {
	installed, err := discoveryCurrentInstalled(ctx, pool)
	if err != nil || !installed {
		return readmodelBatchPass{}, err
	}
	return processReadmodelBatchQueue(ctx, pool, org, 64, 100, false, "discovery", discoveryCurrentReadmodelQueue, publishDiscoveryCurrentBuckets)
}

func maintainDiscoveryCurrent(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	installed, err := discoveryCurrentInstalled(ctx, pool)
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
	var roots int
	var queued int64
	var completed bool
	if err := tx.QueryRow(ctx, `SELECT roots,queued,completed FROM public.maintain_discovery_current($1,64)`, org).Scan(&roots, &queued, &completed); err != nil {
		return false, err
	}
	return roots > 0 || queued > 0, tx.Commit(ctx)
}

func runDiscoveryCurrentLoops(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, maintenance bool) {
	if maintenance {
		pace := readmodelBackfillPacer{}
		runProjectionLoop(ctx, pool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			if !pace.allow(org, time.Now()) {
				return false, nil
			}
			return maintainDiscoveryCurrent(work, pool, org)
		})
		return
	}
	runProjectionLoop(ctx, pool, log, 50*time.Millisecond, func(work context.Context, org string) (bool, error) {
		pass, err := processDiscoveryCurrentBatch(work, pool, org)
		return pass.Claimed > 0, err
	})
}
