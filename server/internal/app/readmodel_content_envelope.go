package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_content_envelope.sql
var contentEnvelopeSQL string

const contentEnvelopeCatalogSQL = `WITH source AS (
 SELECT relowner FROM pg_class WHERE oid=to_regclass('public.shadow_content')
), tables AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('readmodel_content_hours','readmodel_content_coverage')
), entries AS (
 SELECT to_regprocedure(signature) id,volatility,private_entry FROM (VALUES
 ('public.publish_content_hours(uuid,uuid[],timestamptz[])','v',true),
 ('public.enqueue_content_day(uuid,timestamptz,integer)','v',true),
 ('public.next_content_day(uuid)','s',true),
 ('public.purge_content_envelopes(uuid,integer)','v',true),
 ('public.content_hour_empty(uuid,uuid,timestamptz)','s',true),
 ('public.require_content_envelope_producer()','s',false)) e(signature,volatility,private_entry)
)
SELECT EXISTS(SELECT 1 FROM tables) OR EXISTS(SELECT 1 FROM entries WHERE id IS NOT NULL),
 (SELECT count(*)=2 AND bool_and(c.relowner=(SELECT relowner FROM source) AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND CASE WHEN c.relname='readmodel_content_coverage' THEN c.relkind='r'
 ELSE c.relkind='p' AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND (SELECT count(*)=3 AND bool_and(a.attnum IS NOT NULL AND a.attnotnull AND NOT a.attisdropped AND a.atttypid=expected.type_id)
 FROM(VALUES('has_rows','boolean'::regtype),('built_at','timestamptz'::regtype),('bucket_start','timestamptz'::regtype)) expected(name,type_id)
 LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=expected.name) END) FROM tables c)
 AND (SELECT count(*)=6 AND bool_and(p.oid IS NOT NULL AND p.proowner=(SELECT relowner FROM source)
  AND p.prosecdef=e.private_entry AND p.proisstrict=e.private_entry AND p.provolatile=e.volatility::"char" AND p.proparallel='u'
  AND p.prokind='f' AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
  AND cardinality(p.proconfig)=4 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','jit=off','TimeZone=UTC',
   CASE WHEN e.private_entry THEN 'plan_cache_mode=force_custom_plan' ELSE 'plan_cache_mode=auto' END]
  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 FROM entries e LEFT JOIN pg_proc p ON p.oid=e.id)
 AND EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.shadow_content_envelope_device_time')
 AND i.indrelid='public.shadow_content'::regclass AND i.indisvalid AND i.indisready AND a.amname='btree'
 AND NOT i.indisunique AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indpred IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','device_id','event_occurred_at'])
 AND EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=to_regclass('public.readmodel_content_expiry')
 AND i.indrelid=to_regclass('public.readmodel_content_hours') AND i.indisvalid AND i.indisready AND a.amname='btree'
 AND NOT i.indisunique AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indpred IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','bucket_start','device_id'])
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid='public.shadow_content'::regclass AND t.tgname='queue_readmodel_change'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=29 AND t.tgnargs=1 AND t.tgqual IS NULL AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.queue_readmodel_change()') AND t.tgargs=convert_to('content','UTF8')||decode('00','hex'))`

type contentEnvelopeQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func contentEnvelopeInstalled(ctx context.Context, query contentEnvelopeQueryer) (bool, error) {
	var installed, ready bool
	if err := query.QueryRow(ctx, contentEnvelopeCatalogSQL).Scan(&installed, &ready); err != nil {
		return false, err
	}
	if installed && !ready {
		return false, errors.New("content envelope protocol is incomplete")
	}
	if installed {
		var signatures, digests []string
		for _, entry := range []struct{ signature, delimiter string }{
			{"public.publish_content_hours(uuid,uuid[],timestamptz[])", "$content_publish$"},
			{"public.enqueue_content_day(uuid,timestamptz,integer)", "$content_backfill$"},
			{"public.next_content_day(uuid)", "$content_next$"},
			{"public.purge_content_envelopes(uuid,integer)", "$content_purge$"},
			{"public.content_hour_empty(uuid,uuid,timestamptz)", "$content_empty$"},
			{"public.require_content_envelope_producer()", "$content_producer$"},
		} {
			parts := strings.Split(contentEnvelopeSQL, entry.delimiter)
			if len(parts) != 3 {
				return false, errors.New("invalid content envelope definition")
			}
			digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
			signatures = append(signatures, entry.signature)
			digests = append(digests, hex.EncodeToString(digest[:]))
		}
		var exact bool
		if err := query.QueryRow(ctx, `SELECT count(*)=6 AND bool_and(p.oid IS NOT NULL AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=e.digest)
 FROM unnest($1::text[],$2::text[]) e(signature,digest) LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)`, signatures, digests).Scan(&exact); err != nil {
			return false, err
		}
		if !exact {
			return false, errors.New("content envelope definition differs from its migrated contract")
		}
	}
	return installed, nil
}

func prepareProductionContentEnvelopeIndex(ctx context.Context, pool *pgxpool.Pool) error {
	return finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "content_envelope")
	})
}

func initializeContentEnvelope(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid content envelope principals")
	}
	if err := initializeBoundedReadMigration(ctx, tx, contentEnvelopeSQL); err != nil {
		return err
	}
	runtime, projector := pgx.Identifier{runtimeRole}.Sanitize(), pgx.Identifier{projectorRole}.Sanitize()
	for _, table := range []string{"readmodel_content_hours", "readmodel_content_coverage"} {
		qualified := pgx.Identifier{"public", table}.Sanitize()
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+runtime+`,`+projector); err != nil {
			return err
		}
		var safe bool
		keys := []string{"organization_id", "device_id", "bucket_start"}
		if table == "readmodel_content_coverage" {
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
			return errors.Join(errors.New("content envelope table has incompatible authority"), err)
		}
		references := []struct {
			table         string
			keys, targets []string
		}{
			{"organizations", []string{"organization_id"}, []string{"id"}},
		}
		if table == "readmodel_content_hours" {
			references = append(references, struct {
				table         string
				keys, targets []string
			}{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}})
		}

		for _, reference := range references {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass($1)
    AND k.contype='f' AND k.conparentid=0 AND k.confrelid=to_regclass($2) AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
    AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY q(attnum,n)
     JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=q.attnum ORDER BY q.n)=$3::text[]
    AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY q(attnum,n)
     JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=q.attnum ORDER BY q.n)=$4::text[])`,
				qualified, pgx.Identifier{"public", reference.table}.Sanitize(), reference.keys, reference.targets).Scan(&safe); err != nil || !safe {
				return errors.Join(errors.New("content envelope table has incompatible deletion dependencies"), err)
			}
		}
		if table == "readmodel_content_coverage" {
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
				return errors.Join(errors.New("content envelope partition has incompatible bounds or authority"), err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER queue_readmodel_change AFTER INSERT OR UPDATE OR DELETE ON public.shadow_content
  FOR EACH ROW EXECUTE FUNCTION public.queue_readmodel_change('content');
  REVOKE ALL ON FUNCTION public.require_content_envelope_producer() FROM `+runtime+`,`+projector+`;
  REVOKE ALL ON FUNCTION public.publish_content_hours(uuid,uuid[],timestamptz[]),public.enqueue_content_day(uuid,timestamptz,integer),
  public.purge_content_envelopes(uuid,integer),public.next_content_day(uuid) FROM `+runtime+`;
  REVOKE ALL ON FUNCTION public.content_hour_empty(uuid,uuid,timestamptz) FROM `+projector+`;
  GRANT EXECUTE ON FUNCTION public.publish_content_hours(uuid,uuid[],timestamptz[]),public.enqueue_content_day(uuid,timestamptz,integer),
  public.purge_content_envelopes(uuid,integer),public.next_content_day(uuid) TO `+projector+`;
  REVOKE ALL ON FUNCTION public.content_hour_empty(uuid,uuid,timestamptz) FROM `+runtime+`,`+projector); err != nil {
		return err
	}
	if installed, err := contentEnvelopeInstalled(ctx, tx); err != nil || !installed {
		return errors.Join(errors.New("content envelope installation did not complete"), err)
	}
	return initializeReadmodelProjectorMode(ctx, tx, projectorRole, true)
}

func publishContentEnvelopeBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid content envelope batch")
	}
	org := buckets[0].OrganizationID
	devices := make([]string, 0, len(buckets))
	starts := make([]time.Time, 0, len(buckets))
	for _, b := range buckets {
		if b.OrganizationID != org || !b.DeviceScoped || b.Family != "content" || !readmodelUUIDPattern.MatchString(org) || !readmodelUUIDPattern.MatchString(b.DeviceID) || b.Start.IsZero() || !b.Start.Equal(b.Start.UTC().Truncate(time.Hour)) {
			return errors.New("invalid content envelope bucket")
		}
		devices = append(devices, b.DeviceID)
		starts = append(starts, b.Start)
	}
	_, err := tx.Exec(ctx, `SELECT public.publish_content_hours($1,$2::uuid[],$3::timestamptz[])`, org, devices, starts)
	return err
}

func processContentEnvelopeBatch(ctx context.Context, pool *pgxpool.Pool, org string) (readmodelBatchPass, error) {
	installed, err := contentEnvelopeInstalled(ctx, pool)
	if err != nil || !installed {
		return readmodelBatchPass{}, err
	}
	return processReadmodelBatchSelected(ctx, pool, org, 64, 100, false, "content", publishContentEnvelopeBuckets)
}

func maintainContentEnvelope(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	installed, err := contentEnvelopeInstalled(ctx, pool)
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
	if err = tx.QueryRow(ctx, `SELECT public.purge_content_envelopes($1,128)`, org).Scan(&removed); err != nil {
		return false, err
	}
	var day *time.Time
	err = tx.QueryRow(ctx, `SELECT public.next_content_day($1)`, org).Scan(&day)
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
		if err = tx.QueryRow(ctx, `SELECT roots,queued,completed FROM public.enqueue_content_day($1,$2,16)`, org, *day).Scan(&roots, &queued, &completed); err != nil {
			return false, err
		}
		worked = worked || roots > 0 || queued > 0 || completed
	}
	return worked, tx.Commit(ctx)
}

func runContentEnvelopeLoops(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, maintenance bool) {
	if maintenance {
		pace := readmodelBackfillPacer{}
		runProjectionLoop(ctx, pool, log, 100*time.Millisecond, func(work context.Context, org string) (bool, error) {
			if !pace.allow(org, time.Now()) {
				return false, nil
			}
			return maintainContentEnvelope(work, pool, org)
		})
		return
	}
	runProjectionLoop(ctx, pool, log, 50*time.Millisecond, func(work context.Context, org string) (bool, error) {
		pass, err := processContentEnvelopeBatch(work, pool, org)
		return pass.Claimed > 0, err
	})
}
