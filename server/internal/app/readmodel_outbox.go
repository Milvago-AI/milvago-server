package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_outbox.sql
var readmodelOutboxSQL string

// Installed after temporal cutover: the worker and backfill must be ready
// before the runtime migration starts producing these invalidations.
func initializeReadmodelOutbox(ctx context.Context, tx pgx.Tx, role string) error {
	return initializeReadmodelOutboxFamilies(ctx, tx, role, []string{"shadow", "legacy", "health", "discovery", "dlp", "content", "audit"})
}

func initializeReadmodelOutboxFamilies(ctx context.Context, tx pgx.Tx, role string, families []string) error {
	enabled := map[string]bool{}
	for _, family := range families {
		if enabled[family] || (family != "shadow" && family != "legacy" && family != "health" && family != "discovery" && family != "dlp" && family != "content" && family != "audit") {
			return errors.New("invalid or duplicate readmodel source family")
		}
		enabled[family] = true
	}
	if len(enabled) == 0 {
		return errors.New("readmodel sources require a consumer")
	}
	rows, err := tx.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='milvago_storage' AND c.relname LIKE 'readmodel_work_h__'`)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	existing := make(map[string]bool, len(names))
	for _, name := range names {
		existing[name] = true
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelOutboxSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelLocksSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.readmodel_lock_parents(uuid),public.readmodel_lock_devices(uuid,uuid[],boolean) FROM `+role); err != nil {
		return err
	}
	for table, family := range map[string]string{"shadow_events": "shadow", "events": "legacy", "detector_health": "health", "discovery_events": "discovery", "dlp_decisions": "dlp", "shadow_content": "content", "audit": "audit"} {
		if !enabled[family] {
			var installed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND (tgname='queue_readmodel_change' OR tgname IN('health_projection_hour_fence','health_projection_report_queue')) AND NOT tgisinternal)`, "public."+table).Scan(&installed); err != nil {
				return err
			}
			if installed {
				return errors.New("unconsumed readmodel source is already enabled")
			}
			continue
		}
		if _, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER queue_readmodel_change AFTER INSERT OR UPDATE OR DELETE ON `+pgx.Identifier{"public", table}.Sanitize()+` FOR EACH ROW EXECUTE FUNCTION public.queue_readmodel_change(`+quoteLiteral(family)+`)`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER forget_device_readmodel_work AFTER DELETE ON public.devices FOR EACH ROW EXECUTE FUNCTION public.forget_device_readmodel_work();
 REVOKE ALL ON public.readmodel_work FROM PUBLIC,`+role+`;
 REVOKE ALL ON FUNCTION public.queue_readmodel_change(),public.forget_device_readmodel_work() FROM PUBLIC,`+role); err != nil {
		return err
	}
	for n := range 16 {
		name := fmt.Sprintf("readmodel_work_h%02d", n)
		qualified := pgx.Identifier{"milvago_storage", name}.Sanitize()
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+role); err != nil {
			return err
		}
		if !existing[name] {
			if err := initializeFactLeafVacuum(ctx, tx, qualified, "readmodel_work"); err != nil {
				return err
			}
		}
		var safe bool
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid AND i.inhparent='public.readmodel_work'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$3
 AND NOT EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid)
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass($2)`, role, qualified, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&safe); err != nil {
			return err
		} else if !safe {
			return errors.New("readmodel queue partition has incompatible ownership, security or bounds")
		}
	}
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity AND c.relkind='p'
 AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND EXISTS(SELECT 1 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
  WHERE a.attrelid=c.oid AND a.attname='dirty_models' AND a.atttypid='smallint'::regtype
  AND a.attnotnull AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity=''
  AND pg_get_expr(d.adbin,d.adrelid) IN ('3','3::smallint'))
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='c' AND k.convalidated
  AND k.conname='readmodel_work_dirty_models_check'
  AND pg_get_expr(k.conbin,k.conrelid)='((dirty_models >= 0) AND (dirty_models <= 3))')
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='readmodel_work')
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid JOIN pg_class ic ON ic.oid=i.indexrelid JOIN pg_am am ON am.oid=ic.relam
  WHERE k.conrelid=c.oid AND k.conname='readmodel_work_pkey' AND k.contype='p' AND NOT k.condeferrable AND k.convalidated
  AND i.indisvalid AND i.indisready AND am.amname='btree' AND i.indnkeyatts=5 AND i.indnatts=5
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','device_scoped','family','bucket_start'])
 AND EXISTS(SELECT 1 FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid JOIN pg_am am ON am.oid=ic.relam
  WHERE i.indrelid=c.oid AND i.indexrelid='public.readmodel_work_due'::regclass AND i.indisvalid AND i.indisready AND NOT i.indisunique
  AND am.amname='btree' AND i.indnkeyatts=7 AND i.indnatts=7 AND i.indpred IS NULL AND i.indexprs IS NULL
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','available_at','queued_at','device_id','device_scoped','family','bucket_start'])
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_function_privilege($1::regrole,'public.queue_readmodel_change()','EXECUTE')
 AND NOT has_function_privilege($1::regrole,'public.forget_device_readmodel_work()','EXECUTE')
 FROM pg_class c WHERE c.oid='public.readmodel_work'::regclass`, role).Scan(&safe); err != nil {
		return err
	}
	if !safe {
		return errors.New("readmodel queue has incompatible ownership, keys, indexes, policies or runtime privileges")
	}
	if err := tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND NOT i.indisunique AND am.amname='btree'
 AND i.indrelid='public.readmodel_work'::regclass AND i.indnkeyatts=5 AND i.indnatts=5 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)
 =ARRAY['organization_id','family','bucket_start','device_scoped','device_id']
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid='public.readmodel_work_window'::regclass`).Scan(&safe); err != nil {
		return err
	} else if !safe {
		return errors.New("readmodel window index has an incompatible definition")
	}
	return nil
}
