package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed dlp_event_links.sql
var dlpEventLinksSQL string

func initializeDLPEventLinks(ctx context.Context, tx pgx.Tx, role string) error {
	rows, err := tx.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent=to_regclass('public.dlp_event_links')`)
	if err != nil {
		return err
	}
	previous, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	existing := map[string]bool{}
	for _, name := range previous {
		existing[name] = true
	}
	if _, err := tx.Exec(ctx, dlpEventLinksSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON public.dlp_event_links FROM `+role+`;
 REVOKE ALL ON FUNCTION public.bind_dlp_event_link(),public.cleanup_dlp_event_link() FROM `+role); err != nil {
		return err
	}
	var privateFunctions bool
	if err := tx.QueryRow(ctx, `SELECT NOT has_function_privilege($1::regrole,'public.bind_dlp_event_link()','EXECUTE')
 AND NOT has_function_privilege($1::regrole,'public.cleanup_dlp_event_link()','EXECUTE')`, role).Scan(&privateFunctions); err != nil {
		return err
	} else if !privateFunctions {
		return errors.New("DLP link helpers must remain private to the migration principal")
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id, event_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND (SELECT count(*)=1 FROM pg_constraint WHERE conrelid=c.oid AND contype='f' AND conparentid=0)
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='dlp_event_links')
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indnkeyatts=6 AND i.indnatts=6
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)
   =ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.conparentid=0
  AND k.confrelid='public.shadow_events'::regclass AND k.confdeltype='c' AND k.confupdtype='a' AND k.confmatchtype='s' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)
   =ARRAY['organization_id','device_id','event_id','event_occurred_at']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)
   =ARRAY['organization_id','device_id','id','occurred_at'])
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,REFERENCES,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid='public.dlp_event_links'::regclass`, role).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("DLP event link has incompatible ownership, security or keys")
	}
	for n := range 16 {
		name := fmt.Sprintf("dlp_event_links_h%02d", n)
		leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
		if !existing[name] {
			if err := initializeFactLeafVacuum(ctx, tx, leaf, "dlp_event_links"); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+role); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND pg_get_expr(c.relpartbound,c.oid)=$3
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.dlp_event_links'::regclass)
 AND NOT has_table_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,DELETE,REFERENCES,TRUNCATE,TRIGGER')
 AND NOT has_any_column_privilege($1::regrole,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_class c WHERE c.oid=to_regclass($2)`, role, leaf, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("DLP event link leaf has incompatible security or bounds")
		}
	}
	for _, item := range []struct{ name, column string }{{"dlp_event_links_source_time", "event_occurred_at"}, {"dlp_event_links_decision_time", "occurred_at"}} {
		if err := tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND NOT i.indisunique AND am.amname='btree'
 AND i.indrelid='public.dlp_event_links'::regclass AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id',$2]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, item.name, item.column).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("DLP event link time index has an incompatible definition")
		}
	}
	return nil
}

func installDLPEventLinkTriggers(ctx context.Context, tx pgx.Tx, schema string) error {
	if schema != "public" && schema != "milvago_storage" {
		return errors.New("invalid DLP link trigger schema")
	}
	table := pgx.Identifier{schema, "dlp_decisions"}.Sanitize()
	_, err := tx.Exec(ctx, `CREATE OR REPLACE TRIGGER zz_bind_dlp_event_link BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION public.bind_dlp_event_link();
 CREATE OR REPLACE TRIGGER cleanup_dlp_event_link AFTER DELETE ON `+table+` FOR EACH ROW EXECUTE FUNCTION public.cleanup_dlp_event_link()`)
	return err
}

const dlpEventLinkReferenceSQL = `SELECT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass($1) AND k.contype='f' AND k.conparentid=0
 AND k.conname='dlp_decisions_event_time_fk' AND k.confrelid='public.dlp_event_links'::regclass AND k.confdeltype='c' AND k.confupdtype='a'
 AND k.convalidated AND NOT k.condeferrable AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)
 =ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)
 =ARRAY['organization_id','device_id','event_id','event_occurred_at','id','occurred_at'])
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='f' AND confrelid='public.shadow_events'::regclass)
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND tgname='zz_bind_dlp_event_link'
 AND tgfoid='public.bind_dlp_event_link()'::regprocedure AND tgtype=7 AND tgenabled='O')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass($1) AND tgname='cleanup_dlp_event_link'
 AND tgfoid='public.cleanup_dlp_event_link()'::regprocedure AND tgtype=9 AND tgenabled='O')`

func validateDLPEventLinkReference(ctx context.Context, tx pgx.Tx, schema string) error {
	if schema != "public" && schema != "milvago_storage" {
		return errors.New("invalid DLP event link reference schema")
	}
	var valid bool
	err := tx.QueryRow(ctx, dlpEventLinkReferenceSQL, schema+".dlp_decisions").Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("DLP storage has an incompatible event link reference or lifecycle trigger")
	}
	return nil
}
