package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_chronology.sql
var readmodelChronologySQL string

//go:embed readmodel_chronology_reads.sql
var readmodelChronologyReadsSQL string

//go:embed readmodel_conversation_bulk.sql
var readmodelConversationBulkSQL string

//go:embed readmodel_chronology_bulk.sql
var readmodelChronologyBulkSQL string

func initializeConversationChronology(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeConversationReadEligibility(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='milvago_storage' AND c.relname LIKE 'readmodel_conversation_starts_h%'`)
	if err != nil {
		return err
	}
	existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	prior := make(map[string]bool, len(existing))
	for _, name := range existing {
		prior[name] = true
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelChronologySQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	for _, table := range []string{"readmodel_conversation_starts", "readmodel_chronology_coverage"} {
		for _, role := range roles {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON `+pgx.Identifier{"public", table}.Sanitize()+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$2)
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
  OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass('public.'||$2)`, roles, table).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private conversation chronology has incompatible ownership or access")
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relkind='p' AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=9 AND bool_and(a.attnotnull AND a.atttypid=v.kind::regtype)
  FROM (VALUES ('organization_id','uuid'),('device_id','uuid'),('bucket_start','timestamptz'),('source','text'),
   ('tool','text'),('provider','text'),('initial_key','text'),('first_at','timestamptz'),('has_messages','boolean')) v(name,kind)
  JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=v.name AND a.attnum>0 AND NOT a.attisdropped)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=7 AND i.indnatts=7
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)
   =ARRAY['organization_id','device_id','bucket_start','source','tool','provider','initial_key'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.devices'::regclass
  AND k.conparentid=0 AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','id'])
 FROM pg_class c WHERE c.oid='public.readmodel_conversation_starts'::regclass`).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("private conversation chronology has incompatible partitioning or keys")
	}
	for n := range 16 {
		name := fmt.Sprintf("readmodel_conversation_starts_h%02d", n)
		leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
		for _, role := range roles {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		if !prior[name] {
			if err := initializeFactLeafVacuum(ctx, tx, leaf, "readmodel_conversation_starts"); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.readmodel_conversation_starts'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$3 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
  OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($2)`, roles, leaf, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private conversation chronology leaf has incompatible security or bounds")
		}
	}
	if err := tx.QueryRow(ctx, `SELECT c.relkind='r'
 AND (SELECT count(*)=3 AND bool_and(a.attnotnull AND a.atttypid=v.kind::regtype)
  FROM (VALUES ('organization_id','uuid'),('covered_from','timestamptz'),('covered_to','timestamptz')) v(name,kind)
  JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=v.name AND a.attnum>0 AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=1 AND i.indnatts=1
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.organizations'::regclass
  AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['id'])
 FROM pg_class c WHERE c.oid='public.readmodel_chronology_coverage'::regclass`).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("private chronology coverage has incompatible keys")
	}
	for _, index := range []struct {
		name    string
		keys    int
		columns []string
	}{
		{"readmodel_conversation_starts_scope", 6, []string{"organization_id", "device_id", "source", "tool", "provider", "bucket_start", "initial_key", "first_at", "has_messages"}},
		{"readmodel_conversation_starts_expiry", 3, []string{"organization_id", "bucket_start", "device_id"}},
	} {
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND i.indisvalid AND i.indisready AND NOT i.indisunique
 AND i.indrelid='public.readmodel_conversation_starts'::regclass AND am.amname='btree'
 AND i.indnkeyatts=$2 AND i.indnatts=cardinality($3::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indoption) o(value) WHERE o.value<>0)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indclass) classes(oid) JOIN pg_opclass op ON op.oid=classes.oid WHERE NOT op.opcdefault)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indcollation) WITH ORDINALITY coll(oid,n)
  JOIN unnest(i.indkey) WITH ORDINALITY k(attnum,n) USING(n)
  JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum WHERE coll.oid<>a.attcollation)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, index.name, index.keys, index.columns).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private chronology index has an incompatible definition")
		}
	}
	if _, err := tx.Exec(ctx, readmodelChronologyReadsSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelConversationBulkSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelChronologyBulkSQL); err != nil {
		return err
	}
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.conversation_chronology_map(uuid,uuid,text,text,text,text[],boolean),public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[]),public.conversation_chronology_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,boolean),public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer) FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.read_conversation_chronology(uuid,uuid,text,text,text,text[]),public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[]),public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[]),public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb),public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb),public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb),public.conversation_chronology_ready(uuid,uuid,text,text,text) FROM `+pgx.Identifier{projectorRole}.Sanitize()+`;
 GRANT EXECUTE ON FUNCTION public.read_conversation_chronology(uuid,uuid,text,text,text,text[]),public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[]),public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[]),public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb),public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb),public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb),public.conversation_chronology_ready(uuid,uuid,text,text,text) TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT has_function_privilege($1,'public.read_conversation_chronology(uuid,uuid,text,text,text,text[])','EXECUTE')
 OR has_function_privilege($1,'public.read_conversation_chronology_members(uuid,uuid,text,text,text,text[])','EXECUTE')
 OR has_function_privilege($1,'public.read_conversation_correlation_bulk(uuid,uuid[],text[],text[],text[],text[])','EXECUTE')
 OR has_function_privilege($1,'public.read_conversation_chronology_bulk(uuid,uuid[],text[],text[],text[],jsonb)','EXECUTE')
 OR has_function_privilege($1,'public.read_conversation_chronology_bulk_members(uuid,uuid[],text[],text[],text[],jsonb)','EXECUTE')
 OR has_function_privilege($1,'public.read_conversation_chronology_bulk_projection(uuid,uuid[],text[],text[],text[],jsonb)','EXECUTE')
 OR has_function_privilege($1,'public.conversation_chronology_ready(uuid,uuid,text,text,text)','EXECUTE')`, projectorRole).Scan(&valid); err != nil {
		return err
	} else if valid {
		return errors.New("projection principal has inherited private chronology read access")
	}
	for _, role := range roles {
		var inherited bool
		if err := tx.QueryRow(ctx, `SELECT has_function_privilege($1,'public.conversation_projection_scopes(uuid,uuid[],text[],text[],text[])','EXECUTE') OR has_function_privilege($1,'public.conversation_chronology_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,boolean)','EXECUTE') OR has_function_privilege($1,'public.conversation_chronology_bulk_map_mode(uuid,uuid[],text[],text[],text[],jsonb,integer)','EXECUTE') OR has_function_privilege($1,'public.conversation_chronology_map(uuid,uuid,text,text,text,text[],boolean)','EXECUTE')`, role).Scan(&inherited); err != nil {
			return err
		} else if inherited {
			return errors.New("conversation principal has inherited private bulk scope access")
		}
	}
	return nil
}
