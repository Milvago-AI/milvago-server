package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_history.sql
var readmodelHistorySQL string

func initializePresenceHistory(ctx context.Context, tx pgx.Tx, principals ...string) error {
	if err := initializeBoundedReadMigration(ctx, tx, readmodelHistorySQL); err != nil {
		return err
	}
	return validatePresenceHistory(ctx, tx, principals...)
}

func validatePresenceHistory(ctx context.Context, tx pgx.Tx, principals ...string) error {
	for _, principal := range principals {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON public.readmodel_presence_history_epochs,public.readmodel_presence_history,public.readmodel_presence_history_rows,public.readmodel_presence_history_keys FROM `+pgx.Identifier{principal}.Sanitize()+`;
 REVOKE ALL ON FUNCTION public.bump_presence_history(uuid),public.current_presence_history(uuid,integer,integer),public.rebuild_presence_history(uuid,integer,integer),public.purge_presence_history(uuid,integer) FROM `+pgx.Identifier{principal}.Sanitize()); err != nil {
			return err
		}
	}
	for _, table := range []struct {
		name string
		keys []string
	}{
		{"readmodel_presence_history_epochs", []string{"organization_id"}},
		{"readmodel_presence_history", []string{"organization_id"}},
		{"readmodel_presence_history_rows", []string{"organization_id", "build", "device_id", "provider"}},
		{"readmodel_presence_history_keys", []string{"organization_id", "build", "device_id", "provider", "user_key"}},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$2)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indisunique
  AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=cardinality($3::text[])
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass('public.'||$2)`, principals, table.name, table.keys).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private presence history has incompatible ownership, security or keys")
		}
		if err := initializeFactLeafVacuum(ctx, tx, pgx.Identifier{"public", table.name}.Sanitize(), table.name); err != nil {
			return err
		}
	}
	for _, fk := range []struct {
		table, parent string
		keys, target  []string
	}{
		{"readmodel_presence_history_epochs", "organizations", []string{"organization_id"}, []string{"id"}},
		{"readmodel_presence_history", "organizations", []string{"organization_id"}, []string{"id"}},
		{"readmodel_presence_history_rows", "readmodel_presence_history", []string{"organization_id"}, []string{"organization_id"}},
		{"readmodel_presence_history_rows", "devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}},
		{"readmodel_presence_history_keys", "readmodel_presence_history", []string{"organization_id"}, []string{"organization_id"}},
		{"readmodel_presence_history_keys", "readmodel_presence_account_days", []string{"organization_id", "device_id", "source_day", "provider", "user_key"}, []string{"organization_id", "device_id", "bucket_start", "provider", "user_key"}},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass('public.'||$1) AND k.confrelid=to_regclass('public.'||$2)
 AND k.contype='f' AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=$4::text[])`, fk.table, fk.parent, fk.keys, fk.target).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private presence history has an incompatible erasure dependency")
		}
	}
	for _, column := range []struct {
		table, name, kind string
		required          bool
	}{
		{"readmodel_presence_history_epochs", "writer_xid", "xid8", true},
		{"readmodel_presence_history_epochs", "generation", "bigint", true},
		{"readmodel_presence_history", "built_xid", "xid8", false},
		{"readmodel_presence_history", "generation", "bigint", false},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=to_regclass('public.'||$1)
 AND a.attname=$2 AND a.atttypid=to_regtype($3) AND a.attnotnull=$4 AND NOT a.attisdropped)`, column.table, column.name, column.kind, column.required).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private presence history has an incompatible generation fence")
		}
	}
	for _, index := range []struct {
		name, table string
		columns     []string
	}{
		{"readmodel_presence_history_rows_device", "readmodel_presence_history_rows", []string{"organization_id", "device_id"}},
		{"readmodel_presence_history_keys_source", "readmodel_presence_history_keys", []string{"organization_id", "device_id", "source_day", "provider", "user_key"}},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND NOT i.indisunique AND am.amname='btree'
 AND i.indrelid=to_regclass('public.'||$2) AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=cardinality($3::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, index.name, index.table, index.columns).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private presence history has an incompatible erasure index")
		}
	}
	for _, signature := range []string{"bump_presence_history(uuid)", "current_presence_history(uuid,integer,integer)", "rebuild_presence_history(uuid,integer,integer)", "purge_presence_history(uuid,integer)"} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM unnest($2::text[]) r(role) WHERE has_function_privilege(r.role,p.oid,'EXECUTE'))
 FROM pg_proc p WHERE p.oid=to_regprocedure('public.'||$1)`, signature, principals).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private presence history function has excessive privileges")
		}
	}
	return nil
}
