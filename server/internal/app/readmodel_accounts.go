package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_accounts.sql
var readmodelAccountsSQL string

//go:embed readmodel_accounts_publish.sql
var readmodelAccountsPublishSQL string

//go:embed readmodel_accounts_refresh.sql
var readmodelAccountsRefreshSQL string

//go:embed readmodel_accounts_reads.sql
var readmodelAccountsReadsSQL string

//go:embed readmodel_accounts_maintenance.sql
var readmodelAccountsMaintenanceSQL string

// Account sets retain opaque identity links, so their storage is private even
// to the projector. Only owner functions may publish or aggregate these keys.
func initializeReadmodelAccounts(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	tables := []struct {
		name, parent string
		keys         []string
	}{
		{"readmodel_presence_account_buckets", "readmodel_presence_buckets", []string{"organization_id", "device_id", "bucket_start"}},
		{"readmodel_presence_account_hours", "readmodel_presence_account_buckets", []string{"organization_id", "device_id", "bucket_start", "provider", "user_key"}},
		{"readmodel_presence_account_day_buckets", "readmodel_presence_day_buckets", []string{"organization_id", "device_id", "bucket_start"}},
		{"readmodel_presence_account_days", "readmodel_presence_account_day_buckets", []string{"organization_id", "device_id", "bucket_start", "provider", "user_key"}},
	}
	existing := map[string]bool{}
	for _, table := range tables {
		for n := range 16 {
			name := fmt.Sprintf("%s_h%02d", table.name, n)
			var found bool
			if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage."+name).Scan(&found); err != nil {
				return err
			}
			existing[name] = found
		}
	}
	if err := initializeBoundedReadMigration(ctx, tx, readmodelAccountsSQL); err != nil {
		return err
	}
	var cutoffSafe bool
	if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.prorettype='timestamptz'::regtype AND NOT p.proretset AND p.prokind='f' AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) IS TRUE
 FROM pg_proc p WHERE p.oid='public.effective_identity_read_cutoff(uuid,timestamptz)'::regprocedure`).Scan(&cutoffSafe); err != nil {
		return err
	}
	if !cutoffSafe {
		return errors.New("private identity cutoff helper has incompatible authority")
	}
	for _, table := range tables {
		qualified := pgx.Identifier{"public", table.name}.Sanitize()
		for _, principal := range []string{runtimeRole} {
			if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+pgx.Identifier{principal}.Sanitize()); err != nil {
				return err
			}
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$2)
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=cardinality($3::text[])
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid=to_regclass($4)
  AND k.conparentid=0 AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','bucket_start']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id','bucket_start'])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass('public.'||$2)`, []string{runtimeRole}, table.name, table.keys, "public."+table.parent).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private account model has incompatible ownership, security or keys")
		}
		for n := range 16 {
			name := fmt.Sprintf("%s_h%02d", table.name, n)
			leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
			for _, principal := range []string{runtimeRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+pgx.Identifier{principal}.Sanitize()); err != nil {
					return err
				}
			}
			if !existing[name] {
				if err := initializeFactLeafVacuum(ctx, tx, leaf, table.name); err != nil {
					return err
				}
			}
			if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($3)) AND pg_get_expr(c.relpartbound,c.oid)=$4
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($2)`, []string{runtimeRole}, leaf, qualified, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&valid); err != nil {
				return err
			} else if !valid {
				return errors.New("private account leaf has incompatible ownership, security or bounds")
			}
		}
	}
	for _, index := range []struct {
		name, table string
		columns     []string
		keys        int
	}{
		{"readmodel_presence_account_buckets_expiry", "readmodel_presence_account_buckets", []string{"organization_id", "valid_until", "device_id", "bucket_start"}, 4},
		{"readmodel_presence_account_buckets_policy", "readmodel_presence_account_buckets", []string{"organization_id", "identity_days", "device_id", "bucket_start"}, 4},
		{"readmodel_presence_account_hours_expiry", "readmodel_presence_account_hours", []string{"organization_id", "last_seen", "device_id", "bucket_start", "provider", "user_key"}, 6},
		{"readmodel_presence_account_days_expiry", "readmodel_presence_account_days", []string{"organization_id", "last_seen", "device_id", "bucket_start", "provider", "user_key"}, 6},
		{"readmodel_presence_account_day_buckets_window", "readmodel_presence_account_day_buckets", []string{"organization_id", "bucket_start", "device_id", "identity_days", "valid_until"}, 3},
		{"readmodel_presence_account_days_window", "readmodel_presence_account_days", []string{"organization_id", "bucket_start", "device_id", "provider", "user_key", "last_seen"}, 3},
	} {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT i.indisvalid AND i.indisready AND NOT i.indisunique AND am.amname='btree'
 AND i.indrelid=to_regclass('public.'||$2) AND i.indnkeyatts=$4::integer AND i.indnatts=cardinality($3::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, index.name, index.table, index.columns, index.keys).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private account index has an incompatible definition")
		}
	}
	if err := initializePresenceHistory(ctx, tx, runtimeRole); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelAccountsPublishSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelAccountsRefreshSQL); err != nil {
		return err
	}
	var stateColumns int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE m.mode='t') FROM pg_proc p
 CROSS JOIN LATERAL unnest(p.proargmodes) m(mode)
 WHERE p.oid=to_regprocedure('public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])')`).Scan(&stateColumns); err != nil {
		return err
	}
	if stateColumns == 8 || stateColumns == 10 {
		// This owner-only helper has no stored data. PostgreSQL cannot replace
		// its table return type in place; keep unknown dependencies protected.
		var owned bool
		if err := tx.QueryRow(ctx, `SELECT proowner=current_user::regrole FROM pg_proc
 WHERE oid='public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])'::regprocedure`).Scan(&owned); err != nil {
			return err
		} else if !owned {
			return errors.New("private platform helper is not owned by the storage principal")
		}
		if _, err := tx.Exec(ctx, `DROP FUNCTION public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) RESTRICT`); err != nil {
			return err
		}
	} else if stateColumns != 0 && stateColumns != 11 {
		return errors.New("private platform helper has an incompatible return shape")
	}
	if _, err := tx.Exec(ctx, readmodelAccountsReadsSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, readmodelAccountsMaintenanceSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer),public.rebuild_presence_account_days(uuid,uuid[],timestamptz,integer),public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[]) FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`;
 GRANT EXECUTE ON FUNCTION public.read_presence_platforms(uuid,timestamptz,timestamptz,integer,integer,text[]),public.purge_readmodel_account_keys(uuid,integer,integer),public.erase_subject_facts_with_readmodels(uuid,uuid) TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	var exposed bool
	if err := tx.QueryRow(ctx, `SELECT has_function_privilege($1,'public.rebuild_presence_account_hours(uuid,uuid[],timestamptz[],integer)','EXECUTE') OR has_function_privilege($1,'public.rebuild_presence_account_days(uuid,uuid[],timestamptz,integer)','EXECUTE') OR has_function_privilege($1,'public.read_presence_platform_state(uuid,timestamptz,timestamptz,integer,integer,text[])','EXECUTE')`, runtimeRole).Scan(&exposed); err != nil {
		return err
	} else if exposed {
		return errors.New("API principal has inherited private account publication authority")
	}
	return nil
}
