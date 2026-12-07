package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Subjects belong to an identity-provider realm. Changing the unique key must
// preserve internal IDs, which historical business rows continue to reference.
func initializeHumanPrincipalNamespace(ctx context.Context, tx pgx.Tx) (resultErr error) {
	if tx == nil {
		return errors.New("principal namespace requires a storage-owner transaction")
	}
	var previousPath string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previousPath); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog,pg_temp',true)`); err != nil {
		return err
	}
	defer func() {
		_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path',$1,true)`, previousPath)
		if resultErr == nil {
			resultErr = err
		}
	}()
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.users IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil {
		return err
	}
	if !scoped {
		if _, err := tx.Exec(ctx, `ALTER TABLE public.users ADD CONSTRAINT users_realm_subject_key UNIQUE(realm,subject)`); err != nil {
			return err
		}
	}
	if legacy {
		if _, err := tx.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT users_subject_key`); err != nil {
			return err
		}
	}
	legacy, scoped, err = validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil {
		return err
	}
	if legacy || !scoped {
		return errors.New("principal namespace migration did not establish realm identity")
	}
	return nil
}

// Admission observes the same namespace contract without schema-owner authority,
// changing only transaction-local settings and rolling back the read-only view.
func requireRuntimeHumanPrincipalNamespace(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginDatabaseTxOptions(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)

	// Hold relation/policy definitions until this read-only admission transaction
	// ends. A DDL job cannot change a relation between two catalog reads.
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return err
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog,pg_temp',true)`); err != nil {
		return err
	}
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, false)
	if err != nil || legacy || !scoped {
		return errors.New("principal identity namespace migration is incomplete; resume MILVAGO_ROLE=migrate")
	}
	if err := validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return err
	}
	return validateHumanAuthorityPolicies(ctx, tx)
}

func validateHumanPrincipalNamespace(ctx context.Context, tx pgx.Tx, requireOwner bool) (bool, bool, error) {
	var safe, legacy, scoped bool
	err := tx.QueryRow(ctx, `WITH relation AS(
 SELECT c.* FROM pg_class c WHERE c.oid=to_regclass('public.users')
), keys AS(
 SELECT k.*,i.indisvalid,i.indisready,i.indisunique,i.indisprimary,i.indimmediate,i.indnkeyatts,i.indnatts,i.indexprs,i.indpred,
 (SELECT array_agg(a.attname::text ORDER BY v.n) FROM unnest(k.conkey) WITH ORDINALITY v(id,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=v.id) columns,
 (SELECT bool_and(co.opcnamespace='pg_catalog'::regnamespace AND co.opcname=CASE WHEN k.contype='p' THEN 'uuid_ops' ELSE 'text_ops' END)
 FROM unnest(i.indclass) op(id) JOIN pg_opclass co ON co.oid=op.id) builtin_ops,
 (SELECT bool_and(co.collisdeterministic) FROM unnest(i.indcollation) col(id) JOIN pg_collation co ON co.oid=col.id WHERE col.id<>0) deterministic,
 am.amname
 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid
 JOIN pg_class ix ON ix.oid=i.indexrelid JOIN pg_am am ON am.oid=ix.relam
 WHERE k.conrelid='public.users'::regclass AND k.contype IN('p','u')
)
 SELECT (NOT $1::boolean OR (current_user=session_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
	AND c.relowner=r.oid))
	AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass('public.organizations'))
	AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(a.atttypid='text'::regtype AND a.attnotnull AND a.attgenerated='' AND a.attidentity='')
 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname IN('realm','subject') AND NOT a.attisdropped)
 AND (SELECT count(*) BETWEEN 2 AND 3 AND bool_and(convalidated AND conenforced AND NOT condeferrable AND NOT condeferred
 AND indisvalid AND indisready AND indisunique AND indimmediate AND indexprs IS NULL AND indpred IS NULL
 AND indnkeyatts=cardinality(columns) AND indnatts=indnkeyatts AND builtin_ops AND coalesce(deterministic,true) AND amname='btree'
 AND CASE conname
 WHEN 'users_pkey' THEN contype='p' AND indisprimary AND columns=ARRAY['id']
 WHEN 'users_subject_key' THEN contype='u' AND NOT indisprimary AND columns=ARRAY['subject']
 WHEN 'users_realm_subject_key' THEN contype='u' AND NOT indisprimary AND columns=ARRAY['realm','subject']
 ELSE false END) FROM keys)
 AND NOT EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid=c.oid AND i.indisunique
 AND NOT EXISTS(SELECT 1 FROM keys k WHERE k.conindid=i.indexrelid)),
 EXISTS(SELECT 1 FROM keys WHERE conname='users_subject_key'),
 EXISTS(SELECT 1 FROM keys WHERE conname='users_realm_subject_key')
 FROM relation c JOIN pg_roles r ON r.rolname=current_user`, requireOwner).Scan(&safe, &legacy, &scoped)
	if err != nil {
		return false, false, err
	}
	if !safe || (!legacy && !scoped) {
		return false, false, errors.New("principal namespace has incompatible identity authority")
	}
	return legacy, scoped, nil
}
