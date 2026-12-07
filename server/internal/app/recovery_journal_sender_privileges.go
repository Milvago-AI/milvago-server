package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryJournalSenderRole = "milvago_recovery_sender"

func initializeRecoveryJournalSenderPrivileges(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp`); err != nil {
		return err
	}
	if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.rolconnlimit BETWEEN 1 AND 2 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND NOT has_database_privilege(r.oid,current_database(),'CREATE') AND NOT has_schema_privilege(r.oid,'public','CREATE')
 AND NOT pg_has_role(r.oid,current_user::regrole,'MEMBER') FROM pg_roles r WHERE r.rolname=$1`, recoveryJournalSenderRole).Scan(&safe); err != nil || !safe {
		return errors.New("recovery sender principal is not isolated")
	}
	if _, err = tx.Exec(ctx, `CREATE OR REPLACE FUNCTION public.recovery_journal_instance_matches(wanted text) RETURNS boolean
 LANGUAGE sql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $match$
 SELECT coalesce((SELECT c.instance=wanted FROM public.recovery_journal_checkpoint c WHERE c.singleton),false)
 $match$;
 REVOKE ALL ON FUNCTION public.recovery_journal_instance_matches(text) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.recovery_journal_instance_matches(text) TO milvago_recovery_sender;
 GRANT SELECT ON public.recovery_journal_intents TO milvago_recovery_sender;
 GRANT UPDATE(record,record_hash,sequence) ON public.recovery_journal_intents TO milvago_recovery_sender;
 GRANT SELECT,INSERT ON public.recovery_journal_profile_rejections TO milvago_recovery_sender`); err != nil {
		return err
	}
	if err = validateRecoveryJournalSenderAuthority(ctx, tx, false); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validateRecoveryJournalSenderPrincipal(ctx context.Context, tx pgx.Tx) error {
	return validateRecoveryJournalSenderAuthority(ctx, tx, true)
}

func validateRecoveryJournalSenderAuthority(ctx context.Context, tx pgx.Tx, runtime bool) error {
	var safe bool
	err := tx.QueryRow(ctx, `SELECT (NOT $2::boolean OR(current_user=session_user AND current_user=$1)) AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.rolconnlimit BETWEEN 1 AND 2 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit') IN('on','remote_apply')
 AND NOT has_database_privilege(r.oid,current_database(),'CREATE') AND NOT has_schema_privilege(r.oid,'public','CREATE')
 AND has_table_privilege(r.oid,'public.recovery_journal_intents','SELECT')
	AND has_table_privilege(r.oid,'public.recovery_journal_profile_rejections','SELECT')
	AND has_table_privilege(r.oid,'public.recovery_journal_profile_rejections','INSERT')
 AND (SELECT count(*)=3 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a
 WHERE x.attrelid='public.recovery_journal_intents'::regclass AND a.grantee=r.oid AND a.privilege_type='UPDATE'
 AND NOT a.is_grantable AND x.attname IN('record','record_hash','sequence'))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname<>'information_schema' AND n.nspname!~'^pg_'
 AND c.relkind IN('r','p','v','m','f','S') AND (c.relowner=r.oid
 OR EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,c.relowner))) a
 WHERE a.grantee IN(0,r.oid) AND NOT(c.oid='public.recovery_journal_intents'::regclass AND a.grantee=r.oid AND a.privilege_type='SELECT' AND NOT a.is_grantable)
 AND NOT(c.oid='public.recovery_journal_profile_rejections'::regclass AND a.grantee=r.oid AND a.privilege_type IN('SELECT','INSERT') AND NOT a.is_grantable))
 OR EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee IN(0,r.oid)
 AND NOT(c.oid='public.recovery_journal_intents'::regclass AND a.grantee=r.oid AND x.attname IN('record','record_hash','sequence')
 AND a.privilege_type='UPDATE' AND NOT a.is_grantable))))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname<>'information_schema' AND n.nspname!~'^pg_' AND p.prosecdef
 AND p.oid<>to_regprocedure('public.recovery_journal_instance_matches(text)') AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.recovery_journal_instance_matches(text)')
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.recovery_journal_checkpoint'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u' AND p.prorettype='boolean'::regtype
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND has_function_privilege(r.oid,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=r.oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 FROM pg_roles r WHERE r.rolname=$1`, recoveryJournalSenderRole, runtime).Scan(&safe)
	if err != nil || !safe {
		return errors.New("recovery sender has excessive or incompatible authority")
	}
	return nil
}
