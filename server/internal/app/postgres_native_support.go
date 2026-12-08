package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Installation authenticates the immutable native files as administrator. The
// migration principal admits their catalog and ABI before publishing a caller.
const postgresNativeSupportContract = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_extension e
 JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)')
 JOIN pg_catalog.pg_roles administrator ON administrator.oid=e.extowner
 WHERE e.extname='milvago_lockcheck' AND e.extversion='1.0' AND administrator.rolsuper
 AND pg_catalog.current_setting('server_version_num')::integer BETWEEN 190000 AND 199999
 AND e.extnamespace='pg_catalog'::regnamespace AND NOT e.extrelocatable
 AND e.extconfig IS NULL AND e.extcondition IS NULL
 AND p.pronamespace='pg_catalog'::regnamespace AND p.proowner=e.extowner
 AND p.prolang=(SELECT l.oid FROM pg_catalog.pg_language l WHERE l.lanname='c')
 AND p.prokind='f' AND NOT p.prosecdef AND p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.prosupport=0 AND p.procost=1 AND p.prorows=0
 AND p.pronargs=2 AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset
 AND p.proargnames IS NULL AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.proargdefaults IS NULL
 AND p.prorettype='pg_catalog.bool'::regtype AND p.proargtypes='20 16'::oidvector
 AND p.prosrc='milvago_advisory_lock_held' AND p.probin='milvago_lockcheck' AND p.proconfig IS NULL
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_depend d
  WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.objsubid=0
  AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.refobjid=e.oid AND d.refobjsubid=0 AND d.deptype='e')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_depend d
  WHERE d.refclassid='pg_catalog.pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
  AND NOT(d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.objsubid=0 AND d.refobjsubid=0))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
  WHERE a.grantee<>p.proowner AND NOT(a.grantee=current_user::regrole AND a.grantor=p.proowner
   AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
 AND NOT pg_catalog.has_function_privilege($1,p.oid,'EXECUTE')
 AND NOT pg_catalog.has_function_privilege($2,p.oid,'EXECUTE'))`

func validatePostgresNativeSupport(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	var valid bool
	if err := tx.QueryRow(ctx, postgresNativeSupportContract, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("identity binding requires admitted PostgreSQL native support")
	}
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.milvago_advisory_lock_held(0::bigint,true) IS NOT NULL`).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("PostgreSQL native support ABI is unavailable")
	}
	return nil
}
