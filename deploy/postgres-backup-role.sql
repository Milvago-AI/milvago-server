-- Run in the application database as cluster administrator, before enabling
-- backups. No application table access, replication, or server-file SQL role.
-- Socket authentication and filesystem access belong to the backup profile.
BEGIN;
SET LOCAL search_path=pg_catalog;
DO $backup$
DECLARE
  backup_oid oid;
  settings_oid oid := 'pg_read_all_settings'::pg_catalog.regrole;
  database_oid oid;
  allowed_functions oid[] := ARRAY[
    'pg_catalog.pg_backup_start(text,boolean)'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_backup_stop(boolean)'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_switch_wal()'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_create_restore_point(text)'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_control_system()'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_control_checkpoint()'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_control_init()'::pg_catalog.regprocedure::oid,
    'pg_catalog.pg_control_recovery()'::pg_catalog.regprocedure::oid
  ];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper)
     OR pg_catalog.current_setting('server_version_num')::integer NOT BETWEEN 180000 AND 189999 THEN
    RAISE EXCEPTION 'Backup role installation requires a PostgreSQL 18 cluster administrator';
  END IF;
  SELECT oid INTO database_oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database();
  SELECT oid INTO backup_oid FROM pg_catalog.pg_roles WHERE rolname='milvago_backup';
  IF backup_oid IS NULL THEN
    CREATE ROLE milvago_backup LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOBYPASSRLS NOREPLICATION CONNECTION LIMIT 2 PASSWORD NULL;
    SELECT oid INTO backup_oid FROM pg_catalog.pg_roles WHERE rolname='milvago_backup';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_authid
    WHERE oid=backup_oid AND rolcanlogin AND rolinherit AND NOT rolsuper
      AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolreplication
      AND rolconnlimit=2 AND rolpassword IS NULL
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members
    WHERE roleid=backup_oid OR (member=backup_oid AND (roleid<>settings_oid OR admin_option))
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_database d, pg_catalog.aclexplode(d.datacl) a
    WHERE d.oid=database_oid AND a.grantee=backup_oid
      AND (a.privilege_type<>'CONNECT' OR a.is_grantable)
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc p, pg_catalog.aclexplode(p.proacl) a
    WHERE p.oid=ANY(allowed_functions) AND a.grantee=backup_oid AND a.is_grantable
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_shdepend
    WHERE refclassid='pg_catalog.pg_authid'::pg_catalog.regclass AND refobjid=backup_oid
      AND deptype IN ('o','a','i')
      AND NOT (
        deptype='a' AND (
          (classid='pg_catalog.pg_proc'::pg_catalog.regclass AND dbid=database_oid AND objid=ANY(allowed_functions))
          OR (classid='pg_catalog.pg_database'::pg_catalog.regclass AND dbid=0 AND objid=database_oid)
        )
      )
  ) THEN
    RAISE EXCEPTION 'Existing backup role has unexpected privileges or ownership';
  END IF;
  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO milvago_backup',pg_catalog.current_database());
END
$backup$;
GRANT pg_read_all_settings TO milvago_backup;
GRANT EXECUTE ON FUNCTION
  pg_catalog.pg_backup_start(text,boolean), pg_catalog.pg_backup_stop(boolean),
  pg_catalog.pg_switch_wal(), pg_catalog.pg_create_restore_point(text),
  pg_catalog.pg_control_system(), pg_catalog.pg_control_checkpoint(),
  pg_catalog.pg_control_init(), pg_catalog.pg_control_recovery()
TO milvago_backup;
COMMIT;
