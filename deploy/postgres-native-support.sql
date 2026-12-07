-- The controlled bootstrap administrator runs this standalone transaction after
-- validating the read-only native bundle, before application migrations.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Preserve stricter operator limits, and arm the statement timer before the DO.
SELECT CASE WHEN s.setting::bigint BETWEEN 1 AND 2000 THEN current_setting('lock_timeout')
 ELSE '2000ms' END AS lock_timeout FROM pg_catalog.pg_settings s WHERE s.name='lock_timeout'
\gset milvago_native_
SELECT CASE WHEN s.setting::bigint BETWEEN 1 AND 5000 THEN current_setting('statement_timeout')
 ELSE '5000ms' END AS statement_timeout FROM pg_catalog.pg_settings s WHERE s.name='statement_timeout'
\gset milvago_native_
SET LOCAL lock_timeout=:'milvago_native_lock_timeout';
SET LOCAL statement_timeout=:'milvago_native_statement_timeout';
SET LOCAL check_function_bodies=on;
\if :{?milvago_native_managed}
\else
\set milvago_native_managed false
\endif
SELECT pg_catalog.set_config('milvago.native_support_managed',:'milvago_native_managed',true) AS mode_value
\gset milvago_native_
\if :{?milvago_native_migration_role}
\else
\set milvago_native_migration_role milvago_migration
\endif
\if :{?milvago_native_runtime_role}
\else
\set milvago_native_runtime_role milvago_runtime
\endif
\if :{?milvago_native_projector_role}
\else
\set milvago_native_projector_role milvago_projector
\endif
SELECT pg_catalog.set_config('milvago.native_migration_role',:'milvago_native_migration_role',true) AS migration_role,
 pg_catalog.set_config('milvago.native_runtime_role',:'milvago_native_runtime_role',true) AS runtime_role,
 pg_catalog.set_config('milvago.native_projector_role',:'milvago_native_projector_role',true) AS projector_role
\gset milvago_native_

DO $native_support$
DECLARE migration_oid oid; extension_oid oid; function_oid oid; administrator_oid oid; managed text;
 migration_name text; runtime_name text; projector_name text;
BEGIN
 SELECT r.oid INTO administrator_oid FROM pg_catalog.pg_roles r
 WHERE r.rolname=current_user AND r.rolsuper;
 IF administrator_oid IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='native PostgreSQL bootstrap requires its administrator';
 END IF;
 IF current_setting('server_version_num')::integer NOT BETWEEN 180007 AND 189999 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native PostgreSQL support requires a qualified PostgreSQL 18 server';
 END IF;
 migration_name:=pg_catalog.current_setting('milvago.native_migration_role');
 runtime_name:=pg_catalog.current_setting('milvago.native_runtime_role');
 projector_name:=pg_catalog.current_setting('milvago.native_projector_role');
 IF migration_name!~'^[a-z_][a-z0-9_]{0,62}$' OR runtime_name!~'^[a-z_][a-z0-9_]{0,62}$'
 OR projector_name!~'^[a-z_][a-z0-9_]{0,62}$' OR migration_name=runtime_name
 OR migration_name=projector_name OR runtime_name=projector_name THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='native PostgreSQL role coordinates are invalid';
 END IF;
 SELECT r.oid INTO migration_oid FROM pg_catalog.pg_roles r
 WHERE r.rolname=migration_name AND r.rolcanlogin AND NOT r.rolsuper
 AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls;
 IF migration_oid IS NULL OR pg_catalog.pg_has_role(migration_oid,administrator_oid,'MEMBER') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='native PostgreSQL migration role is incompatible';
 END IF;
 managed:=current_setting('milvago.native_support_managed');
 IF managed NOT IN('true','false') THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='native PostgreSQL managed mode is invalid';
 END IF;
 IF managed='true' THEN
  -- Login-specific defaults override database defaults. Refuse a conflicting
  -- deployment instead of accepting a bundle that application sessions cannot load.
  IF EXISTS(
   SELECT 1 FROM pg_catalog.pg_db_role_setting s
   CROSS JOIN LATERAL pg_catalog.unnest(s.setconfig) c(value)
   WHERE s.setdatabase IN(0,(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=current_database()))
   AND s.setrole=ANY(ARRAY[migration_oid,pg_catalog.to_regrole(runtime_name)::oid,pg_catalog.to_regrole(projector_name)::oid])
   AND ((c.value LIKE 'extension_control_path=%' AND c.value<>'extension_control_path=/opt/milvago/postgres:$system')
    OR (c.value LIKE 'dynamic_library_path=%' AND c.value<>'dynamic_library_path=/opt/milvago/postgres/extension:$libdir'))
  ) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native PostgreSQL login library defaults conflict with the managed bundle';
  END IF;
  -- These paths contain only the administrator-validated, read-only bundle.
  PERFORM pg_catalog.set_config('extension_control_path','/opt/milvago/postgres:$system',true);
  PERFORM pg_catalog.set_config('dynamic_library_path','/opt/milvago/postgres/extension:$libdir',true);
 END IF;

 SELECT e.oid INTO extension_oid FROM pg_catalog.pg_extension e WHERE e.extname='milvago_lockcheck';
 IF extension_oid IS NULL THEN
  IF pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)') IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native PostgreSQL function requires explicit admission';
  END IF;
  EXECUTE 'CREATE EXTENSION milvago_lockcheck WITH SCHEMA pg_catalog VERSION ''1.0''';
  SELECT e.oid INTO extension_oid FROM pg_catalog.pg_extension e WHERE e.extname='milvago_lockcheck';
 END IF;

 function_oid:=pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)');
 IF NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_proc p ON p.oid=function_oid
  WHERE e.oid=extension_oid AND e.extversion='1.0' AND e.extowner=administrator_oid
  AND e.extnamespace='pg_catalog'::regnamespace AND NOT e.extrelocatable
  AND e.extconfig IS NULL AND e.extcondition IS NULL
  AND p.pronamespace='pg_catalog'::regnamespace AND p.proowner=administrator_oid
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
  AND NOT EXISTS(
   SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
   WHERE a.grantee<>p.proowner AND NOT(a.grantee=migration_oid AND a.grantor=p.proowner
    AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native PostgreSQL extension has incompatible provenance or privileges';
 END IF;

 -- Force a native load/ABI check even if an operator disabled body validation
 -- before this transaction. The probe only reads this backend's ownership.
 PERFORM pg_catalog.milvago_advisory_lock_held(0::bigint,true);
 EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint,boolean) TO %I',migration_name);
 IF managed='true' THEN
  -- Database defaults reach new backends without replacing operator startup
  -- flags or changing the independent identity cluster.
  EXECUTE pg_catalog.format('ALTER DATABASE %I SET extension_control_path TO %L',
   current_database(),'/opt/milvago/postgres:$system');
  EXECUTE pg_catalog.format('ALTER DATABASE %I SET dynamic_library_path TO %L',
   current_database(),'/opt/milvago/postgres/extension:$libdir');
 END IF;
END $native_support$;
COMMIT;
