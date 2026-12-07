-- Fixed source-bound classifier. A recognized marker is not migration readiness
-- or current identity authority. Consume only after psql exits successfully.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='500ms';
SET LOCAL idle_in_transaction_session_timeout='10s';

SELECT 1 / CASE WHEN current_user='postgres'
  AND current_database()=:'milvago_install_database'
  AND :'milvago_install_database' IN ('milvago','milvago_commercial')
  AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
  AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper)
  AND EXISTS(SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
    WHERE d.datname=current_database() AND r.rolname=current_database()||'_migration'
      AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication))
  AND EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname='public'
    AND n.nspowner IN (SELECT oid FROM pg_roles WHERE rolname IN ('pg_database_owner',current_database()||'_migration'))
    AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a
      WHERE a.privilege_type='CREATE' AND a.grantee NOT IN(n.nspowner,(SELECT datdba FROM pg_database WHERE datname=current_database()))))
  AND NOT EXISTS(SELECT 1 FROM pg_event_trigger)
  THEN 1 ELSE 0 END AS installation_schema_guard \gset

\if :{?milvago_install_native_support}
\else
\set milvago_install_native_support false
\endif
SELECT 1 / CASE WHEN :'milvago_install_native_support' IN ('true','false') THEN 1 ELSE 0 END AS installation_native_mode_guard \gset
\if :milvago_install_native_support
-- Use the same package provenance/ACL predicate as controlled native bootstrap.
-- A valid native package alone does not make a public application schema ready.
SELECT 1 / CASE WHEN EXISTS(
SELECT 1 FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)')
  WHERE e.extname='milvago_lockcheck' AND e.extversion='1.0' AND e.extowner=current_user::regrole
  AND e.extnamespace='pg_catalog'::regnamespace AND NOT e.extrelocatable
  AND e.extconfig IS NULL AND e.extcondition IS NULL
  AND p.pronamespace='pg_catalog'::regnamespace AND p.proowner=current_user::regrole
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
   WHERE a.grantee<>p.proowner AND NOT(a.grantee=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_database()||'_migration') AND a.grantor=p.proowner
    AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
) AND pg_catalog.has_function_privilege(
 (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_database()||'_migration'),
 pg_catalog.to_regprocedure('pg_catalog.milvago_advisory_lock_held(bigint,boolean)'), 'EXECUTE')
 THEN 1 ELSE 0 END AS installation_native_package_guard \gset
SELECT 1 / CASE WHEN pg_catalog.milvago_advisory_lock_held(0::bigint,true) IS NOT NULL
 THEN 1 ELSE 0 END AS installation_native_load_guard \gset
\endif

-- The base migration uses the same transaction lease. Classification cannot
-- authorize a later mutation; the installation controller must retain its fence.
SELECT pg_advisory_xact_lock_shared(726403210) \gset

SELECT NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname<>'public'
    AND nspname<>'information_schema' AND nspname !~ '^pg_')
  AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_type WHERE typnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_operator WHERE oprnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_opclass WHERE opcnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_opfamily WHERE opfnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_collation WHERE collnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_conversion WHERE connamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_ts_config WHERE cfgnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_ts_dict WHERE dictnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_ts_parser WHERE prsnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_ts_template WHERE tmplnamespace='public'::regnamespace)
  AND NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname<>'plpgsql'
    AND NOT(:'milvago_install_native_support'='true' AND extname='milvago_lockcheck'))
  AND NOT EXISTS(SELECT 1 FROM pg_default_acl)
  AND NOT EXISTS(SELECT 1 FROM pg_foreign_server)
  AND NOT EXISTS(SELECT 1 FROM pg_foreign_data_wrapper)
  AND NOT EXISTS(SELECT 1 FROM pg_publication)
  AND NOT EXISTS(SELECT 1 FROM pg_subscription)
  AND NOT EXISTS(SELECT 1 FROM pg_largeobject_metadata)
  AS installation_schema_empty \gset

\if :installation_schema_empty
  SELECT 'MILVAGO-DATABASE-SCHEMA/1 empty';
\else
  LOCK TABLE ONLY public.schema_migrations, ONLY public.app_config IN ACCESS SHARE MODE;
  SELECT 1 / CASE WHEN (
    SELECT count(*)=2 FROM pg_class c WHERE c.oid IN(to_regclass('public.schema_migrations'),to_regclass('public.app_config'))
      AND c.relowner=(SELECT datdba FROM pg_database WHERE datname=current_database())
      AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND c.relam=(SELECT oid FROM pg_am WHERE amname='heap')
      AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
  ) AND (
    SELECT count(*)=1 AND bool_and(attnum=1 AND attname='version' AND atttypid='pg_catalog.int4'::regtype
      AND attnotnull AND attgenerated='') FROM pg_attribute
    WHERE attrelid=to_regclass('public.schema_migrations') AND attnum>0 AND NOT attisdropped
  ) AND EXISTS(
    SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
    WHERE i.indrelid=to_regclass('public.schema_migrations') AND i.indisprimary AND i.indisunique AND i.indimmediate
      AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts=1 AND i.indnatts=1
      AND i.indexprs IS NULL AND i.indpred IS NULL AND i.indkey[0]=1 AND i.indoption[0]=0 AND i.indcollation[0]=0
      AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
      AND i.indclass[0]=(SELECT oid FROM pg_opclass WHERE opcname='int4_ops' AND opcnamespace='pg_catalog'::regnamespace
        AND opcmethod=(SELECT oid FROM pg_am WHERE amname='btree'))
  ) AND (
    SELECT count(*)=4 FROM pg_attribute a WHERE a.attrelid=to_regclass('public.app_config') AND a.attnum>0 AND NOT a.attisdropped
      AND a.attnotnull AND a.attgenerated=''
      AND ((a.attname='singleton' AND a.atttypid='pg_catalog.bool'::regtype)
        OR (a.attname='organization_id' AND a.atttypid='pg_catalog.uuid'::regtype)
        OR (a.attname='public_url' AND a.atttypid='pg_catalog.text'::regtype)
        OR (a.attname='public_url_confirmed' AND a.atttypid='pg_catalog.bool'::regtype))
  ) THEN 1 ELSE 0 END AS installation_schema_guard \gset

  WITH bounded AS MATERIALIZED(SELECT version FROM ONLY public.schema_migrations LIMIT 4097)
  SELECT 1 / CASE WHEN count(*) BETWEEN 2 AND 4096 AND min(version)>0
    AND bool_or(version=1) AND bool_or(version=2)
    -- Keep this source-bound ceiling aligned with the compiled runtime.
    AND max(version)<=2026110563 THEN 1 ELSE 0 END AS installation_schema_guard,
    max(version) AS installation_schema_version FROM bounded \gset
  WITH bounded AS MATERIALIZED(SELECT singleton FROM ONLY public.app_config LIMIT 2)
  SELECT 1 / CASE WHEN count(*)=1 AND bool_and(singleton) THEN 1 ELSE 0 END AS installation_schema_guard FROM bounded \gset
  SELECT 'MILVAGO-DATABASE-SCHEMA/1 recognized '||:'installation_schema_version';
\endif
COMMIT;
