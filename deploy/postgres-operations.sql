\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='20s';
SET LOCAL lock_timeout='500ms';
SET LOCAL idle_in_transaction_session_timeout='30s';
SET LOCAL client_min_messages=error;

-- This administrator-only step runs after the application migration. Never
-- invoke application-owned functions or select application data as superuser.
DO $guard$
DECLARE owner_oid oid; namespace_oid oid; observer_oid oid; installed record;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user AND r.rolsuper) THEN
  RAISE EXCEPTION 'PostgreSQL observability requires the database administrator' USING ERRCODE='42501';
 END IF;
 SELECT r.oid INTO STRICT owner_oid FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 IF current_setting('server_version_num')::integer NOT BETWEEN 180000 AND 189999
  OR current_setting('pg_stat_statements.track',true) IS DISTINCT FROM 'all'
  OR current_setting('pg_stat_statements.track_utility',true) IS DISTINCT FROM 'off'
  OR current_setting('track_io_timing')<>'on' OR current_setting('track_wal_io_timing')<>'on'
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname='organizations' AND c.relkind='r') THEN
  RAISE EXCEPTION 'PostgreSQL observability requires the prepared server and completed application migration' USING ERRCODE='22023';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('milvago/operations-bootstrap/v1',0));
 SELECT n.oid INTO namespace_oid FROM pg_catalog.pg_namespace n WHERE n.nspname='milvago_ops';
 IF namespace_oid IS NULL THEN
  EXECUTE pg_catalog.format('CREATE SCHEMA milvago_ops AUTHORIZATION %I',current_user);
  SELECT n.oid INTO STRICT namespace_oid FROM pg_catalog.pg_namespace n WHERE n.nspname='milvago_ops';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.oid=namespace_oid AND n.nspowner=owner_oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL
    pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a
    WHERE n.oid=namespace_oid AND a.privilege_type='CREATE' AND a.grantee<>owner_oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.pronamespace=namespace_oid AND p.proowner<>owner_oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_class c WHERE c.relnamespace=namespace_oid AND c.relowner<>owner_oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
    CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
    WHERE c.relnamespace=namespace_oid AND g.grantee<>owner_oid) THEN
  RAISE EXCEPTION 'PostgreSQL observability namespace has incompatible ownership or grants' USING ERRCODE='42501';
 END IF;
 SELECT r.oid INTO observer_oid FROM pg_catalog.pg_roles r WHERE r.rolname='milvago_observer';
 IF observer_oid IS NULL THEN
  BEGIN
   CREATE ROLE milvago_observer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
  SELECT r.oid INTO STRICT observer_oid FROM pg_catalog.pg_roles r WHERE r.rolname='milvago_observer';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.oid=observer_oid
    AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls))
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=observer_oid)
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname IN
    ('milvago_runtime','milvago_projector','milvago_migration','milvago_commercial_runtime','milvago_commercial_projector','milvago_commercial_migration')
    AND (pg_catalog.pg_has_role(r.oid,observer_oid,'MEMBER') OR pg_catalog.pg_has_role(r.oid,owner_oid,'MEMBER'))) THEN
  RAISE EXCEPTION 'PostgreSQL observability role has incompatible privileges or application membership' USING ERRCODE='42501';
 END IF;
 SELECT e.extnamespace,e.extowner,e.extversion INTO installed FROM pg_catalog.pg_extension e WHERE e.extname='pg_stat_statements';
 IF NOT FOUND THEN
  CREATE EXTENSION pg_stat_statements WITH SCHEMA milvago_ops VERSION '1.12';
 ELSE
  IF installed.extnamespace<>namespace_oid OR installed.extowner<>owner_oid OR installed.extversion NOT IN ('1.11','1.12') THEN
   RAISE EXCEPTION 'PostgreSQL statement statistics have an incompatible installation' USING ERRCODE='42501';
  END IF;
  IF installed.extversion='1.11' THEN ALTER EXTENSION pg_stat_statements UPDATE TO '1.12'; END IF;
 END IF;
 -- A custom GUC placeholder alone does not prove the shared module is active.
 PERFORM 1 FROM milvago_ops.pg_stat_statements(false) LIMIT 1;
END $guard$;

-- showtext=false is intentional even for the definer: callers get fingerprints
-- and costs, never representative SQL, literals, client addresses or identities.
CREATE OR REPLACE FUNCTION milvago_ops.statement_metrics()
RETURNS TABLE(queryid bigint,userid oid,toplevel boolean,calls bigint,rows bigint,
 total_exec_time double precision,mean_exec_time double precision,max_exec_time double precision,
 plans bigint,total_plan_time double precision,shared_blks_hit bigint,shared_blks_read bigint,
 temp_blks_read bigint,temp_blks_written bigint,shared_blk_read_time double precision,
 shared_blk_write_time double precision,temp_blk_read_time double precision,temp_blk_write_time double precision,
 wal_bytes numeric,stats_since timestamptz)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $statements$
 SELECT s.queryid,s.userid,s.toplevel,s.calls,s.rows,s.total_exec_time,s.mean_exec_time,s.max_exec_time,
 s.plans,s.total_plan_time,s.shared_blks_hit,s.shared_blks_read,s.temp_blks_read,s.temp_blks_written,
 s.shared_blk_read_time,s.shared_blk_write_time,s.temp_blk_read_time,s.temp_blk_write_time,s.wal_bytes,s.stats_since
 FROM milvago_ops.pg_stat_statements(false) s
 WHERE s.dbid=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()) AND s.calls>0
$statements$;

CREATE OR REPLACE FUNCTION milvago_ops.io_metrics() RETURNS SETOF pg_catalog.pg_stat_io
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $io$
 SELECT s.* FROM pg_catalog.pg_stat_io s
$io$;

CREATE OR REPLACE FUNCTION milvago_ops.wal_metrics()
RETURNS TABLE(wal_records bigint,wal_fpi bigint,wal_bytes numeric,wal_buffers_full bigint,wal_directory_bytes bigint,stats_reset timestamptz)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $wal$
 SELECT s.wal_records,s.wal_fpi,s.wal_bytes,s.wal_buffers_full,
 coalesce((SELECT sum(f.size)::bigint FROM pg_catalog.pg_ls_waldir() f),0),s.stats_reset FROM pg_catalog.pg_stat_wal s
$wal$;

CREATE OR REPLACE FUNCTION milvago_ops.wait_metrics()
RETURNS TABLE(state text,wait_event_type text,wait_event text,sessions bigint,oldest_transaction_seconds double precision)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $waits$
 SELECT s.state,s.wait_event_type,s.wait_event,count(*)::bigint,
 greatest(coalesce(max(extract(epoch FROM pg_catalog.clock_timestamp()-s.xact_start))::double precision,0),0)
 FROM pg_catalog.pg_stat_activity s
 WHERE s.datid=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database())
 GROUP BY s.state,s.wait_event_type,s.wait_event
$waits$;

CREATE OR REPLACE FUNCTION milvago_ops.table_metrics()
RETURNS TABLE(schema_name name,table_name name,relation_bytes bigint,live_tuples bigint,dead_tuples bigint,
 last_autovacuum timestamptz,last_autoanalyze timestamptz,inserts bigint,updates bigint,deletes bigint,seq_scan bigint,idx_scan bigint)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $tables$
 SELECT s.schemaname,s.relname,pg_catalog.pg_total_relation_size(s.relid),s.n_live_tup,s.n_dead_tup,
 s.last_autovacuum,s.last_autoanalyze,s.n_tup_ins,s.n_tup_upd,s.n_tup_del,s.seq_scan,coalesce(s.idx_scan,0)
 FROM pg_catalog.pg_stat_user_tables s WHERE s.schemaname IN ('public','milvago_storage')
$tables$;

-- Extension updates can restore PUBLIC grants. Seal the entire owned namespace
-- again in this transaction, then grant only the fixed, text-free entry points.
DO $permissions$
DECLARE namespace_oid oid; owner_oid oid; actor record;
BEGIN
 SELECT n.oid,n.nspowner INTO STRICT namespace_oid,owner_oid FROM pg_catalog.pg_namespace n WHERE n.nspname='milvago_ops';
 FOR actor IN
  SELECT DISTINCT r.rolname FROM (
   SELECT a.grantee FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a WHERE n.oid=namespace_oid
   UNION ALL
   SELECT a.grantee FROM pg_catalog.pg_proc p CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a WHERE p.pronamespace=namespace_oid
   UNION ALL
   SELECT a.grantee FROM pg_catalog.pg_class c CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a WHERE c.relnamespace=namespace_oid
  ) grants JOIN pg_catalog.pg_roles r ON r.oid=grants.grantee WHERE r.oid<>owner_oid
 LOOP
  EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA milvago_ops FROM %I',actor.rolname);
  EXECUTE pg_catalog.format('REVOKE ALL ON ALL TABLES IN SCHEMA milvago_ops FROM %I',actor.rolname);
  EXECUTE pg_catalog.format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA milvago_ops FROM %I',actor.rolname);
 END LOOP;
 REVOKE ALL ON SCHEMA milvago_ops FROM PUBLIC;
 REVOKE ALL ON ALL TABLES IN SCHEMA milvago_ops FROM PUBLIC;
 REVOKE ALL ON ALL FUNCTIONS IN SCHEMA milvago_ops FROM PUBLIC;
 GRANT USAGE ON SCHEMA milvago_ops TO milvago_observer;
 GRANT EXECUTE ON FUNCTION milvago_ops.statement_metrics(),milvago_ops.io_metrics(),milvago_ops.wal_metrics(),
  milvago_ops.wait_metrics(),milvago_ops.table_metrics() TO milvago_observer;
 EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO milvago_observer',pg_catalog.current_database());
END $permissions$;
COMMIT;
SELECT 'MILVAGO-POSTGRES-OPERATIONS/1 ready';
