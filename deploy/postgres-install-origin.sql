-- Fixed psql input: -X -w -qAt -v ON_ERROR_STOP=1, peer postgres.
-- Require -v milvago_install_database=<edition database> as well as matching -d.
-- One bounded public frame only. This snapshot cannot authorize recovery traffic.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='500ms';
SET LOCAL idle_in_transaction_session_timeout='10s';

SELECT 1 / CASE WHEN current_user='postgres'
  AND current_database()=:'milvago_install_database'
  AND :'milvago_install_database' IN ('milvago','milvago_commercial')
  AND current_setting('server_version_num')::integer BETWEEN 190000 AND 199999
  AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper)
  THEN 1 ELSE 0 END AS installation_origin_guard \gset

SELECT to_regclass('public.app_config') IS NOT NULL AS installation_origin_exists \gset
\if :installation_origin_exists
  -- READ COMMITTED makes the catalog check below observe the object actually
  -- locked, even if DDL replaced it after the existence check. ONLY bounds locks.
  LOCK TABLE ONLY public.app_config IN ACCESS SHARE MODE;
  SELECT 1 / CASE WHEN EXISTS (
    SELECT 1 FROM pg_catalog.pg_class AS c
    WHERE c.oid=to_regclass('public.app_config') AND c.relkind='r' AND c.relpersistence='p'
      AND c.relam=(SELECT oid FROM pg_catalog.pg_am WHERE amname='heap')
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
      AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a
        WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
          AND a.attnotnull AND a.attgenerated=''
          AND ((a.attname='singleton' AND a.atttypid='pg_catalog.bool'::regtype)
            OR (a.attname='public_url' AND a.atttypid='pg_catalog.text'::regtype)
            OR (a.attname='public_url_confirmed' AND a.atttypid='pg_catalog.bool'::regtype)))=3
  ) THEN 1 ELSE 0 END AS installation_origin_guard \gset

  WITH bounded AS MATERIALIZED (
    SELECT singleton, public_url_confirmed,
      CASE WHEN public_url_confirmed AND octet_length(public_url) BETWEEN 1 AND 2048
        THEN public_url ELSE NULL END AS origin
    FROM ONLY public.app_config LIMIT 2
  ), summary AS (
    SELECT count(*) AS rows, bool_and(singleton) AS singleton,
      bool_and(public_url_confirmed) AS confirmed, min(origin) AS origin FROM bounded
  )
  SELECT CASE WHEN rows=0 THEN 'MILVAGO-DATABASE-ORIGIN/1 unconfirmed'
    WHEN rows=1 AND singleton AND NOT confirmed THEN 'MILVAGO-DATABASE-ORIGIN/1 unconfirmed'
    WHEN rows=1 AND singleton AND confirmed AND origin IS NOT NULL
      THEN 'MILVAGO-DATABASE-ORIGIN/1 confirmed ' || origin
    ELSE 'MILVAGO-DATABASE-ORIGIN/1 invalid' END FROM summary;
\else
  SELECT 'MILVAGO-DATABASE-ORIGIN/1 uninitialized';
\endif
COMMIT;
