\echo Use "CREATE EXTENSION milvago_lockcheck" to load this file. \quit

CREATE FUNCTION pg_catalog.milvago_advisory_lock_held(bigint, boolean)
RETURNS boolean
AS 'MODULE_PATHNAME', 'milvago_advisory_lock_held'
LANGUAGE C VOLATILE STRICT SECURITY INVOKER PARALLEL UNSAFE;

REVOKE ALL ON FUNCTION pg_catalog.milvago_advisory_lock_held(bigint, boolean)
FROM PUBLIC;
