\set ON_ERROR_STOP on
\unset projector_password
\getenv projector_password MILVAGO_PROJECTOR_PASSWORD
BEGIN;
SELECT :'projector_role' ~ '^[a-z_][a-z0-9_]{0,62}$' AS identifier_safe \gset
\if :identifier_safe
\else
 DO $reject$ BEGIN RAISE EXCEPTION 'Invalid projection role identifier' USING ERRCODE='22023'; END $reject$;
\endif
SELECT length(:'projector_password') BETWEEN 32 AND 128
 AND :'projector_password' ~ '^[A-Za-z0-9_-]+$' AS credential_safe \gset
\if :credential_safe
\else
 DO $reject$ BEGIN RAISE EXCEPTION 'Projection credentials must contain 32 to 128 URL-safe characters' USING ERRCODE='22023'; END $reject$;
\endif
SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=:'projector_role') AS role_exists,
 EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=:'projector_role' AND r.rolcanlogin
 AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.rolconnlimit BETWEEN 2 AND 4
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)) AS role_safe \gset
\if :role_exists
 \if :role_safe
 \else
  DO $reject$ BEGIN RAISE EXCEPTION 'The existing projection role must be an independent restricted login with a connection limit of 2 to 4' USING ERRCODE='42501'; END $reject$;
 \endif
\else
 CREATE ROLE :"projector_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT
 CONNECTION LIMIT 4 PASSWORD :'projector_password';
\endif
-- Existing credentials are preserved. The migration grants only model access;
-- this administrator step cannot make the worker an owner or a source writer.
GRANT CONNECT ON DATABASE :"database_name" TO :"projector_role";
COMMIT;
