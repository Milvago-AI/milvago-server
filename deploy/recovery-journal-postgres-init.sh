#!/bin/sh
set -eu
# Only install into a newly provisioned independent PostgreSQL cluster. This
# script deliberately refuses conflicting roles/databases rather than altering
# an existing application deployment or silently resetting its credentials.
: "${RECOVERY_JOURNAL_OWNER_PASSWORD:?Set the independent journal owner credential}"
: "${RECOVERY_JOURNAL_RUNTIME_PASSWORD:?Set the independent journal runtime credential}"
[ "${#RECOVERY_JOURNAL_OWNER_PASSWORD}" -ge 32 ] && [ "${#RECOVERY_JOURNAL_RUNTIME_PASSWORD}" -ge 32 ] &&
 [ "$RECOVERY_JOURNAL_OWNER_PASSWORD" != "$RECOVERY_JOURNAL_RUNTIME_PASSWORD" ] || {
 echo 'Recovery journal requires two distinct credentials of at least 32 characters' >&2
 exit 1
}
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
DO $guard$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_database WHERE datname NOT IN('postgres','template0','template1'))
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN('milvago_journal_owner','milvago_journal_runtime')) THEN
  RAISE EXCEPTION 'recovery journal bootstrap requires a fresh independent PostgreSQL cluster';
 END IF;
END $guard$;
SET password_encryption='scram-sha-256';
\getenv owner_password RECOVERY_JOURNAL_OWNER_PASSWORD
\getenv runtime_password RECOVERY_JOURNAL_RUNTIME_PASSWORD
CREATE ROLE milvago_journal_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 2 PASSWORD :'owner_password';
CREATE ROLE milvago_journal_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 4 PASSWORD :'runtime_password';
CREATE DATABASE milvago_recovery_journal OWNER milvago_journal_owner;
REVOKE ALL ON DATABASE milvago_recovery_journal FROM PUBLIC;
GRANT CONNECT ON DATABASE milvago_recovery_journal TO milvago_journal_runtime;
SQL
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname milvago_recovery_journal <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO milvago_journal_runtime;
SQL
