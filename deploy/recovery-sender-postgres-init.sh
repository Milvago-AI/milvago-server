#!/bin/sh
set -eu
# Run once against the application's PostgreSQL cluster, never the independent
# journal cluster. An existing role is refused rather than silently re-keyed.
: "${RECOVERY_SENDER_PASSWORD:?Set the dedicated sender credential}"
[ "${#RECOVERY_SENDER_PASSWORD}" -ge 32 ] || {
 echo 'Recovery sender requires a credential of at least 32 characters' >&2
 exit 1
}
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
DO $guard$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_database WHERE datname='milvago')
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='milvago_recovery_sender') THEN
  RAISE EXCEPTION 'recovery sender requires the application database and an unused dedicated principal';
 END IF;
END $guard$;
SET password_encryption='scram-sha-256';
\getenv sender_password RECOVERY_SENDER_PASSWORD
CREATE ROLE milvago_recovery_sender LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 2 PASSWORD :'sender_password';
GRANT CONNECT ON DATABASE milvago TO milvago_recovery_sender;
SQL
psql -X -v ON_ERROR_STOP=1 --username postgres --dbname milvago <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO milvago_recovery_sender;
SQL
