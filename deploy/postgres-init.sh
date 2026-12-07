#!/bin/sh
set -eu
# Existing PGDATA is never reinitialized. Legacy mode is only for explicit
# compatibility fixtures; new installations keep identity in its own cluster.
IDENTITY_DB_PASSWORD=${IDENTITY_DB_PASSWORD:-}
case "${MILVAGO_IDENTITY_STORAGE:-separate}" in
  separate) ;;
  legacy)
    if [ "${#IDENTITY_DB_PASSWORD}" -lt 32 ]; then
      printf '%s\n' 'Identity database credential is required.' >&2
      exit 1
    fi
    ;;
  *) printf '%s\n' 'Invalid identity storage mode.' >&2; exit 1 ;;
esac
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
\getenv runtime_password RUNTIME_PASSWORD
\getenv migration_password MIGRATION_PASSWORD
\getenv projector_password PROJECTOR_PASSWORD
CREATE ROLE milvago_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'runtime_password';
CREATE ROLE milvago_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'migration_password';
CREATE ROLE milvago_projector LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 4 PASSWORD :'projector_password';
CREATE ROLE milvago_lookup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT milvago_lookup TO milvago_migration;
CREATE DATABASE milvago OWNER milvago_migration;
REVOKE ALL ON DATABASE milvago FROM PUBLIC;
GRANT CONNECT ON DATABASE milvago TO milvago_runtime;
GRANT CONNECT ON DATABASE milvago TO milvago_projector;
SQL
psql -v ON_ERROR_STOP=1 --username postgres --dbname milvago <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO milvago_runtime;
SQL

if [ "${MILVAGO_IDENTITY_STORAGE:-separate}" = legacy ]; then
  psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
\getenv identity_password IDENTITY_DB_PASSWORD
CREATE ROLE milvago_identity LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'identity_password';
CREATE DATABASE milvago_identity OWNER milvago_identity;
REVOKE ALL ON DATABASE milvago_identity FROM PUBLIC;
SQL
fi
