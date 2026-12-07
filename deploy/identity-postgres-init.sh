#!/bin/sh
set -eu

: "${IDENTITY_DB_PASSWORD:?Independent identity database credentials are required}"
if [ "${#IDENTITY_DB_PASSWORD}" -lt 32 ]; then
  printf '%s\n' 'Independent identity database credentials are invalid.' >&2
  exit 1
fi

# The migration gate, not database initialization, is allowed to enable login.
# PostgreSQL invokes this only for a new cluster; an existing realm is never reset.
psql -X -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres <<'SQL'
\getenv identity_password IDENTITY_DB_PASSWORD
CREATE ROLE milvago_identity NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 32 PASSWORD :'identity_password';
CREATE DATABASE milvago_identity OWNER milvago_identity;
REVOKE ALL ON DATABASE milvago_identity FROM PUBLIC;
SQL

psql -X -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname milvago_identity <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
