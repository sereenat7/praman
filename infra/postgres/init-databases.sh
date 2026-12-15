#!/bin/sh
# Runs once on first container start (docker-entrypoint-initdb.d).
# Creates the Temporal and Dependency-Track roles/databases next to the Praman `easm` ledger.
set -eu

psql -v ON_ERROR_STOP=1 \
     -v temporal_pw="$TEMPORAL_DB_PASSWORD" \
     -v dtrack_pw="$DTRACK_DB_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE ROLE temporal LOGIN CREATEDB PASSWORD :'temporal_pw';
-- temporalio/auto-setup skips creating DBNAME when it equals POSTGRES_USER ("temporal"),
-- so the database must exist up front. temporal_visibility is created by auto-setup.
CREATE DATABASE temporal OWNER temporal;
CREATE ROLE dtrack LOGIN PASSWORD :'dtrack_pw';
CREATE DATABASE dtrack OWNER dtrack;
-- Praman ledger: no role other than the owner may mutate audit history.
REVOKE ALL ON DATABASE easm FROM PUBLIC;
EOSQL
