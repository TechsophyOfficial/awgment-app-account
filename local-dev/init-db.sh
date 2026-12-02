#!/bin/bash
# Creates the two databases used locally: one for Keycloak, one for awgment-app-account.
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" <<'SQL'
CREATE ROLE keycloak WITH LOGIN PASSWORD 'keycloak_local_dev_password';
CREATE DATABASE keycloak OWNER keycloak;
CREATE ROLE awgment WITH LOGIN PASSWORD 'awgment_local_dev_password';
CREATE DATABASE awgment_account OWNER awgment;
REVOKE ALL ON DATABASE awgment_account FROM PUBLIC;
SQL
