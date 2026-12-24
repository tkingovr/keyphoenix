#!/bin/sh
# Runs once, when the database container starts with an empty volume. Creates
# the login that Keyphoenix uses. It owns its database but is no superuser, so
# it cannot reach other databases, the server's files or other roles.
set -eu
psql -v ON_ERROR_STOP=1 -v password="$(cat /run/secrets/database_password)" --username postgres --dbname postgres <<'SQL'
CREATE ROLE keyphoenix_app NOLOGIN;
CREATE ROLE keyphoenix LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'password';
GRANT keyphoenix_app TO keyphoenix;
CREATE DATABASE keyphoenix OWNER keyphoenix;
SQL
