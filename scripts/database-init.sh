#!/bin/sh
# Runs once, when the database container starts with an empty volume. Creates
# the two logins that Keyphoenix uses. Neither is a superuser, so neither can
# reach other databases, the server's files or other roles.
#
#   keyphoenix_owner  owns the tables. Only "keyphoenix migrate" signs in as it.
#   keyphoenix        serves requests. It has the rights of keyphoenix_app and
#                     no others, so it cannot change the structure, cross
#                     tenants or edit the audit log.
set -eu
psql -v ON_ERROR_STOP=1 -v owner_password="$(cat /run/secrets/database_owner_password)" \
  -v password="$(cat /run/secrets/database_password)" --username postgres --dbname postgres <<'SQL'
CREATE ROLE keyphoenix_app NOLOGIN;
CREATE ROLE keyphoenix_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'owner_password';
CREATE ROLE keyphoenix LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'password';
GRANT keyphoenix_app TO keyphoenix;
CREATE DATABASE keyphoenix OWNER keyphoenix_owner;
SQL
