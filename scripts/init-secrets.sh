#!/bin/sh
# Creates the secret files that compose.yaml reads. Never replaces existing ones:
# losing the master key makes the stored connection keys unreadable.
set -eu
cd "$(dirname "$0")/.."
if [ -e secrets ]; then
  echo "secrets/ already exists. Nothing was changed." >&2
  exit 1
fi
umask 077
mkdir secrets
openssl rand -hex 32 > secrets/database_admin_password
# Two database logins: one that owns the tables, for "keyphoenix migrate", and
# one that can only serve, for the server.
owner=$(openssl rand -hex 32)
printf %s "$owner" > secrets/database_owner_password
printf 'postgres://keyphoenix_owner:%s@db:5432/keyphoenix?sslmode=disable' "$owner" > secrets/migration_database_url
password=$(openssl rand -hex 32)
printf %s "$password" > secrets/database_password
printf 'postgres://keyphoenix:%s@db:5432/keyphoenix?sslmode=disable' "$password" > secrets/database_url
openssl rand -base64 32 > secrets/master_key
openssl rand -hex 16 > secrets/setup_token
# The folder keeps other users out. The files must be readable by the
# container's own user, which is not yours.
chmod 644 secrets/*
echo "Created secrets/. Back up secrets/master_key somewhere safe."
echo "Setup token for the first sign-in: secrets/setup_token"
