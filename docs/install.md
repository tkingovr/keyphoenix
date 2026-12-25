# Install and operate

Keyphoenix is one container beside PostgreSQL 15 or later. Start with the [README](../README.md); this page covers the rest.

## Settings

A name ending in `_FILE` reads the value from a file. Use files for secrets: environment variables show up in container inspection and crash reports.

| Variable | Meaning | Default |
|---|---|---|
| `KEYPHOENIX_DATABASE_URL`, or `_FILE` | PostgreSQL address of the login that serves. It must not own the tables | required |
| `KEYPHOENIX_MIGRATION_DATABASE_URL`, or `_FILE` | PostgreSQL address of the login that owns the tables. Only `keyphoenix migrate` and `rotate-master-key` read it. Do not give it to the server | required for those two commands |
| `KEYPHOENIX_MASTER_KEY`, or `_FILE` | 32 random bytes in base64. Create with `keyphoenix genkey` | required |
| `KEYPHOENIX_SETUP_TOKEN`, or `_FILE` | Needed once, to create the first administrator. At least 20 characters | setup is off |
| `KEYPHOENIX_PUBLIC_URL` | Address people type. Must be `https://` unless it is localhost | `http://localhost:8080` |
| `KEYPHOENIX_LISTEN` | Address and port to listen on | `:8080` |
| `KEYPHOENIX_TLS_CERT_FILE`, `KEYPHOENIX_TLS_KEY_FILE` | Serve HTTPS directly | off |
| `KEYPHOENIX_TRUSTED_PROXIES` | Address ranges of your proxies, such as `172.16.0.0/12`. Only these may report a visitor's address | none |
| `KEYPHOENIX_CHECKPOINT_FILE` | File that receives audit checkpoints | log output only |
| `KEYPHOENIX_CHECKPOINT_INTERVAL` | How often | `1h` |

## Serve other people

The Compose file accepts connections only from the same computer. Put a proxy that handles HTTPS in front, or let Keyphoenix serve HTTPS itself with the two TLS settings. Then set `KEYPHOENIX_PUBLIC_URL` to the public address.

Behind a proxy, also set `KEYPHOENIX_TRUSTED_PROXIES`. Without it, everyone shares the proxy's address, and one person's failed sign-ins can block everybody's for a minute.

If PostgreSQL runs on another computer, require TLS with `sslmode=verify-full` in the database address.

## Outgoing connections

Keyphoenix connects only to `login.microsoftonline.com` and `graph.microsoft.com`, on port 443. It ignores proxy settings, because a proxy would hide the final address from its safety check. A network that allows outgoing traffic only through a proxy is not supported yet. Neither are Microsoft's national clouds.

## Back up

- **The master key.** Without it, the stored connection keys cannot be read and the server refuses to start. Keep it apart from database backups: together they contain everything.
- **The database.**
- **The checkpoint file.** Copy it somewhere that Keyphoenix's administrators cannot change.
- **The audit public key.** Run `docker compose exec keyphoenix /keyphoenix audit-key` once and keep the answer with the checkpoints. It is not secret.

## Check the audit log

```sh
docker compose exec keyphoenix /keyphoenix verify-audit
```

This recomputes the whole log and compares it with the checkpoints. It detects any changed or missing entry. Removal of the newest entries can only be detected up to the last checkpoint, so `checkpoints_checked: 0` means that part was not covered.

Every checkpoint is signed. A line that this installation's key did not sign is reported as tampering.

### Check it without the master key

An auditor needs read access to the database, the checkpoint file and the public key, and no secret:

```sh
keyphoenix verify-audit --public-key 'the public_key value from audit-key'
```

This sets only `KEYPHOENIX_DATABASE_URL` and `KEYPHOENIX_CHECKPOINT_FILE`. It proves that the entries up to each checkpoint are the ones that were signed then. It cannot vouch for entries after the last checkpoint, and reports `entries_authenticated: false` to say so. Use the public key you recorded at installation, not one read from the database later.

## Replace the master key

Do this on a schedule you choose, and at once if the key may have been seen.

```sh
docker compose stop keyphoenix
docker compose run --rm --no-deps -T keyphoenix genkey > secrets/new_master_key
chmod 644 secrets/new_master_key
docker compose run --rm --no-deps -T \
  -v "$PWD/secrets/new_master_key:/run/secrets/new_master_key:ro" \
  -e KEYPHOENIX_NEW_MASTER_KEY_FILE=/run/secrets/new_master_key \
  migrate rotate-master-key
mv secrets/new_master_key secrets/master_key
docker compose up --detach --wait
```

Stored connection keys and the audit log stay valid, because the master key only wraps the keys that protect them. Back up the new key, then destroy the old one. Database backups made before the change still need the old key.

If someone may have had the master key **and** a copy of the database, they have the wrapped keys too. Then also create a new certificate for each connection, and treat audit entries that no outside checkpoint covers as unproven.

## Upgrade

Back up, then `git pull && docker compose up --build --detach --wait`. The `migrate` service updates the database and stops, then the server starts. A failed update leaves the old structure in place, and the server does not start on a database that is not up to date.

Without Compose, run `keyphoenix migrate` with `KEYPHOENIX_MIGRATION_DATABASE_URL` and the master key before you start the new server.

## Database rights

Keyphoenix uses two logins, so that a flaw in the server cannot be turned against the database's own protections.

| Login | Used by | Rights |
|---|---|---|
| `keyphoenix_owner` | `keyphoenix migrate` and `rotate-master-key` only | Owns the tables |
| `keyphoenix` | The server | Those of the role `keyphoenix_app`: it cannot change the structure, cross tenants, or edit or delete audit entries |

The server refuses to start with a login that is a superuser, owns the tables, can create roles or objects, or can bypass row-level security. The Compose file creates both logins and never gives the owner's to the server. On your own PostgreSQL server, run this as its administrator:

```sql
CREATE ROLE keyphoenix_app NOLOGIN;
CREATE ROLE keyphoenix_owner LOGIN PASSWORD '…';
CREATE ROLE keyphoenix LOGIN PASSWORD '…';
GRANT keyphoenix_app TO keyphoenix;
CREATE DATABASE keyphoenix OWNER keyphoenix_owner;
```
