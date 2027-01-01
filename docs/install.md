# Install and operate

Keyphoenix is two containers from one image, a server and a worker, beside PostgreSQL 15 or later. Start with the [README](../README.md); this page covers the rest.

## Settings

A name ending in `_FILE` reads the value from a file. Use files for secrets: environment variables show up in container inspection and crash reports.

| Variable | Meaning | Default |
|---|---|---|
| `KEYPHOENIX_DATABASE_URL`, or `_FILE` | PostgreSQL address of the login that serves. It must not own the tables | required |
| `KEYPHOENIX_MIGRATION_DATABASE_URL`, or `_FILE` | PostgreSQL address of the login that owns the tables. Only `keyphoenix migrate`, `rotate-master-key` and `rotate-worker-key` read it. Do not give it to the server or the worker | required for those commands |
| `KEYPHOENIX_MASTER_KEY`, or `_FILE` | 32 random bytes in base64. Create with `keyphoenix genkey` | required |
| `KEYPHOENIX_WORKER_KEY`, or `_FILE` | Another key of the same form. Opens the keys that sign in to Entra. Give it to `keyphoenix worker` and `keyphoenix migrate` only: the server refuses to start with it | required for those commands |
| `KEYPHOENIX_SETUP_TOKEN`, or `_FILE` | Needed once, to create the first administrator. At least 20 characters | setup is off |
| `KEYPHOENIX_PUBLIC_URL` | Address people type. Must be `https://` unless it is localhost | `http://localhost:8080` |
| `KEYPHOENIX_LISTEN` | Address and port to listen on | `:8080` |
| `KEYPHOENIX_TLS_CERT_FILE`, `KEYPHOENIX_TLS_KEY_FILE` | Serve HTTPS directly | off |
| `KEYPHOENIX_TRUSTED_PROXIES` | Address ranges of your proxies, such as `172.16.0.0/12`. Only these may report a visitor's address | none |
| `KEYPHOENIX_CHECKPOINT_FILE` | File that receives audit checkpoints | log output only |
| `KEYPHOENIX_CHECKPOINT_INTERVAL` | How often | `1h` |

These are for the worker only. It also needs `KEYPHOENIX_PUBLIC_URL`, for the link in its messages.

| Variable | Meaning | Default |
|---|---|---|
| `KEYPHOENIX_SMTP_ADDRESS` | Mail server as `host:port`, such as `smtp.example.com:587` | no email |
| `KEYPHOENIX_SMTP_FROM` | Sender's address | required with the above |
| `KEYPHOENIX_SMTP_TLS` | `starttls` or `implicit` (usually port 465). Mail is never sent without encryption | `starttls` |
| `KEYPHOENIX_SMTP_USERNAME`, `KEYPHOENIX_SMTP_PASSWORD` or `_FILE` | Sign-in to the mail server | none |
| `KEYPHOENIX_WEBHOOK_INSIDE_HOSTS` | `host:port` pairs of webhook receivers that are inside your network or use another port than 443, separated by commas | none |

## Send alerts

Alerts appear in Keyphoenix without any setup. To send them, open **Alerts**, then **Alert settings**, and add an email address or webhook. **Send test** shows whether it works.

Email needs a mail server first. With Compose, put the settings in a file named `.env` beside `compose.yaml` and the password, if there is one, in `secrets/smtp_password`. Then run `docker compose up --detach --wait`.

```sh
KEYPHOENIX_SMTP_ADDRESS=smtp.example.com:587
KEYPHOENIX_SMTP_FROM=keyphoenix@example.com
KEYPHOENIX_SMTP_USERNAME=keyphoenix
```

Keyphoenix signs in with a username and password only. Exchange Online is [turning that off](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835), so use a mail relay with Microsoft 365.

Nothing can warn you when the worker itself is off. Monitor its container with whatever you use for others.

## Serve other people

The Compose file accepts connections only from the same computer. Put a proxy that handles HTTPS in front, or let Keyphoenix serve HTTPS itself with the two TLS settings. Then set `KEYPHOENIX_PUBLIC_URL` to the public address.

Behind a proxy, also set `KEYPHOENIX_TRUSTED_PROXIES`. Without it, everyone shares the proxy's address, and one person's failed sign-ins can block everybody's for a minute.

If PostgreSQL runs on another computer, require TLS with `sslmode=verify-full` in the database address.

## Health

`keyphoenix healthcheck` asks a running server on the same machine. `keyphoenix healthcheck worker`, run with the worker's settings, checks that the database answers and the keys match it. The Compose file runs both.

## Outgoing connections

Only the worker connects to other systems: the providers you set up, the mail server you set, and the webhooks that administrators add. The providers use port 443: `login.microsoftonline.com` and `graph.microsoft.com` for Entra, and your org's own address, such as `example.okta.com`, for Okta. Azure Key Vault needs `login.microsoftonline.com`, `management.azure.com` and the address of each vault under `vault.azure.net`. Webhooks may use only public addresses and port 443, unless you list them in `KEYPHOENIX_WEBHOOK_INSIDE_HOSTS`. It ignores proxy settings, because a proxy would hide the final address from its safety check. A network that allows outgoing traffic only through a proxy is not supported yet. Neither are Microsoft's national clouds.

## Back up

- **The master key and the worker key.** Without the first, nothing starts. Without the second, the stored connection keys cannot be read. Keep them apart from database backups: together they contain everything.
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

## Replace the master key or the worker key

Do this on a schedule you choose, and at once if the key may have been seen.

```sh
docker compose stop keyphoenix worker
docker compose run --rm --no-deps -T keyphoenix genkey > secrets/new_master_key
chmod 644 secrets/new_master_key
docker compose run --rm --no-deps -T \
  -v "$PWD/secrets/new_master_key:/run/secrets/new_master_key:ro" \
  -e KEYPHOENIX_NEW_MASTER_KEY_FILE=/run/secrets/new_master_key \
  migrate rotate-master-key
mv secrets/new_master_key secrets/master_key
docker compose up --detach --wait
```

For the worker key, do the same with `worker` in place of `master` and `WORKER` in place of `MASTER`. Only the worker has to stop.

Stored connection keys and the audit log stay valid, because these keys only wrap the keys that protect them. Back up the new key, then destroy the old one. Database backups made before the change still need the old key.

If someone may have had one of these keys **and** a copy of the database, they have the keys it wraps too. After the worker key, also create a new certificate for each connection. After the master key, treat audit entries that no outside checkpoint covers as unproven.

## Upgrade

1. Back up, then `git pull`.
2. Run `scripts/init-secrets.sh`. It adds secret files that the new version needs. If there are none, it says that nothing was changed.
3. Run `docker compose up --build --detach --wait`.

The `migrate` service updates the database and stops, then the server starts. A failed update leaves the old structure in place, and the server does not start on a database that is not up to date.

Without Compose, run `keyphoenix migrate` with `KEYPHOENIX_MIGRATION_DATABASE_URL` and both keys, then start `keyphoenix serve` and `keyphoenix worker`.

**From a version without the worker:** step 2 adds `secrets/worker_key`. The upgrade then puts the stored connection keys out of the master key's reach. A database backup from before, together with the master key, still opens them, so destroy such backups or create new certificates for the connections.

## Database rights

Keyphoenix uses two logins, so that a flaw in the server cannot be turned against the database's own protections.

| Login | Used by | Rights |
|---|---|---|
| `keyphoenix_owner` | `keyphoenix migrate` and the two `rotate` commands only | Owns the tables |
| `keyphoenix` | The server and the worker | Those of the role `keyphoenix_app`: it cannot change the structure, cross tenants, or edit or delete audit entries |

The server refuses to start with a login that is a superuser, owns the tables, can create roles or objects, or can bypass row-level security. The Compose file creates both logins and never gives the owner's to the server. On your own PostgreSQL server, run this as its administrator:

```sql
CREATE ROLE keyphoenix_app NOLOGIN;
CREATE ROLE keyphoenix_owner LOGIN PASSWORD '…';
CREATE ROLE keyphoenix LOGIN PASSWORD '…';
GRANT keyphoenix_app TO keyphoenix;
CREATE DATABASE keyphoenix OWNER keyphoenix_owner;
```
