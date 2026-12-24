# Install and operate

Keyphoenix is one container beside PostgreSQL 15 or later. Start with the [README](../README.md); this page covers the rest.

## Settings

A name ending in `_FILE` reads the value from a file. Use files for secrets: environment variables show up in container inspection and crash reports.

| Variable | Meaning | Default |
|---|---|---|
| `KEYPHOENIX_DATABASE_URL`, or `_FILE` | PostgreSQL address | required |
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

- **The master key.** Without it, the stored connection keys cannot be read and the server refuses to start. Keep it apart from database backups: together they contain everything. It cannot be changed yet.
- **The database.**
- **The checkpoint file.** Copy it somewhere that Keyphoenix's administrators cannot change.

## Check the audit log

```sh
docker compose exec keyphoenix /keyphoenix verify-audit
```

This recomputes the whole log and compares it with the checkpoints. It detects any changed or missing entry. Removal of the newest entries can only be detected up to the last checkpoint, so `checkpoints_checked: 0` means that part was not covered.

## Upgrade

Back up, then `git pull && docker compose up --build --detach --wait`. The server updates the database when it starts. A failed update leaves the old structure in place.

## Database rights

The server signs in with the address you give it, applies updates, then switches to the role `keyphoenix_app`, which cannot change the structure, cross tenants or edit the audit log. The login owns the tables, so someone who could run any SQL through the server could switch back to it. Separate logins for updates and for serving are planned before Keyphoenix can change anything at a provider.

**Do not use a superuser as the login.** The Compose file already creates an ordinary one. On your own PostgreSQL server, run this as its administrator:

```sql
CREATE ROLE keyphoenix_app NOLOGIN;
CREATE ROLE keyphoenix LOGIN PASSWORD '…';
GRANT keyphoenix_app TO keyphoenix;
CREATE DATABASE keyphoenix OWNER keyphoenix;
```
