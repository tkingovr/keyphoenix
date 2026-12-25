# Architecture

One Go program serves the API, the web pages and background work. PostgreSQL holds the data. The web pages use only the [public API](../internal/httpapi/openapi.yaml).

| Package | Job |
|---|---|
| `internal/httpapi` | Routes, access rules, rate limits, security headers |
| `internal/auth` | People, roles, sessions, API tokens |
| `internal/connection` | Configured connections and Keyphoenix's own certificates |
| `internal/connector` | The connector contract; `entra` and `demo` implement it |
| `internal/audit` | The tamper-evident log |
| `internal/store` | Migrations, the two database logins and tenant isolation |
| `internal/netguard` | The only outgoing HTTP clients |
| `internal/secretbox` | Encryption, data keys and their wrapping |
| `web` | React pages, built into the program |

## Security design

**Tenants.** Every row belongs to a tenant. PostgreSQL's row-level security enforces it, and the server's login cannot bypass it. That login owns nothing: `keyphoenix migrate` changes the schema with a second login that the server never holds, and the server refuses to start with a login that could. `store.InTenant` names the tenant for each transaction; without one, queries fail. This release creates one tenant.

**Sign-in.** Passwords use argon2id. Session and token values are random, and only their hashes are stored. Sessions end after 12 hours, or one hour without use. Changing a password ends other sessions and deletes API tokens. There is no second factor or single sign-on yet.

**Access.** The route table in `httpapi.go` states the permission for each route. An API token has only the permissions chosen when it was created, and can only view by default. It never has more than its owner, and can never approve changes or manage connections and people. Changing a person's role ends their sessions and tokens. Requesting and approving changes are separate permissions; nothing uses them yet.

**Keys.** The master key stays outside the database and encrypts only data keys: random keys for connection keys, for the audit chain and for signing checkpoints, stored wrapped in `data_keys`. Replacing the master key (`keyphoenix rotate-master-key`) rewraps those rows and leaves everything they protect valid. Each connection's private key is encrypted with AES-256-GCM and bound to its tenant, connection and certificate, so a copy in another row cannot be opened. Every encrypted value and audit entry names its data key, so a data key can be replaced later without losing older values. The master key could later come from a key service or hardware without changing stored data.

**Audit log.** Each tenant has one chain. An entry's hash covers its content, position, tenant and the entry before it, and needs no key. A MAC of that hash uses a key the database holds only in wrapped form, so someone who controls only the database cannot rebuild the chain. Checkpoints kept elsewhere expose removal of the newest entries. Each is signed with Ed25519, so an auditor with the public key, the checkpoints and read access can check the log without any secret. Changes and their audit entries are saved in the same transaction. Someone who has the master key and the database can forge everything that no outside checkpoint covers.

**Outgoing requests.** `netguard` allows named hosts over HTTPS, checks the address after name resolution, and refuses redirects. The Graph client also checks each next-page link before sending its token.

**Provider data.** Connectors decode only the fields they need. Graph returns the first characters of each client secret as `hint`; no structure has a place for it. Provider error messages are replaced with Keyphoenix's own text.

## Data model

The tables are in [`internal/store/migrations`](../internal/store/migrations), with comments. The inventory tables exist but stay empty until discovery is built. They fix these rules:

- **NULL means unknown** wherever a provider may not supply a value. Show it that way.
- **Every discovered record** has the call it came from and when it was last seen.
- **`valid_from` is not a creation date.** Entra does not report one for credentials.
- **Discovered dependencies start as inferred.** The database refuses a confirmed one without the person who confirmed it.
- **A scan that could not read everything is `partial`.** It must not mark anything as missing.
- **Risk and renewal status are not stored.** Fixed rules and workflows will supply them.

Demonstration and real connections cannot exist together, so made-up records never mix with real ones.
