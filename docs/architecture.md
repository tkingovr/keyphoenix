# Architecture

One Go program runs as two processes. `keyphoenix serve` answers the API and the web pages. `keyphoenix worker` does everything that connects to another system: it signs in to providers and sends alerts. It listens on no port. They share only the database. PostgreSQL holds the data. The web pages use only the [public API](../internal/httpapi/openapi.yaml).

| Package | Job |
|---|---|
| `internal/httpapi` | Routes, access rules, rate limits, security headers |
| `internal/auth` | People, roles, sessions, API tokens |
| `internal/connection` | Configured connections. `Service` is for the server; `Worker` holds Keyphoenix's own keys |
| `internal/connector` | The connector contract; `entra`, `okta`, `keyvault` and `demo` implement it |
| `internal/scan` | Queues scans, runs discovery and saves the results |
| `internal/alert` | Schedules scans, decides which alerts are due and sends them |
| `internal/inventory` | Searches, filters and exports what scans saved, and judges risk |
| `internal/safetext` | Makes text that strangers chose safe to read, also in a spreadsheet |
| `internal/audit` | The tamper-evident log |
| `internal/store` | Migrations, the two database logins and tenant isolation |
| `internal/netguard` | The only outgoing clients |
| `internal/secretbox` | Encryption, data keys and their wrapping |
| `web` | React pages, built into the program |

## Security design

**Tenants.** Every row belongs to a tenant. PostgreSQL's row-level security enforces it, and the server's login cannot bypass it. That login owns nothing: `keyphoenix migrate` changes the schema with a second login that the server never holds, and the server refuses to start with a login that could. `store.InTenant` names the tenant for each transaction; without one, queries fail. This release creates one tenant.

**Sign-in.** Passwords use argon2id. Session and token values are random, and only their hashes are stored. Sessions end after 12 hours, or one hour without use. Changing a password ends other sessions and deletes API tokens. There is no second factor or single sign-on yet.

**Access.** The route table in `httpapi.go` states the permission for each route. An API token has only the permissions chosen when it was created, and can only view by default. It never has more than its owner, and can never approve changes or manage connections and people. Changing a person's role ends their sessions and tokens. Requesting and approving changes are separate permissions; nothing uses them yet.

**Two processes.** Only the worker can decrypt the keys that sign in to providers. The server queues work in `connection_jobs` and `scans`, and the worker does it. The server writes the audit entry that names who asked, because the worker cannot verify that; the worker writes the result as "Keyphoenix". A flaw in request handling can therefore queue a test or a scan, but cannot reach a provider key.

**Keys.** Two keys stay outside the database and encrypt only data keys, which are random and stored wrapped in `data_keys`. The worker key wraps the one for connection keys. The master key, which both processes have, wraps those for the audit chain, for signing checkpoints and for alert channels. The server refuses to start if it is given the worker key. Replacing either (`keyphoenix rotate-master-key`, `rotate-worker-key`) rewraps those rows and leaves everything they protect valid. Each connection's private key is encrypted with AES-256-GCM and bound to its tenant, connection and certificate, so a copy in another row cannot be opened. Every encrypted value and audit entry names its data key, so a data key can be replaced later without losing older values. Both could later come from a key service or hardware without changing stored data.

**Audit log.** Each tenant has one chain. An entry's hash covers its content, position, tenant and the entry before it, and needs no key. A MAC of that hash uses a key the database holds only in wrapped form, so someone who controls only the database cannot rebuild the chain. Checkpoints kept elsewhere expose removal of the newest entries. Each is signed with Ed25519, so an auditor with the public key, the checkpoints and read access can check the log without any secret. Changes and their audit entries are saved in the same transaction. Someone who has the master key and the database can forge everything that no outside checkpoint covers.

**Outgoing requests.** `netguard` allows named hosts over HTTPS, checks the address after name resolution, and refuses redirects. The Graph and Okta clients also check each next-page link before sending a token. An Okta connection can reach only the org named in its settings, which must be under one of Okta's own domains. An Azure Key Vault connection gets a separate client for each vault, whose host is made from a checked name and always ends in `.vault.azure.net`. Webhooks go through the same guard, to public addresses only. The operator, not the app, names the mail server and any webhook receiver inside the network.

**Provider data.** Connectors decode only the fields they need. Graph returns the first characters of each client secret as `hint`; no structure has a place for it. The same goes for the client secrets that Okta can return. No address in the Key Vault connector returns a secret's value. Provider error messages are replaced with Keyphoenix's own text.

## Scans

`scan.Service` adds a row to `scans`; `scan.Runner` claims it, runs the connector and saves what it finds. They share only that table. The service runs in the server and the runner in the worker.

1. **Test.** The runner tests the connection and keeps the result. A failed test, such as an identity that could write, ends the scan before anything is read.
2. **Read and save.** Records are saved in batches of 50 applications. Each batch and its audit entries commit together.
3. **Finish.** Only a scan that read everything marks what it did not see as missing. A scan that lists no applications at all, after earlier ones found some, counts as partial.

| Status | Meaning | Marks records as missing |
|---|---|---|
| `completed` | Read everything | Yes |
| `partial` | Reported a gap | No |
| `failed` | Stopped early. What it had read is saved | No |

A connection has at most one scan waiting or running. A running scan renews a heartbeat; after five minutes without one, the next runner gives it up. A runner that lost its scan this way, or whose connection was removed, can no longer save anything.

The audit log records each request and result, and each credential that was found, changed, went missing or returned. The first scan that ends well only counts what it found.

To build on it:

- **Start a scan from code** with `scan.Service.Request`. A scheduler passes `audit.System` and treats `scan.ErrActive` as "already under way". The alert worker does this.
- **Read the inventory** with `inventory.Service`, or from the tables below. `missing_since IS NULL` means present at the last complete scan. `last_scan_id` names the scan that last saw a record.
- **Show names carefully.** Text from a provider is stored as given, except that characters PostgreSQL refuses are replaced, text that looks like a secret is redacted, and it is cut at 500 characters. Whoever displays or exports it must make invisible and direction-changing characters visible: use `safetext.Visible` in text, `safetext.Cell` in CSV and `<Foreign>` in the web pages.

## Alerts

`alert.Worker` looks every minute. It starts the scans that are due, compares the inventory with the alerts it has, and queues messages. A second loop sends them. `alert.Service`, in the server, changes settings and shows the result.

There is one open alert for each credential that is inside a threshold, however many messages were sent about it.

| What raises an alert | Critical |
|---|---|
| A credential that is present passes a threshold: 90, 60, 30, 14, 7 and 1 days before expiry, and expiry | From 7 days |
| Keyphoenix's own certificate for a connection does | From 7 days |
| Two scans of a connection in a row did not read everything | No |
| Nothing was read from a connection for two scan intervals | Yes |
| Messages to a channel failed three times in a row | Yes |

Administrators can change the thresholds, the critical one, how often critical alerts repeat, and the time between scans.

- **No duplicates.** A channel hears of an alert once for each threshold and once for each escalation. The primary key of `alert_message_items` enforces it. If several thresholds passed at once, only the tightest counts.
- **Escalation.** A critical alert is sent again every day until someone takes it on or it is over. Channels can receive only these. A credential that expires escalates at once, even if someone had taken it on.
- **Taking an alert on** stops the repeats until the next threshold. It never closes the alert.
- **What ends an alert.** A complete scan no longer sees the credential, its expiry date changes, or another SAML certificate signs. A partial or failed scan ends nothing. A newer credential is mentioned but ends nothing, because nothing proves that it is used.
- **Old leftovers.** A credential that had expired before Keyphoenix first saw it is reported once and never escalates.
- **Delivery.** All that is due for a channel shares one message, up to 100 alerts. A message that fails is tried again after 1, 5 and 15 minutes, 1 hour and then every 4 hours, for as long as the channel is on. Meanwhile new alerts gather for the next message. If the worker dies while sending, the message is sent again with the same id.
- **Schedule.** The first scan starts once a connection's test succeeds. After a scan that did not read everything, one more follows within 15 minutes.

Webhooks follow [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md): `webhook-id`, `webhook-timestamp` and `webhook-signature` headers, with HMAC-SHA256. The body has `type` (`alerts.raised` or `alerts.test`), `timestamp` and `data`, with a `text` for people and a list of `alerts`. Receivers should check the signature, refuse old timestamps and ignore an id that they have seen.

## Data model

The tables are in [`internal/store/migrations`](../internal/store/migrations), with comments. They fix these rules:

- **NULL means unknown** wherever a provider may not supply a value. Show it that way.
- **Every discovered record** has the call it came from and when it was last seen.
- **`valid_from` is not a creation date.** Entra does not report one for credentials.
- **Discovered dependencies start as inferred.** The database refuses a confirmed one without the person who confirmed it. Scans never remove one that a person confirmed, or anything a person entered.
- **A scan that could not read everything is `partial`.** It must not mark anything as missing.
- **Risk and renewal status are not stored.** They are worked out from the facts on each read, as below. Renewal workflows will add their own status.

## Inventory

The rules are in [`internal/inventory/risk.go`](../internal/inventory/risk.go). A credential's risk is the most serious one that applies, and low if none does. The reasons are always shown with it.

| Rule | Risk |
|---|---|
| Expired, or expires within 7 days | Critical |
| Expires within 30 days | High |
| Expires within 90 days, or the provider does not say when | Medium |
| Expired, but the application has another valid credential of the same type | Medium |
| No owner is known | Medium |
| A client secret that is valid for more than two years | Medium |

- A SAML certificate that does not sign now is not judged by its expiry. One that signs and has expired is critical even if a newer one waits, because a waiting certificate helps nobody.
- Renewal status is `longer_exists` if the application has another valid credential of the same type that expires later, and `none_seen` otherwise. The other one may be the replacement or serve something else, so it never lowers the risk of a credential that is about to expire.
- What a vault holds is unrelated, so Keyphoenix never takes one of its secrets, keys or certificates for the replacement of another, in the inventory or in alerts.
- A missing credential has no risk. Lists leave it out unless asked.
- An export needs the same permission as the list. It is recorded in the audit log with its filters, limited to 6 a minute for each person, and refused above 50,000 credentials rather than cut short.

Demonstration and real connections cannot exist together, so made-up records never mix with real ones.
