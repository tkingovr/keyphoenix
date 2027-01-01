# Connectors

A connector links Keyphoenix to one kind of provider. Connectors are compiled in; nothing is loaded at run time. The contract is [`internal/connector/connector.go`](../internal/connector/connector.go).

## What a connector declares

`Describe` returns its settings and a level for **every** capability of **every** credential kind, because a provider often allows something for one kind and not another. Stored secrets and keys exist only in vaults, so other connectors declare them unavailable with `connector.NoVault`.

| Capability | Meaning |
|---|---|
| `discovery` | Find credentials |
| `metadata` | Read their details, such as expiry |
| `dependencies` | Infer what relies on them |
| `create`, `rotate`, `revoke` | Change them |
| `health` | Check that a replacement works |

| Level | Meaning |
|---|---|
| `supported` | Works |
| `partial` | Works, with a limit that the reason explains |
| `guided` | Keyphoenix explains, a person acts |
| `unavailable` | Not possible or not built; the reason says which |

## What the core enforces

- A connector with an incomplete declaration stops the server from starting.
- So does one that declares `create`, `rotate` or `revoke` as supported or partial. This release is read-only, and the contract has no method for changes.
- `Registry.Discover` stops a scan that returns a kind of record the connector did not declare.
- It also stops one with an unusable identifier, or that lists the same credential, owner or dependency twice for one application.
- A scan tests the connection first and stops if a required check fails.
- Settings are identifiers in a fixed format. There is no free-text setting that could hold a secret. A connector that needs its own format supplies a rule and an example, and cannot be registered without them.

## Today

| Connector | Discovery, metadata, dependencies | Changes | Health |
|---|---|---|---|
| Microsoft Entra ID | Discovery supported; metadata and dependencies partial. [What it finds](entra-graph-calls.md#what-a-scan-finds). Not proven against a real tenant | Read-only | Not built |
| Okta | SAML certificates supported; client secrets and public keys only if chosen; metadata and dependencies partial. [What it finds](okta-calls.md#what-a-scan-finds). Not proven against a real org | Read-only | Not built |
| Azure Key Vault | Stored secrets, keys and certificates supported; metadata partial; no dependencies. [What it finds](azure-key-vault-calls.md#what-a-scan-finds). Not proven against a real subscription | Read-only | Not built |
| Demonstration | Supported, with made-up data | Read-only | Not built |

Scans save what discovery finds. See [how scans work](architecture.md#scans).

## What discovery promises

- **Emit an application once, complete**, with its owners, credentials and inferred dependencies. After a scan without gaps, whatever was left out is treated as gone.
- **Report a `Gap` when something that should be readable was not**, such as a page that failed to load. One gap makes the whole scan partial, and then nothing is marked as missing.
- **Do not report a `Gap` for optional details the connection has no permission for.** It would make every scan partial, so removals would never be noticed. Leave the detail empty, which means unknown, and let `Check` name the missing permission.
- **Do not let one odd record hold up the scan.** Anyone who may register an application controls its names and details. Leave out nothing silently, but keep gaps for answers that did not arrive.
- **Check names before joining them into one text.** Text that looks like a secret is redacted as a whole when it is saved, so one hostile name could hide everything beside it.
- **Return a `*connector.Failure`** when an administrator can act on the reason. Its text is shown to people. Other errors go to the server's log only.
- **Set `TargetID` on a dependency** if the provider identifies the other side. It links the two records.

## Add one

1. Implement `Connector`, and `Discoverer` if it can list credentials.
2. Reach the provider through `netguard.Client` with fixed host names. If each customer has its own address, accept only names under the provider's domains, and check the stored address again before signing in.
3. Decode only the fields you need. Never pass on provider error messages.
4. Follow the promises above about gaps and failures.
5. Call `connectortest.Run` in its tests, and register it in `cmd/keyphoenix`.
