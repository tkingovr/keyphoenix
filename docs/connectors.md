# Connectors

A connector links Keyphoenix to one kind of provider. Connectors are compiled in; nothing is loaded at run time. The contract is [`internal/connector/connector.go`](../internal/connector/connector.go).

## What a connector declares

`Describe` returns its settings and a level for **every** capability of **every** credential kind, because a provider often allows something for one kind and not another.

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
- Settings are identifiers in a fixed format. There is no free-text setting that could hold a secret.

## Today

| Connector | Discovery, metadata, dependencies | Changes | Health |
|---|---|---|---|
| Microsoft Entra ID | Not built; tests its connection | Read-only | Not built |
| Demonstration | Supported, with made-up data | Read-only | Not built |

Discovery is available to code through the registry. Nothing stores its results yet.

## Add one

1. Implement `Connector`, and `Discoverer` if it can list credentials.
2. Reach the provider through `netguard.Client` with fixed host names.
3. Decode only the fields you need. Never pass on provider error messages.
4. Return a `Gap` for anything that could not be read.
5. Call `connectortest.Run` in its tests, and register it in `cmd/keyphoenix`.
