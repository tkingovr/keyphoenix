# Keyphoenix

Open-source, self-hosted lifecycle management for application credentials. The first release has one job: find the secrets and SAML certificates in a Microsoft Entra tenant, warn before they expire, show what depends on them, and guide an administrator through safe renewal.

**Status: early development.** The foundation works, and scans save what a connector finds. Only the demonstration connector finds anything so far. Alerts and renewals do not exist yet.

| Works now | Not built yet |
|---|---|
| Sign-in, four roles, API tokens | Finding credentials in Entra |
| Read-only connection to Entra, with a test of every call Keyphoenix will need | Expiry alerts |
| Demonstration connector with made-up data | Pages to search and export the inventory |
| Scans that fill the inventory and notice changes | Dependencies, renewal and verification |
| Tamper-evident audit log; provider keys kept out of the web server | Optional AI assistant, reports |

The Entra connection follows Microsoft's documentation and is tested against a simulator. **It has not been proven against a real tenant.** [docs/entra-graph-calls.md](docs/entra-graph-calls.md) tracks this call by call.

Okta can be scanned too, for SAML certificates and, if you choose, client secrets. That is equally unproven: see [docs/okta-calls.md](docs/okta-calls.md).

So can Azure Key Vault, for the names and expiry dates of secrets, keys and certificates. It never reads their values, and refuses a vault where it could. Also unproven: see [docs/azure-key-vault-calls.md](docs/azure-key-vault-calls.md).

## Try it

You need Docker with Compose, and `openssl`.

```sh
git clone https://github.com/tkingovr/keyphoenix && cd keyphoenix
scripts/init-secrets.sh
docker compose up --build --detach --wait
cat secrets/setup_token
```

Open <http://localhost:8080> and enter the setup token to create the first administrator. To look around without an Entra tenant, add the **Demonstration** connection and select **Scan now**.

To serve other people, back up or upgrade, read [docs/install.md](docs/install.md).

## Principles

- **Read-only.** This release has no code that can change anything in Entra, and refuses connectors that claim to.
- **No secret values.** Keyphoenix never asks for the secrets it tracks and has nowhere to store them.
- **People decide.** API tokens can never approve changes, or manage connections and people. A token can only view unless you give it more.
- **Unknown stays unknown.** What a provider does not say is shown as unknown, not guessed.

## Documentation

- [Install and operate](docs/install.md)
- [Architecture and data model](docs/architecture.md)
- [Connectors](docs/connectors.md)
- [Microsoft Graph calls](docs/entra-graph-calls.md)
- [Okta calls](docs/okta-calls.md)
- [Azure Key Vault calls](docs/azure-key-vault-calls.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Market analysis](MARKET_ANALYSIS.md)
- API: [openapi.yaml](internal/httpapi/openapi.yaml), also served at `/api/v1/openapi.yaml`

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test. [SECURITY.md](SECURITY.md) explains how to report a vulnerability.

## License

[Apache-2.0](LICENSE). Included software is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
