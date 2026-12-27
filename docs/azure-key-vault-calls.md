# Azure Key Vault calls

Every call Keyphoenix makes to read Azure Key Vault. **Documented** means checked against Microsoft's documentation on 27 December 2026. **Proven** means it worked in a real subscription. Nothing is proven yet: the connector is tested only against a simulator.

**Test connection** makes every call below except the one for a single vault. Run it and a scan against a real subscription, and record the result here.

| Call | Allowed by | Documented | Proven |
|---|---|---|---|
| Sign in with a certificate, once for Azure and once for vaults | none | Yes | No |
| [`GET /subscriptions/{id}/providers/Microsoft.KeyVault/vaults`](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/list-by-subscription) | Key Vault Reader | Yes, for version 2024-11-01 | No |
| [`GET {vault}/providers/Microsoft.Authorization/permissions`](https://learn.microsoft.com/en-us/rest/api/authorization/permissions/list-for-resource), what Keyphoenix may do there | Key Vault Reader | Yes | No |
| `GET` a single vault from Azure, to see whether it was deleted during a scan | Key Vault Reader | Yes | No |
| [`GET https://{vault}.vault.azure.net/certificates`](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/get-certificates/get-certificates) | Key Vault Reader, or List in an access policy | Yes | No |
| [`GET https://{vault}.vault.azure.net/secrets`](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secrets/get-secrets) | the same | Yes | No |
| [`GET https://{vault}.vault.azure.net/keys`](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-keys/get-keys) | the same | Yes | No |

Azure sends no secret value in any of these answers. Keyphoenix has no code that asks for one, and `assertReadOnly` checks the address of every request the connector's tests make.

Vaults are listed with version `2026-02-01`, because Microsoft [retires every earlier one on 27 February 2027](https://learn.microsoft.com/en-us/azure/key-vault/general/access-control-default).

## Access

- **Role.** [Key Vault Reader](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security), on the subscription or on single vaults. It shows names and dates, and not values. It also allows support tickets and classic metric alerts, which Keyphoenix never uses.
- **Vaults with access policies.** The role does not open what such a vault holds. It also needs an access policy for Keyphoenix's application with only List, for keys, secrets and certificates.
- **Too much access is refused.** Before a scan contacts a vault, it asks Azure what Keyphoenix may do there. If that includes reading a value or changing anything, the scan does not read the vault and says why. The connection test fails for the same reason, for the first 25 vaults.
- **Exceptions in roles are ignored.** A role that allows everything except some actions is refused, even if the rest would be harmless.

Not noticed: access that an access policy gives to a group which Keyphoenix's application belongs to. Do not put the application in groups.

## What a scan finds

| Found | How |
|---|---|
| Vaults, with resource group, location and access model | The list of the subscription |
| Certificates, with expiry and thumbprint | The list in each vault |
| Secrets and keys, with expiry if somebody set one, and whether they are turned off | The same |

A certificate also exists as a secret and a key with the same name. Keyphoenix lists it once.

Each entry shows the **current version**. After a renewal it keeps its place and gets a new date. Older versions, which an application may still name, are not listed.

**Azure Key Vault does not say** which systems use a secret, or who is responsible for it.

**Not listed yet:**

- whether a certificate or key renews itself
- who may read a vault
- tags and content types. People write notes there, so Keyphoenix does not read them
- deleted items that can still be recovered, and Managed HSM

**A vault that Keyphoenix cannot read makes every scan partial**, and then nothing is marked as missing in any vault. That includes a vault without public network access, or whose firewall refuses Keyphoenix's server. Let the server in, or assign the role only on the vaults that Keyphoenix should read.

**Size.** A scan makes at least four calls for each vault, one at a time, and one more for every 25 entries. That is far below [Azure's limits](https://learn.microsoft.com/en-us/azure/key-vault/general/service-limits).

## Questions only a real subscription can answer

- Does the list of permissions show the data actions of roles assigned higher up, and through groups? Keyphoenix's refusal of too much access depends on it.
- Does version 2026-02-01 of the vault list look like the documented 2024-11-01?
- Does a certificate always mark its secret and key as `managed`? If not, it would show up three times.
- Does a certificate that was never issued appear in the list? It would show an unknown expiry date.
- Does an empty vault answer with an empty list? An answer without a list counts as unreadable.
- Which codes come with a refusal by a firewall, a role or an access policy? Microsoft documents only `ForbiddenByFirewall`. Keyphoenix explains the ones [people report](https://learn.microsoft.com/en-us/troubleshoot/azure/private-link/troubleshoot-403-access-denied-private-endpoint) and shows the code for the rest.

## Not supported

Azure Government and Azure operated by 21Vianet, and vaults that can be reached only through a private endpoint.
