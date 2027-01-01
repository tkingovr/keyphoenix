# Microsoft Graph calls

Every call Keyphoenix makes or plans to make. **Documented** means checked against Microsoft's documentation on 24 to 26 December 2026. **Proven** means it worked in a real tenant. Nothing is proven yet, because the project has no test tenant.

**Test connection** in Keyphoenix makes every read call below. To prove them, run it against a real tenant and record the result here.

## Read calls

| Call | Permission | Needed | Documented | Proven |
|---|---|---|---|---|
| Sign in with a certificate | none | Yes | Yes | No |
| `GET /applications` | Application.Read.All | Yes | Yes | No |
| `GET /servicePrincipals` | Application.Read.All | Yes | Yes | No |
| `GET /applications/{id}/owners` | Application.Read.All | Yes | Yes | No |
| `GET /servicePrincipals/{id}/owners` | Application.Read.All | Yes | Yes | No |
| `GET /servicePrincipals/{id}/appRoleAssignedTo` | Application.Read.All | Yes | Yes | No |
| `GET /servicePrincipals/{id}/appRoleAssignments` | Application.Read.All | Yes | Yes | No |
| `GET /roleManagement/directory/roleAssignments`, filtered to Keyphoenix itself | RoleManagement.Read.Directory | No, but without it Keyphoenix cannot confirm that it holds no Entra role | Yes | No |
| `GET /applications/delta`, `GET /servicePrincipals/delta` | Application.Read.All | No | Yes | No |
| `GET /users`, for owner names | User.Read.All | No | Yes | No |
| `GET /oauth2PermissionGrants` | Directory.Read.All | No | Yes | No |
| `GET /auditLogs/signIns` | AuditLog.Read.All, and Entra ID P1 or P2 | No | Yes | No |
| `GET /policies/defaultAppManagementPolicy` | Policy.Read.All | No | Yes | No |
| `GET /beta/reports/appCredentialSignInActivities` | AuditLog.Read.All | No, off by default | Preview | No |

## What a scan finds

A scan uses the two lists, the two owner calls, `appRoleAssignedTo` and `/oauth2PermissionGrants`. It does not use the other calls yet.

| Found | How |
|---|---|
| App registrations and enterprise applications, including Microsoft's own and those of vendors | The two lists |
| Client secrets and certificates, with name, start and expiry | `passwordCredentials`, `keyCredentials` |
| SAML signing certificates, and which one signs now | Enterprise applications' keys with usage `Sign`; `preferredTokenSigningKeyThumbprint` |
| Owners. Names need User.Read.All | The owner calls |
| What an application may do, and what was given access to it | `appRoleAssignedTo` of every enterprise application, read in both directions |
| What an application may do on behalf of people | `/oauth2PermissionGrants`, if Directory.Read.All is granted. Otherwise shown as unknown |

People assigned to an application are counted. Their names are not kept.

**Entra does not say:**

- a secret's value, which Keyphoenix would not want
- when a credential was created or by whom; only when it becomes valid
- where a secret is stored, or which systems use it
- whether an application still works, or what a vendor holds in its own tenant

**Read, but with limits:**

- **Thumbprints** come from `customKeyIdentifier`. Entra sets it to the thumbprint, but an owner can choose another value. Check the certificate itself before relying on it.
- **SAML and other token signing certificates look the same.** Both are listed as SAML signing certificates; the sign-on mode shows the difference.
- **An owner can make a sign-in certificate look like half of a SAML certificate** by giving both the same identifier and expiry. It is then listed once, as a SAML certificate, with the right expiry.
- **Managed identities** are listed without their certificates. Azure [replaces those itself](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq).
- **Federated credentials**, which have no secret and no expiry, are not listed yet.

**Size.** A scan makes about two calls for each enterprise application and one for each app registration, eight at a time, and stops after an hour. The largest tenant this fits is unknown until it runs against a real one.

## Questions only a real tenant can answer

- Is `User.Read.All` enough to show owner names in the two owner calls? The test reads `/users`, which is not the same thing.
- Which error codes do a missing license, missing consent and an unknown certificate return? Keyphoenix explains the documented ones and shows the code for the rest.
- Do the three entries of a SAML certificate share `customKeyIdentifier` and expiry, and do the key and the password share `keyId`, as documented? If not, a scan shows extra records. It hides none.
- Is `customKeyIdentifier` 20 bytes or 40 characters? Keyphoenix reads both.
- Can the two lists be read with every selected field at once, and how long does a scan of a large tenant take?
- How long after consent do the calls start to work?
- Does the role assignment filter `principalId eq '{id}'` return every Entra role held by a service principal, including custom and scoped ones? Roles that arrive through a group are known to be missing: Microsoft lists those only in a beta call.
- Does `$deltatoken=latest` work for applications and service principals? Microsoft documents it for directory resources in general.

## Write calls, planned for a later stage

Not in the code. `addTokenSigningCertificate`, `PATCH /servicePrincipals/{id}` and `removePassword` need `Application.ReadWrite.OwnedBy`, or `Application.ReadWrite.All` for applications that Keyphoenix does not own. They will use a separate app registration.

## Traps for discovery

- **`passwordCredentials.hint`** holds the first three characters of the secret. Leave it out of the structures that decode responses.
- **A SAML certificate made through Graph also appears as a password.** Match `keyId` and `customKeyIdentifier`, and do not count it as a client secret.
- **`preferredSingleSignOnMode` can be empty** for older SAML apps. Look for signing certificates too.
- **`$expand` returns [at most 20 related objects](https://learn.microsoft.com/en-us/graph/query-parameters)** and does not say that it left some out. Ask for owners one application at a time.
- **Requests that select `keyCredentials`** are limited to 150 a minute per tenant.
