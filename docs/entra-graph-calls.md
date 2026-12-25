# Microsoft Graph calls

Every call Keyphoenix makes or plans to make. **Documented** means checked against Microsoft's documentation on 24 December 2026. **Proven** means it worked in a real tenant. Nothing is proven yet, because the project has no test tenant.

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
| `GET /servicePrincipals/{id}/oauth2PermissionGrants` | Directory.Read.All | No | Yes | No |
| `GET /auditLogs/signIns` | AuditLog.Read.All, and Entra ID P1 or P2 | No | Yes | No |
| `GET /policies/defaultAppManagementPolicy` | Policy.Read.All | No | Yes | No |
| `GET /beta/reports/appCredentialSignInActivities` | AuditLog.Read.All | No, off by default | Preview | No |

## Questions only a real tenant can answer

- Is `User.Read.All` enough to show owner names in the two owner calls? The test reads `/users`, which is not the same thing.
- Which error codes do a missing license, missing consent and an unknown certificate return? Keyphoenix explains the documented ones and shows the code for the rest.
- How long after consent do the calls start to work?
- Does the role assignment filter `principalId eq '{id}'` return every Entra role held by a service principal, including custom and scoped ones? Roles that arrive through a group are known to be missing: Microsoft lists those only in a beta call.
- Does `$deltatoken=latest` work for applications and service principals? Microsoft documents it for directory resources in general.

## Write calls, planned for a later stage

Not in the code. `addTokenSigningCertificate`, `PATCH /servicePrincipals/{id}` and `removePassword` need `Application.ReadWrite.OwnedBy`, or `Application.ReadWrite.All` for applications that Keyphoenix does not own. They will use a separate app registration.

## Traps for discovery

- **`passwordCredentials.hint`** holds the first three characters of the secret. Leave it out of the structures that decode responses.
- **A SAML certificate made through Graph also appears as a password.** Match `customKeyIdentifier` and do not count it as a client secret.
- **`preferredSingleSignOnMode` can be empty** for older SAML apps. Look for signing certificates too.
- **Requests that select `keyCredentials`** are limited to 150 a minute per tenant.
