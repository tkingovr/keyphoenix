# Okta calls

Every call Keyphoenix makes to Okta. **Documented** means checked against Okta's documentation on 26 and 27 December 2026. **Proven** means it worked in a real org. Nothing is proven yet: the connector is tested only against a simulator.

**Test connection** in Keyphoenix makes every call below except `GET /api/v1/apps/{id}`. It tries the calls about secrets, public keys and groups on Keyphoenix's own application only, so proving them also takes a scan. Run both against a real org and record the result here.

| Call | Scope | Needed | Documented | Proven |
|---|---|---|---|---|
| [`POST /oauth2/v1/token`](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/), signed with Keyphoenix's key | none | Yes | Yes | No |
| [`GET /api/v1/apps`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application/other/listapplications) | okta.apps.read | Yes | Yes | No |
| [`GET /api/v1/apps/{id}/credentials/keys`](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ApplicationCredentials/) | okta.apps.read | Yes | Yes | No |
| [`GET /api/v1/apps/{id}/credentials/secrets`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationssopublickeys/other/listoauth2clientsecrets) | okta.apps.read | Only with the setting for client credentials | Yes | No |
| [`GET /api/v1/apps/{id}/credentials/jwks`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationssopublickeys/other/listjwk) | okta.apps.read | Only with the same setting | Yes, in two forms; Keyphoenix reads both | No |
| [`GET /api/v1/apps/{id}/groups`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationgroups/other/listapplicationgroupassignments) | okta.apps.read | No | Yes | No |
| `GET /api/v1/apps/{id}`, to see whether an application was deleted during a scan | okta.apps.read | Yes | Yes | No |
| [`GET /oauth2/v1/clients/{id}/roles`](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/roleassignmentclient/other/listrolesforclient) | okta.roles.read | No, but without it Keyphoenix cannot see how broad its role is | Yes | No |

## Access

What Keyphoenix can do in Okta is limited twice: by the scopes granted to its application, and by the administrator role assigned to it.

- **Scopes.** Only `okta.apps.read`, and optionally `okta.roles.read`. Listing the scopes an application holds [seems to need a super administrator](https://devforum.okta.com/t/scope-okta-appgrants-read-requires-super-admin/34566), which Keyphoenix must not be. The test therefore asks for 17 scopes that allow changes and expects Okta to refuse each one. Okta's System Log may show these refusals at every test and scan. A scope outside that list would not be noticed. If it can see its role, the test also refuses Super Administrator and Organization Administrator.
- **Role.** A custom role with [View applications and their details](https://help.okta.com/oie/en-us/content/topics/security/custom-admin-role/about-role-permissions.htm), for all applications. An application without a role [gets an empty answer and no error](https://support.okta.com/help/s/article/receiving-a-200-response-code-and-an-empty-response-body-when-making-an-api-request-to-okta-when-using-an-oauth-access-token-as-authorization), so Keyphoenix treats an empty answer as lost access. It does the same when Okta lists no certificate for an application that signs with one.
- **Cover all applications.** If the role covers only some, Okta leaves the others out without saying so. Keyphoenix then cannot know they exist. If the role is narrowed later, a scan marks the rest as missing.
- **View client credentials** is a separate permission, off by default in Keyphoenix. Okta [shows only the last four characters](https://developer.okta.com/docs/guides/client-secret-rotation-key/main/) of a secret by default, but an org can turn that protection off. Keyphoenix has no place for the value either way. Someone who stole its key would not be so careful.

Requests are signed with a key that lives only as long as the sign-in ([DPoP](https://developer.okta.com/docs/guides/dpop/oktaresourceserver/main/)). Okta [requires this by default](https://support.okta.com/help/s/article/receiving-use-dpop-nonce-error-when-requesting-access-token) for new API Services applications, and it makes a leaked token useless. The test warns if the application does not require it.

## What a scan finds

| Found | How |
|---|---|
| Applications, including deactivated ones | The list, with `includeNonDeleted` |
| Signing certificates of SAML and WS-Federation applications, with expiry, and which one signs now | The keys of each application. Dates and thumbprint are read from the certificate itself |
| Applications that share a certificate | The signing key named in the list |
| Assigned groups | The groups of each application |
| Client secrets and public keys, with creation date and whether they are turned off | Only with the setting |

**Okta does not say:**

- when a client secret or public key should be replaced; they have no expiry date
- who is responsible for an application
- which systems use a credential
- which Okta permissions other applications hold, unless a super administrator asks

**Not listed yet:**

- Okta API tokens. They [expire after a period without use](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/apitoken/other/listapitokens), so their date moves and needs its own alert rules
- certificates of external identity providers that Okta trusts
- public keys that an application publishes itself; the application shows a note
- passwords that Okta fills in for people

**Size.** A scan makes one to three calls for each application, one at a time, because Okta limits calls for the whole org. It waits when Okta says so, and stops after an hour.

## Questions only a real org can answer

- Does the custom role see the certificates, groups and public keys, or do some of them need another permission?
- Does Okta refuse any of these calls for its own built-in applications, or for those without stored keys? Every scan would then be partial.
- Is a refused scope always answered with `invalid_scope`? Any other answer fails the test, on purpose.
- Does the Admin Console accept the downloaded key as it is?
- Which form does the list of public keys have?
- Do all 17 scope names still exist? Okta would refuse an outdated name as well, and the test could not tell.
- Do the API addresses ask for a DPoP nonce? Okta says not at present. Keyphoenix handles both.

## Not supported

Custom domains, and Okta's government domains. Keyphoenix signs in only to addresses under `okta.com`, `oktapreview.com` and `okta-emea.com`.
