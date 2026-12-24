# Market analysis: credential lifecycle management

Research date: 24 December 2026. Status: draft.

Weighted to the scope of the first release: discover Microsoft Entra application credentials and supported SAML certificates, identify upcoming expirations, understand dependencies, and guide administrators through safe renewal and verification.

## 1. Conclusions

1. **The gap is not empty.** Expiry discovery and alerting for Entra app credentials is crowded, including by free, self-hosted, MIT-licensed tools. Automated client secret rotation is offered by several vendors. Neither is a differentiator on its own.
2. **SAML certificate rotation in Entra is also already automated by at least one vendor.** Keyfactor publishes an Entra extension that adds a SAML signing certificate and makes it active. Redblock markets an agent that also updates the application side and checks SSO.
3. **The most credible opening is the change itself, not the inventory.** We found no product documented as combining, in one open-source and self-hostable tool: both Entra credential types, evidence of who still uses a credential, a human-approved staged renewal, app-specific SAML guidance, and verification afterwards. This is a finding about the sources we read, not proof that none exists.
4. **Microsoft is the main competitor.** Entra already has expiry emails for SAML certificates, preview recommendations, a preview per-credential usage report, and sign-in logs. A new product must connect these better than the admin center does.
5. **Reuse libraries, not platforms.** Microsoft's Graph and MSAL libraries and the common SAML libraries are permissively licensed. Vault (BSL) and Infisical's rotation code (enterprise license) should not be incorporated.

## 2. How to read this document

| Label | Meaning |
|---|---|
| **Verified** | Stated in official documentation, or in the project's own README, license or source code, which we read |
| **Third-party** | Reported by someone other than the vendor; not confirmed |
| **Hypothesis** | Our inference; needs testing |
| **Not found** | Not mentioned in the pages we read. This is not evidence that the feature is missing |

No product was installed or tested. "Verified" means documented, not that we saw it work. Many pages were read through a fetch service that returns stored copies, mostly dated October to December 2026. Section 10 lists what we could not read.

## 3. Overlap with the first release

| Product | Entra app secrets and certs | Entra SAML signing certs | Usage or dependency evidence | Renewal | Post-change verification | Open source / self-hosted |
|---|---|---|---|---|---|---|
| Microsoft Entra ID | Yes | Yes | Partial: usage report, sign-in logs | Manual, or scripted through Graph | Manual, documented steps | No |
| Keyfactor Command + Entra extension | Certificates only | Yes | Not found | Automated | Not found | Extension is Apache-2.0; Command is commercial, self-hosting available |
| Redblock | Not found | Yes; Entra support not explicitly stated | Not found | Automated, including the application side | Yes, SSO check | Not found |
| ManageEngine Key Manager Plus | Yes | Not found | Not found | Automated for secrets; certificates can be renewed and deployed | Not found | Commercial |
| Akeyless | Client secrets | Not found | Not found | Automated, with grace period | Not found | SaaS control plane, self-run gateway |
| Infisical | Client secrets | Not found | Not found | Automated, two overlapping secrets | Not found | Self-hostable; rotation code is enterprise-licensed |
| HashiCorp Vault | Client secrets | Not found | Not found | Automated (static roles, Enterprise) | Not found | Source-available (BSL); feature is Enterprise |
| Delinea Secret Server | Client secrets | Not found | Not found | Automated, cloud edition only | "Heartbeat" credential check | Commercial |
| CyberArk PAM | Client secrets (third-party) | Not found | Not found | Automated (third-party) | Not confirmed | Commercial |
| GitGuardian NHI Governance | Metadata | Not found | Partial: identities and permissions | Not found | Not found | Commercial |
| Okta ISPM | Enterprise apps, with expiry dates | Not found | Permissions and scopes | Event hooks to Workflows | Not found | Commercial SaaS |
| AppAlert | Yes | Yes | Not found | No, read-only | Not found | Not found |
| entra-secret-monitor | Yes | Yes, optional | No | No | No | MIT, single container |
| "Renewal on approval" Azure Function | Yes | No, stated by author | No | Automated after human approval | Not found | MIT, self-deployed |

Sources for each row are in sections 4 and 5.

## 4. The eleven named products

### Microsoft Entra ID

**Verified capabilities**
- Self-signed SAML certificates are valid for three years by default. Emails go out [60, 30 and 7 days before expiry](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/tutorial-manage-certificates-for-federated-single-sign-on), to at most five addresses.
- Preview recommendations flag [application credentials](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-renew-expiring-application-credential) and [service principal credentials](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-renew-expiring-service-principal-credential) that expire within 30 days. The second covers SAML signing certificates in its action plan.
- Recommendation emails go to [Application Administrators, and only if someone is actively assigned the role](https://learn.microsoft.com/entra/identity/monitoring-health/overview-recommendations).
- A preview report shows [last use and expiry for every application credential](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-usage-insights-report). It needs a P1 or P2 license.
- Service principal sign-ins are grouped by [service principal, status, IP address and resource](https://learn.microsoft.com/da-dk/entra/identity/monitoring-health/concept-service-principal-sign-ins).
- Graph can [create a SAML signing certificate](https://learn.microsoft.com/graph/api/serviceprincipal-addtokensigningcertificate?view=graph-rest-1.0). A separate property [chooses which certificate signs](https://learn.microsoft.com/powershell/module/microsoft.graph.applications/update-mgserviceprincipal).
- [App management policies](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-app-management-policies) can restrict new secrets and credential lifetimes.
- Defender app governance has policies for unused and expiring credentials, for customers who also hold [Workload ID Premium](https://learn.microsoft.com/da-dk/defender-cloud-apps/app-governance-secure-apps-app-hygiene-features).

**Verified limitations**
- Microsoft says customers must still [monitor, replace, activate, coordinate the application's update, and remove old certificates](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/tutorial-manage-certificates-for-federated-single-sign-on). Authentication may fail if the application is not updated.
- Built-in SAML expiry emails [cannot be customized](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/application-management-certs-faq), and may not be sent if SAML settings were never verified in the admin center.
- The per-credential usage API is [beta and unsupported in production](https://learn.microsoft.com/en-us/graph/api/resources/appcredentialsigninactivity).

### Okta

**Verified capabilities**
- Creates an admin task [60 days before a SAML certificate expires](https://support.okta.com/help/s/article/saml-certificate-expiration-notifications-in-okta). Okta issues these certificates for 10 years.
- Certificates can be [generated and assigned through the API](https://developer.okta.com/docs/guides/updating-saml-cert/main/).
- Identity Security Posture Management inventories [service accounts, API keys, tokens and workload identities](https://help.okta.com/ispm/en-us/content/topics/ispm/nhi.htm), and covers [Okta, Salesforce and Entra workload identities](https://help.okta.com/ispm/en-us/content/topics/ispm/workload-identities-inventory.htm) with credential expiry dates.

**Verified limitation:** Okta's guide says uploading the certificate to the application is manual, and users cannot sign in until it is done.

### Keyfactor

**Architecture (verified):** Command has [web, application and SQL Server tiers](https://software.keyfactor.com/Core-Hosted/v12.5.1/Content/InstallingServer/Logical%20Architecture.htm), with orchestrators and gateways reaching certificate authorities and certificate stores. It is offered [self-hosted, hosted, as SaaS, or on Kubernetes](https://www.keyfactor.com/products/command).

**Verified capabilities**
- Discovery, alerts, and [approval workflows for enrollment and revocation](https://www.keyfactor.com/products/command).
- The public [Entra extension](https://github.com/Keyfactor/azure-application-orchestrator) inventories and manages app registration certificates and enterprise application SAML signing certificates across a tenant.

**Verified limitations**
- For SAML, adding a certificate replaces the existing one and makes it active in the same operation, according to the extension's README. Its [source](https://github.com/Keyfactor/azure-application-orchestrator/blob/HEAD/AzureEnterpriseApplicationOrchestrator/Client/GraphClient.cs) agrees: it writes only the new certificate to the service principal, then immediately sets it as active. That operation leaves no overlap period in Entra.
- Its SAML store type requires handling the private key.
- The README describes certificates only, not client secrets.

**This is the closest named competitor for Entra SAML certificates.** No public price was found.

### CyberArk and Venafi

**Verified:** These are now one product line under Palo Alto Networks. Venafi TLS Protect became CyberArk Certificate Manager, whose SaaS version is [now Next-Generation Trust Security](https://www.paloaltonetworks.com/network-security/next-gen-trust-security/certificate-manager). The self-hosted version runs on the [Trust Protection Foundation](https://docs.paloaltonetworks.com/trust-protection-foundation/Docs/26.2/TopNav/Content/Release-Documents/What_s_New_in_Venafi_Platform.php). It automates [TLS discovery, issuance, renewal and validation](https://www.paloaltonetworks.com/resources/datasheets/certificate-manager-self-hosted).

**Third-party:** CyberArk's privileged access product has an [Azure application key plugin](https://secappslearning.com/post/cyberark-cpm-cloud-plugins-guide-2026-aws-azure-gcp-credential-rotation-testing-deployment-and-enterprise-best-practices) that creates, stores and cleans up client secrets. CyberArk's own documentation pages for it exist but would not load.

**Not found:** Entra SAML signing certificate support.

### Akeyless

**Architecture (verified):** [SaaS control plane with a customer-run gateway](https://docs.akeyless.io/docs). Keys are split into fragments, one of which the customer can hold.

**Verified capabilities**
- [Rotates client secrets of Entra apps](https://docs.akeyless.io/docs/create-an-azure-rotated-secret) and supports a grace period with two valid secrets.
- Recommends the narrower `Application.ReadWrite.OwnedBy` permission, a useful precedent for us.
- [Certificate lifecycle management](https://docs.akeyless.io/docs/certificate-lifecycle-management.md): network discovery, issuance, renewal, provisioning and expiry events.

**Limitation:** the control plane is SaaS; no fully self-hosted edition was found. SAML was not found.

### GitGuardian

**Verified capabilities**
- NHI Governance reads [Entra applications, service principals, and secret and certificate metadata](https://docs.gitguardian.com/nhi-governance/azure-entra-integration), never secret values. Enterprise plan.
- [Integrations](https://docs.gitguardian.com/nhi-governance/integrate-your-sources) cover secrets managers, CI, Kubernetes, AWS, Okta, Auth0, Slack, Snowflake and others.
- The ggscout collector [hashes secrets locally](https://docs.gitguardian.com/nhi-governance/integrate-your-sources) and can write to [most supported secrets managers](https://docs.gitguardian.com/ggscout-docs/integrations).

**Limitation:** no Entra credential rotation or SAML coverage was found on the Entra integration page. Its strength is finding exposed secrets and mapping identities.

### HashiCorp Vault

**Verified capabilities**
- The [Azure secrets engine](https://developer.hashicorp.com/vault/docs/secrets/azure) creates short-lived service principals, or credentials for existing ones.
- Static roles rotate a long-lived client secret on a schedule and can import existing credentials. They require an Enterprise license.

**Verified limitations:** managing existing principals needs the broad `Application.ReadWrite.All` permission. Applications must be integrated with Vault. The license is [BSL 1.1](https://github.com/hashicorp/vault/blob/HEAD/LICENSE), which is not open source. SAML signing certificates were not found.

### Infisical

**Verified capabilities**
- [Entra client secret rotation](https://infisical.com/docs/documentation/platform/secret-rotation/azure-client-secret.md) with two overlapping credentials. An [Okta client secret rotation](https://infisical.com/docs/api-reference/endpoints/secret-rotations/okta-client-secret/list.md) endpoint is also listed.
- [Certificate management](https://infisical.com/docs/documentation/platform/pki/overview.md): internal and external certificate authorities, network discovery, ACME, EST and SCEP enrollment, syncs, alerts and approvals.

**Verified limitations**
- [Secret rotation starts on the paid Pro plan](https://infisical.com/pricing), listed at $20 per identity per month billed annually. Approval workflows for secrets and certificates are Enterprise.
- Rotation source sits in the `ee` directory under a [restrictive enterprise license](https://github.com/Infisical/infisical/blob/HEAD/backend/src/ee/LICENSE.md).
- SAML signing certificates were not found.

**This is the closest named competitor on accessibility and self-hosting.** Entra SAML support would be a plausible extension for it (hypothesis).

### cert-manager

**Verified:** Apache-2.0 Kubernetes controller for issuing and renewing X.509 certificates. [Versions 1.22 and 1.21 are supported](https://cert-manager.io/docs/releases/) as of this research.

**Limitation:** it runs on Kubernetes and manages certificates there. No Entra app credential or SAML coverage was found. Complementary, not competing.

### Smallstep

**Verified:** `step-ca` is an Apache-2.0 [online certificate authority](https://github.com/smallstep/certificates) for TLS and SSH, with ACME and OIDC, cloud identity and other provisioners. Its README points users needing multiple authorities, active revocation, high availability, a web admin UI or role-based access to the commercial product.

**Limitation:** it issues certificates; it does not manage credentials held in SaaS applications. Complementary.

## 5. Other products in the proposed gap

These were not on the original list, and several overlap more than the named products do.

### Commercial

| Product | Relevance | Evidence |
|---|---|---|
| [Redblock](https://redblock.ai/resources/blog/last-mile-saml-certificate-rotation) | Gets a new SAML certificate from the identity provider, updates the target application, stores it in a vault and checks SSO. It directly targets the hardest step. Human approval, rollback and pricing were not found | Verified as a vendor claim |
| [AppAlert](https://appalert.online/docs/entra-app-secret-expiration-notification) | Alerts on Entra secrets, certificates, SAML and Application Proxy certificates, and can notify app owners. Read-only | Verified |
| [Token Watch](https://aztokenwatch.com/blog/entra-app-registration-certificate-expiry) | Read-only app registration expiry alerts, with a free plan | Verified |
| [Certificates & Secrets Tracker](https://marketplace.microsoft.com/en-us/product/saas/enkaytech.certificates_secrets_tracker_enkaypro) | Expiry tracking for app registrations | Verified |
| [ManageEngine Key Manager Plus](https://www.manageengine.com/in/key-manager/help/manage-azure-app.html) | Discovers all tenant apps and auto-renews secrets. Requires `Application.ReadWrite.All` | Verified |
| [Delinea Secret Server](https://docs.delinea.com/online-help/secret-server/rpc-heartbeat/rpc/rpc-secret-templates/templates/azure_application_registration_secret_template_for_rpc.htm) | Rotates app registration secrets. Cloud only; stops if an app has more than 10 secrets | Verified |
| [Oasis, now Cyera Identity](https://startwithidentity.com/vendors/ai-identity/oasis-security/) | Broad NHI platform with ownership, posture and rotation; quote-only pricing | Third-party |

Astrix, Entro (whose help is now hosted by SailPoint), Clutch and Token Security also sell NHI platforms. We did not assess them.

### Open source

| Project | What it does | License |
|---|---|---|
| [entra-secret-monitor](https://github.com/benjaminmue/entra-secret-monitor) | Multi-tenant expiry monitoring in one container, with web UI, JSON and PRTG output, and optional enterprise app and SAML coverage | MIT |
| [entra-app-credential-expiry](https://github.com/truone01/entra-app-credential-expiry) | Read-only PowerShell report covering app registrations and enterprise apps | MIT |
| [Renewal on approval](https://the-itguy.de/posts/entra-id-app-secrets-and-certificates-daily-check-renewal-on-approval/) | Azure Function: daily check, human approval, then renewal into Key Vault. Excludes SAML | MIT ([repository](https://github.com/constantinhager/BlogAssets)) |
| [Expiry runbooks](https://duo-infernale.ch/tackling-expiring-entra-id-client-secrets-and-saml-certificates/) | Azure Automation reports for secrets and SAML certificates | MIT ([repository](https://github.com/Quattro99/PowerShellScripts)) |
| [SAML rollover preflight](https://github.com/enricoaboujaoude-droid/saml-certificate-rollover-preflight) | Offline check that current, overlap and final trust sets are safe. No live connection | MIT |
| [Entra governance portal](https://github.com/nicolaibaralmueller/entra-identity-governance-portal) | [Inventory, owners, risk flags, optional expiry email](https://techcommunity.microsoft.com/discussions/microsoft-entra/made-a-self-hosted-entra-id-governance-portal-for-appidentity-sprawl-open-source/4533415), per its author's post. We could not read the repository | Unknown |
| [Nomyr](https://github.com/nomyr-security/nomyr) | Early open-source NHI platform with a vision close to ours: discovery, governance and lifecycle. 14 commits and no stars when its page was stored in September 2026 | AGPL-3.0 core, Apache-2.0 SDKs |
| [OpenA2A AIM](https://opena2a.org/nhi) | Identity and governance for AI agents | Apache-2.0 |

## 6. What already exists, and what may be open

| Step in the first release | How occupied | Basis |
|---|---|---|
| Discover credentials | Crowded | Verified |
| Alert before expiry | Crowded, including free tools | Verified |
| Find who still uses a credential | Data exists in Entra, but takes manual work | Microsoft's report and logs are verified; a [community guide](https://techcommunity.microsoft.com/discussions/microsoft-entra/an-entra-app-credential-is-expiring-which-workload-still-uses-it/4550363) builds the answer from Log Analytics queries |
| Rotate a client secret | Crowded, mostly paid | Verified |
| Approve before renewal | Available in part | Keyfactor (enrollment) and the Azure Function are verified |
| Rotate a SAML certificate in Entra | Occupied by Keyfactor; possible with Graph | Verified |
| Update the SAML application | Mostly manual; Redblock automates it | Verified as documented |
| Verify and close out | Thin | Hypothesis, from the absence of documentation |

## 7. Potential differentiation (hypotheses)

None of these is proven. Each has a cheap test.

| # | Hypothesis | Why it is plausible | What would disprove it | Test |
|---|---|---|---|---|
| H1 | Administrators fear the change more than they lack a list | Alerting is already free, yet Microsoft still describes a manual, coordinated process | Interviews show that simply missing the expiry date causes most outages | Interview 8 to 10 Entra administrators about their last expiry incident |
| H2 | Usage evidence for each credential is valuable | It shows whether an old credential is still in use | Sign-in data is missing, late or too coarse in real tenants | Query two or three real tenants, with and without P1 |
| H3 | App-specific SAML instructions are worth maintaining | Each application has its own procedure, and some accept only one certificate at a time | Vendor steps change too often, or most apps can read Entra metadata automatically | Write guides for five common apps and time their use |
| H4 | A staged, approved SAML change is safer than one-step replacement | Keyfactor's documented operation activates on add | Buyers already wrap Keyfactor in their own change process and see no benefit | Demonstrate both flows in a test tenant |
| H5 | Smaller organizations will self-host | Several small self-hosted tools exist | They prefer a hosted service, or will not grant Graph permissions | Ask in the H1 interviews; track pilot installs |
| H6 | Not storing secret values is a selling point | GitGuardian, Token Watch and AppAlert promote read-only or no-value access | Buyers expect the tool to deliver secrets too | Ask in the H1 interviews |

**Recommended position:** a safe-change assistant for Entra credentials, rather than another expiry dashboard or secrets vault.

**Main threats:** Microsoft moves its preview features to general availability and joins them up; Infisical adds SAML; Redblock moves down-market; Entra apps move to managed identities and federated credentials, which removes secrets altogether. The last is good for customers, so the product should recommend it where possible.

## 8. Consequences for the first release

1. **Start read-only.** `Application.Read.All` is enough for inventory, as [entra-secret-monitor](https://github.com/benjaminmue/entra-secret-monitor) shows. Usage evidence needs further read permissions.
2. **Make renewal permission optional and separate.** Prefer `Application.ReadWrite.OwnedBy` where the administrator accepts the ownership requirement. Several competitors ask for `Application.ReadWrite.All`.
3. **Treat create, activate and remove as separate, approved steps** for SAML. Graph exposes creation and activation separately.
4. **Handle client secrets carefully.** Creating one [through Graph](https://learn.microsoft.com/graph/api/application-addpassword) returns its value once. To honor "no unnecessary access to secret values", guide the administrator to create it, or write it straight to their vault.
5. **Label dependency confidence.** Sign-in logs show observed use, not every dependency. Absence of recent use is not proof that a credential is unused.
6. **Do not depend on the beta usage API.** Work without it, and state when P1 data is unavailable.
7. **Do not claim SAML verification that was not performed.** Checking the active Entra certificate does not prove the application accepts it. A real sign-in, or the administrator's confirmation, is needed.
8. **Check tenant policy first.** App management policies may block new secrets, so read them before proposing a renewal.

## 9. Reusable components and licensing

This table assumes the project uses Apache-2.0, the license of this repository. It is an engineering review, not legal advice. We read the top-level license of each repository, not every dependency's.

| Component | License | Use |
|---|---|---|
| [MSAL Python](https://github.com/AzureAD/microsoft-authentication-library-for-python), [MSAL Go](https://github.com/AzureAD/microsoft-authentication-library-for-go) | MIT | **Use** for Entra sign-in |
| Graph SDKs: [Python](https://github.com/microsoftgraph/msgraph-sdk-python), [Go](https://github.com/microsoftgraph/msgraph-sdk-go), [.NET](https://github.com/microsoftgraph/msgraph-sdk-dotnet), [JavaScript](https://github.com/microsoftgraph/msgraph-sdk-javascript) | MIT | **Use** one, matching the chosen language |
| [pyca/cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD | **Use** for certificate parsing |
| [python3-saml](https://github.com/SAML-Toolkits/python3-saml), [node-saml](https://github.com/node-saml/node-saml) | MIT | **Candidate** for a test SAML application |
| [pysaml2](https://github.com/IdentityPython/pysaml2); [crewjam/saml](https://github.com/crewjam/saml) | Apache-2.0; BSD-style | **Candidate**, same use |
| [Keyfactor Entra extension](https://github.com/Keyfactor/azure-application-orchestrator) | Apache-2.0 in README and source headers, but the LICENSE file the README links to was missing | **Reference** for Graph SAML calls. Confirm the license file before copying |
| [SAML rollover preflight](https://github.com/enricoaboujaoude-droid/saml-certificate-rollover-preflight) | MIT | **Evaluate** for overlap checks. Version 0.1.0, so review the code first |
| [entra-secret-monitor](https://github.com/benjaminmue/entra-secret-monitor) | MIT | **Reference** for grouping credentials and avoiding false alarms |
| [step-ca](https://github.com/smallstep/certificates), [cert-manager](https://github.com/cert-manager/cert-manager), [approver-policy](https://github.com/cert-manager/approver-policy) | Apache-2.0 | **Integrate later**; not needed for the first release |
| [Vault Azure plugin](https://github.com/hashicorp/vault-plugin-secrets-azure), [OpenBao](https://github.com/openbao/openbao) and its [plugins](https://github.com/openbao/openbao-plugins) | MPL-2.0 | **Integrate by API.** Copied files must stay under MPL-2.0 |
| [Infisical](https://github.com/Infisical/infisical) core | MIT outside `ee` | **Integrate by API** |
| Infisical `ee` directory, including rotation | Enterprise license | **Do not copy** or ship |
| [Vault](https://github.com/hashicorp/vault) 1.15 and later | BSL 1.1, becoming MPL-2.0 after four years | **Do not embed.** Connecting to a customer's Vault is a separate matter |
| [Nomyr](https://github.com/nomyr-security/nomyr) core | AGPL-3.0-only | **Do not copy** into a permissively licensed project |
| [AzureHound](https://github.com/BloodHoundAD/AzureHound) | GPL-3.0 | **Do not copy** into a permissively licensed project |
| Entra governance portal | Unknown | **Do not copy** unless a license is confirmed |

**Before adding any third-party code:** confirm the license at the exact version used, scan transitive dependencies, keep copyright and NOTICE text, and record it in a third-party notices file.

**Why Apache-2.0:** it is easy to adopt and includes a patent grant, but lets others sell a hosted copy. AGPL-3.0 discourages that, but some companies avoid it.

## 10. Limits of this research

- **No hands-on testing.** Trials of Keyfactor's Entra extension and Infisical would be the most useful next checks.
- **CyberArk's documentation for Azure application keys and its Secrets Manager SaaS datasheet would not load.** Those claims rest on a third-party guide, or were left out.
- **Pricing is mostly unpublished.** "Expensive" remains a hypothesis for Keyfactor, CyberArk and Akeyless; only Infisical's prices were read.
- **License for Microsoft's expiry recommendations is unconfirmed.** Microsoft's pages say it varies. One open-source project says it needs Workload ID Premium.
- **One open-source project, [nhi-governance-engine](https://github.com/JoshuaOmosa/nhi-governance-engine), could not be read** and is not assessed.
- **Maturity of the open-source projects was not measured**, apart from Nomyr's.
- **No customer evidence was collected.** Every demand claim is a hypothesis.
