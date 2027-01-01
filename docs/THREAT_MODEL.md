# Keyphoenix threat model

| | |
|---|---|
| Version | 0.8, 2026-12-25 |
| Covers | First release: application, connector framework, Microsoft Entra and demonstration connectors, workflow engine, credential operations, AI assistant |
| Method | STRIDE per component, cross-referenced to OWASP guidance |
| Status | Design-stage. Stage 1 controls were checked against [draft PR 2](https://github.com/tkingovr/keyphoenix/pull/2) at commit `b98c662`, and updated after a second review on 2026-12-25; see [Stage 1 check](#stage-1-check). Later stages are design only. [Section 8](#8-design-proposals) holds proposals and says which are decided. A control counts only when its test passes |

## 1. Summary

Keyphoenix reads credential metadata from an identity provider and, if an administrator turns it on, changes credentials there. It does not need the value of any credential it manages. Its most valuable assets are therefore its own access to Entra and its power to approve and run a change.

Five threats matter most:

1. **Stolen write access can become control of the tenant.** Microsoft warns that whoever can add credentials to an application [can impersonate it](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/delegate-app-roles), including any higher privilege it holds. Tenant-wide write access is close to tenant administrator access. ([E1](#credential-operations), [E3](#credential-operations))
2. **An approval that isn't a human decision.** A script, a stolen session, a restored backup or a plan changed after approval could each run a change nobody agreed to. ([W1 to W5](#workflow-engine))
3. **Hostile text from the directory.** By default [any member user can register an application](https://learn.microsoft.com/en-us/entra/fundamentals/users-default-permissions) and choose its name. That text reaches administrators, emails, exports and the AI. ([C4](#connector-framework), [I1](#ai-assistant))
4. **False confidence.** An incomplete scan, a missed alert or an unproven "verified" can cause the outage the product exists to prevent. ([C5](#connector-framework), [E5](#credential-operations))
5. **History rewritten by someone who controls the database.** A plain hash chain does not stop them. ([A9](#application))

The design answers are read-only operation by default, a separate write identity, server-enforced approvals bound to one exact plan, an AI with no ability to act, and an audit log with a key and checkpoints kept outside the database.

## 2. System and trust boundaries

```mermaid
flowchart LR
  subgraph B1[Untrusted network]
    U[Administrator browser]
    S[API client]
  end
  subgraph B2[Keyphoenix host]
    P[TLS endpoint]
    W[Web and API server]
    D[Discovery and alert jobs]
    G[Guarded outbound client]
    AI[AI assistant, off by default]
    X[Execution worker, off by default]
  end
  subgraph B3[Data zone]
    DB[(PostgreSQL)]
    K[[Key files outside the database]]
  end
  subgraph B4[External services]
    M[Entra and Microsoft Graph]
    H[Webhook and email receivers]
    L[AI provider or Ollama]
    C[Checkpoint store]
  end
  U --> P
  S --> P
  P --> W
  W --> DB
  D --> DB
  X --> DB
  W --> K
  D --> K
  D -->|read identity| G
  X -->|write identity| G
  AI -->|redacted text only| G
  W --> AI
  X --> K
  G --> M
  G --> H
  G --> L
  G --> C
```

| Boundary | What crosses it | Rule |
|---|---|---|
| Client to server | Sign-ins, sessions, API tokens, approvals | Nothing sent by a client is trusted, including tenant, role and plan contents |
| Server to database | All stored data | The database is not trusted with plaintext secrets, or as the only witness to history |
| Discovery to execution | Approved plan references | Separate interfaces, identities and keys. Discovery code cannot reach the write key |
| Server to Graph | Tokens, directory data | Fixed hosts. Responses are untrusted input |
| Server to webhooks and email | Alert content | Destination is untrusted. Content is minimal |
| Server to AI provider | Redacted prompts, model output | Both directions are untrusted. Output is never a command |
| Tenant to tenant | Nothing | No path exists |

## 3. Assets and attackers

| Asset | Worst outcome |
|---|---|
| Write identity's private key | Attacker impersonates applications across the tenant |
| Read identity's private key | Attacker maps every application, owner and expiry |
| Approval authority | Unapproved change, or an outage that looks authorized |
| Credential inventory | A map of weak and expiring access. Sensitive without any secret values |
| Audit log and its key | Malicious activity hidden, or an innocent person blamed |
| Configuration encryption key | All stored connector and notification secrets readable |
| Sessions and API tokens | Impersonation of a Keyphoenix user |
| Alert delivery | Silent expiry and outage |

| Attacker | Starting position |
|---|---|
| Outsider | Can reach the web interface, if it is exposed |
| Ordinary directory user | Can register an application in Entra and choose its text. No Keyphoenix account |
| Low-privilege Keyphoenix user | Valid sign-in, wants approval rights or another tenant's data |
| Malicious or compromised administrator | Can request and possibly approve changes |
| Database or backup reader or writer | Has PostgreSQL access but not the key files |
| Content author | Controls a vendor page, log line or AI model file |
| Supply-chain attacker | Controls a dependency, build step or connector contribution |

## 4. Security assumptions

If one of these is false, the model does not hold.

| # | Assumption | If it fails |
|---|---|---|
| S1 | The host, container runtime and operating system are not compromised | Attacker gets every key the process can read. Not defended |
| S2 | Key files are stored outside the database **and its backups**, readable only by the service account | Encryption at rest and the audit key lose their value |
| S3 | Entra and Graph are honest about directory state, and TLS certificate validation is sound | Verification evidence is worthless |
| S4 | Entra administrators outside Keyphoenix are trusted. They can change any credential directly | Keyphoenix can report such changes, not prevent them |
| S5 | Deployers use HTTPS end to end or a trusted reverse proxy, and set trusted proxy addresses | Sessions exposed; rate limits bypassed with forged headers |
| S6 | At least one checkpoint destination is controlled by someone other than the database administrator | A person holding both the database and the audit key can rewrite history |
| S7 | Administrators read a plan before approving it | Approval becomes a formality |
| S8 | Server clocks are synchronized | Expiry thresholds, session limits and approval windows are wrong |
| S9 | Whoever administers the sign-in provider is trusted to decide who may sign in | They can become any Keyphoenix user. See A3 |

## 5. Threats

**STRIDE:** S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.
**Priority** is a judgment of likelihood and impact before controls: Critical, High or Medium. Controls (K numbers) are listed in [section 6](#6-controls). OWASP references use the 2025 web Top 10 (A), the 2023 API Top 10 (API) and the 2026 LLM Top 10 (LLM).

### Application

| # | STRIDE | Threat | Priority | Controls | OWASP |
|---|---|---|---|---|---|
| A1 | S | Password guessing, credential stuffing or phishing of an administrator | High | K1, K5 | A07, API2 |
| A2 | S | Whoever reaches a new installation first claims the administrator account | High | K2 | A02 |
| A3 | S, E | Single sign-on loop: an Entra administrator grants themselves a Keyphoenix role, or Keyphoenix changes its own sign-in application | High | K3, K22 | A01 |
| A4 | S | Session theft, fixation or reuse after sign-out or a role change | High | K4 | A07 |
| A5 | T | Cross-site request makes a signed-in administrator approve or change settings | High | K6 | A01 |
| A6 | E | User calls an administrator function or edits a role field directly | High | K7, K8 | A01, API3, API5 |
| A7 | I | One tenant's data reaches another through a guessed id, shared cache, job, export or search | Critical | K9 | A01, API1 |
| A8 | T, I | Injection into SQL, HTML or logs through input or directory text | High | K8, K10 | A05 |
| A9 | T, R | A database writer edits, removes or reorders audit entries, or cuts off the newest ones | High | K11, K12 | A08, A09 |
| A10 | R | A shared account or API token hides who acted | Medium | K7, K11 | A09 |
| A11 | I | Secrets appear in logs, errors, traces, audit entries, exports or browser storage | High | K13, K14 | A09, A10 |
| A12 | I, T | A stolen backup reveals configuration, or an encrypted value is copied to another tenant's row | High | K15 | A04 |
| A13 | D | Expensive searches, exports or sign-in floods exhaust the server | Medium | K5, K8 | API4 |
| A14 | T | A malicious dependency, base image or build step ships in a release | High | K16 | A03 |
| A15 | T | A spreadsheet formula in an application name runs when an export is opened | Medium | K10 | A05 |
| A16 | E | An error in a permission, tenant or approval check lets the request through | High | K7 | A10 |

### Connector framework

| # | STRIDE | Threat | Priority | Controls | OWASP |
|---|---|---|---|---|---|
| C1 | E | A connector performs an operation it did not declare, or a read-only connector is asked to write | Critical | K17, K18 | A01, A06 |
| C2 | I, E | A user-supplied webhook or provider address reaches cloud metadata, localhost or the internal network, directly, by redirect or by DNS change (SSRF) | High | K19 | API7 |
| C3 | I | A forged Graph paging link sends the access token to another host | High | K19 | API10 |
| C4 | S, T | An application is named to look like a trusted one, so an administrator approves the wrong target | High | K10, K23 | A06 |
| C5 | D, R | A partial scan, throttling or lost permission makes credentials vanish, closing their alerts | Critical | K20 | A10, API10 |
| C6 | I | The connector stores the secret `hint` (the [first three characters](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential) of each secret) or a private key field | High | K13 | API3 |
| C7 | D | Keyphoenix's own Entra certificate expires and discovery stops silently | High | K20, K21 | A02 |
| C8 | T | A third-party connector contains malicious code | High | K16, K17 | A03 |
| C9 | S, R | Demonstration data is mistaken for real evidence, or a demonstration change reaches a real system | Medium | K18 | A06 |
| C10 | S, I | A webhook receiver cannot tell real alerts from forged ones, or an alert reveals too much | Medium | K24 | API8 |
| C11 | E | Consent is granted for more permission than needed, and nobody notices | High | K21 | A02 |

### Workflow engine

| # | STRIDE | Threat | Priority | Controls | OWASP |
|---|---|---|---|---|---|
| W1 | E | A change runs without approval, through a direct API call, a crafted job or a skipped state | Critical | K25, K26 | API6, A06 |
| W2 | T | The plan, target or Entra state changes between approval and execution | Critical | K25, K27 | A08 |
| W3 | S | A script or stolen API token approves, so no human decided | Critical | K7, K25 | API2, API6 |
| W4 | E | The requester approves their own harmful change | High | K28 | A01 |
| W5 | T | Restoring an old database backup revives an already used or withdrawn approval | High | K27 | A08 |
| W6 | T, D | A crash, retry or timeout repeats a change, or records it as failed when it succeeded | High | K27 | A10 |
| W7 | D | A stuck workflow holds a critical renewal past expiry | High | K20, K29 | A10 |
| W8 | R | The approver later disputes what they agreed to | Medium | K11, K23, K25 | A09 |

### Credential operations

| # | STRIDE | Threat | Priority | Controls | OWASP |
|---|---|---|---|---|---|
| E1 | E | The write identity is stolen and used to add a credential to a highly privileged application | Critical | K15, K18, K22, K30 | A01, A04 |
| E2 | D | The old credential is retired while something still uses it | Critical | K28, K29 | A06 |
| E3 | E | Keyphoenix is steered into changing its own application, its sign-in application or a protected one | Critical | K22 | A01 |
| E4 | D | Activating a SAML certificate before the service provider trusts it breaks sign-in for everyone using that application | High | K28, K29 | A06 |
| E5 | S, R | A credential added by an attacker is accepted as the expected replacement, or an unproven check is shown as passed | High | K29 | A08 |
| E6 | I | An administrator pastes a real secret into a note, plan or confirmation field | High | K13, K14 | A04 |
| E7 | D | Entra signs with a new SAML certificate as soon as it is created, because the old one has already expired | High | K29 | A06 |
| E8 | T | Someone changes a credential directly in Entra during a workflow | Medium | K27, K29 | A08 |

### AI assistant

| # | STRIDE | Threat | Priority | Controls | OWASP |
|---|---|---|---|---|---|
| I1 | T, E | Instructions hidden in an application name, log or vendor page steer the assistant | High | K31, K32 | LLM01 |
| I2 | I | Secrets, tokens or another tenant's data are sent to a model provider | Critical | K9, K13, K33 | LLM02, LLM08 |
| I3 | E | AI output triggers, approves or schedules a change | Critical | K31 | LLM03 |
| I4 | T | A generated plan is well formed but dangerous, such as retiring before verifying | High | K26, K32 | LLM10 |
| I5 | I | An image or link in an answer leaks data when it is displayed | High | K10, K32 | LLM10 |
| I6 | S, T | A confident wrong answer, or a citation that does not support its claim, misleads an approver | High | K23, K34 | LLM07 |
| I7 | T, I | Poisoned documentation enters the retrieval index, or one tenant's content is retrieved for another | High | K9, K34 | LLM05, LLM09 |
| I8 | T | A malicious or altered model or AI library is installed | Medium | K16, K33 | LLM04 |
| I9 | D | Long or repeated prompts run up cost or block the server | Medium | K5, K33 | LLM06 |
| I10 | I, S | An exposed Ollama server lets others read prompts or replace the model | Medium | K19, K33 | LLM04, A02 |

The assistant is not an agent: it has no tools, memory or connections to other agents. If that changes, assess it against the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025-12-09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/) before release. *Agent Goal Hijack* (ASI01) and *Human-Agent Trust Exploitation* (ASI09) already apply in part, through I1 and I6.

## 6. Controls

Stages follow the release plan: **1** foundation, **2** inventory and monitoring, **3** renewal, **4** AI and release. A stage is not finished until the listed tests pass.

### Identity and access

| # | Control | Stage | Test that proves it |
|---|---|---|---|
| K1 | Single sign-on through OpenID Connect with multi-factor sign-in at the provider. Any local account uses a memory-hard password hash and a second factor. **Stage 1 has local accounts with argon2id only; a second factor or single sign-on is required before stage 3 enables any write** | 1, 3 | Forged, expired, wrong-audience and replayed sign-in responses are refused. Writes cannot be enabled while an approver has only a password |
| K2 | First administrator needs a one-time setup token supplied by the operator and never logged | 1 | Setup fails without the token and after first use |
| K3 | Keyphoenix roles are assigned inside Keyphoenix by default. Trusting provider groups is an explicit setting, and role changes raise an alert | 1 | An unexpected group claim grants nothing |
| K4 | Random server-side sessions, stored hashed, in `Secure`, `HttpOnly`, `SameSite` cookies; rotated at sign-in; idle and absolute limits; revoked on role change | 1 | An old session fails after sign-in, sign-out and role change. Browser storage holds no token |
| K5 | Rate limits per account, token, tenant and address, stricter for sign-in, export and AI. Forwarded addresses are trusted only from configured proxies | 1 | Limits hold with forged `X-Forwarded-For` |
| K6 | Cross-origin check on every state-changing cookie request. `GET` never changes state | 1 | Cross-site requests are refused on every such route |
| K7 | Deny by default. Every route declares a permission. Request, approve and administer are separate. **API tokens can never approve, enable writes, or manage users or connections.** A token has only the permissions chosen when it is created, and can only view by default. They expire, are stored hashed, belong to a person and are deleted when that person's role changes | 1 | A generated test calls every route as every role. A route without a permission fails the build |
| K8 | Requests are decoded into strict types with size limits, unknown fields refused and page sizes capped | 1 | Fuzz tests; role and tenant fields in a request body are refused |
| K9 | Tenant comes from the session, never the request. PostgreSQL row-level security is forced, with a serving login that neither owns the tables nor can bypass it; schema updates use a separate login that the server never holds, and the server refuses to start with a login that could change the schema. Jobs, caches, exports and search indexes carry the tenant | 1 | Two-tenant test on every route and job. Queries with no tenant set return nothing |

### Data and audit

| # | Control | Stage | Test that proves it |
|---|---|---|---|
| K10 | Parameterized queries, output escaping, strict content security policy, structured logs, formula-safe CSV. Invisible and direction-changing characters in names are made visible | 1, 2 | Hostile names stay inert in pages, email, logs and CSV |
| K11 | Append-only audit entries: the runtime role may insert and read, not update or delete. Each entry's hash covers the tenant, sequence number and previous entry and needs no key, so anyone can recompute it. A MAC of that hash uses a key that the database holds only wrapped by the master key. A sensitive action and its entry commit together | 1 | Editing, deleting, reordering or moving any entry is detected. If the audit write fails, the action does not happen |
| K12 | Checkpoints signed with Ed25519 are sent on a schedule to a separate destination, and the verifier compares against them. An unsigned checkpoint counts as tampering. With the public key alone, an auditor can check the log against the checkpoints | 1, 4 | Cutting off the newest entries is detected. A forged or altered checkpoint is refused. A missed checkpoint raises an alert |
| K13 | Connectors decode only named, wanted fields, so `hint`, `secretText` and private keys are never held. Raw responses are never logged | 1 | Marker secrets planted in simulated responses appear nowhere in the database, logs, exports or prompts |
| K14 | Redaction before logs, audit, errors and AI. Free-text fields warn on and refuse likely secrets | 1, 3 | Marker tests across every output, including failure paths |
| K15 | Stored secrets use authenticated encryption, bound to tenant, record and field, with random data keys that the master key only wraps. The master key comes from outside the database, preferably a file, since environment variables are easier to expose. Replacing it rewraps the data keys and leaves stored values and the audit chain valid | 1 | A value moved to another row fails to decrypt. Startup fails with a missing or wrong key. After rotation the old master key opens nothing |
| K16 | Dependency, container and secret scanning on every change; pinned versions; a software bill of materials; signed releases; connectors reviewed and compiled in | 1, 4 | A known-vulnerable test dependency fails the build |

### Connectors and network

| # | Control | Stage | Test that proves it |
|---|---|---|---|
| K17 | Connectors declare capabilities: discovery, metadata, dependencies, creation, rotation, revocation, health verification. The core checks the declaration before every call. No runtime plugins | 1 | Every undeclared capability is refused before connector code runs |
| K18 | Read and write are separate interfaces with separate Entra applications and keys. Writes are off unless server configuration **and** an administrator in the app both enable them. Demonstration records are labelled everywhere and cannot share a tenant with a real connector | 1, 3 | With defaults, no code path issues a Graph write and the write key is never loaded |
| K19 | One outbound client. HTTPS only, with certificate checks. Blocks private, loopback, link-local and metadata addresses **at connection time**, on every redirect and address family. Entra and Graph hosts come from a fixed list, and paging links must match it. Internal exceptions name an exact host and port in server configuration | 1, 2 | Tests for DNS rebinding, redirects, IPv6 and encoded addresses, and a hostile paging link. Direct use of any other HTTP client fails the build |
| K20 | Each scan records whether it was complete. Only a complete scan can mark a credential removed. Stale data, failed scans, failed alerts and a stopped scheduler raise their own alerts | 1, 2 | A scan stopped on page two removes nothing and closes no alert |
| K21 | Connection test lists the permissions actually granted, warns about extra ones, and refuses a read identity that can write, whether through a Graph permission or an Entra role. Where it cannot read role assignments, it says so and does not report a pass. Keyphoenix monitors its own certificates | 1, 2 | An over-privileged read identity is refused, including one that holds only an Entra role |
| K24 | Webhooks carry a signature and timestamp, and minimal content. Alert messages link to the app and can never approve anything | 2 | Altered and replayed messages fail the documented check |

### Workflow and credential operations

| # | Control | Stage | Test that proves it |
|---|---|---|---|
| K22 | Fixed refusal to change Keyphoenix's own applications, its sign-in application, or any on a protected list. Applications holding highly privileged permissions are protected by default | 3 | Every write operation is refused for each protected target |
| K23 | Approval screen is built by the server from the stored plan. It shows immutable ids, exact changes, what cannot be undone and which facts are unverified, with AI text visibly separate | 3 | Two applications with the same name are distinguishable |
| K25 | Approval is an unmodifiable record tied to a hash of the exact plan and step, one tenant and one person. It expires, works once and needs a fresh sign-in. The **execution worker** checks it again immediately before the change | 3 | Changed, expired, reused, cross-tenant and token-made approvals are all refused |
| K26 | Fixed state machine. AI and human plans pass the same schema and policy rules, and no rule can be switched off by a plan | 3 | Every undefined state change is refused. Retiring before verifying is refused |
| K27 | Entra state is read before each change and compared with the approved state. The intent is recorded first. An unclear result means read and compare, never blind retry. After a database restore, open approvals are void | 3 | Stopping the server at each step never repeats a change. A restored backup cannot run anything |
| K28 | Retiring a credential always needs its own second approval. Two-person approval is a setting, recommended wherever two administrators exist. Self-approval is marked in the audit log | 3 | Self-approval is refused when the setting is on |
| K29 | The replacement is matched by the id returned or selected, not by being newest. Results are proven, confirmed by a named person, or unknown, and unknown blocks retirement. Stuck work escalates ahead of expiry. Plans state when immediate SAML activation or an interruption is possible | 3 | An unexpected extra credential is flagged, never adopted. Unknown never becomes passed |
| K30 | Narrowest available write access (see [section 7](#7-write-access-to-entra)). Execution runs in its own container when writes are enabled, so the web server never holds the write key. Entra audit events for the write identity are compared with Keyphoenix's record | 3 | The web process cannot read the write key. An Entra change with no matching workflow raises an alert |

### AI assistant

| # | Control | Stage | Test that proves it |
|---|---|---|---|
| K31 | The assistant has no tools, credentials, connector access or ability to approve. It returns text and draft plans only | 4 | The AI module has no code path to connectors, approvals or the state machine |
| K32 | Outside text is marked as data. Output is treated as hostile: strict plan schema, no raw HTML, no remote images, links limited to known documentation | 4 | An injection test set, including names planted in Entra, changes no state and sends no request |
| K33 | Off by default. An administrator chooses the provider and sees what data leaves. Prompts are built from an allowed list of fields. Size, time and cost limits apply. Ollama guidance covers network exposure and pinned models | 4 | Marker secrets never reach a recording provider |
| K34 | Retrieval uses a reviewed list of sources with recorded versions, kept apart from tenant data. A claim is shown as verified only if the server confirms the cited passage exists and a deterministic fact supports it. All others are shown as assumed or unknown | 4 | Invented and mismatched citations are never shown as verified |

### Stage 1 check

Code review and Go test run against commit `b98c662` of PR 2, on simulated Entra data. An earlier check of `44a4d21` found gaps in K7, K9, K14, K16 and K21, which this commit addresses. A second review on 2026-12-25 found that K21 missed Entra roles, and changed K7, K9, K11, K12 and K15; the rows below describe the code after those changes. No call has been proven in a real tenant.

| Control | Result | Evidence or gap |
|---|---|---|
| K1 | Partly | argon2id passwords and equal-time answers. No second factor or single sign-on (R15). Sign-in guesses are limited by address, not by account |
| K2 | Met | `TestSetup` |
| K4 | Met | `TestSessionsEnd`. The web pages keep no token in browser storage |
| K5 | Partly | `TestSignInIsLimited`, `TestClientIP`. Same per-account gap as K1. Failed sign-ins beyond 30 a minute are counted, not written one by one, so strangers cannot fill the audit log (`TestFailedSignInsDoNotFloodTheAuditLog`) |
| K6 | Met | `TestCrossSiteAndMalformedRequests` |
| K7 | Met | `TestAccessRules` tries every route as every role and as two kinds of token. A token has only what it was given, never more than its owner and never what needs a person (`TestTokenScopes`), and is deleted on a role change (`TestSessionsEnd`) |
| K8 | Met | Unknown fields, oversized bodies and wrong types are refused |
| K9 | Met | `TestTenantsAreIsolated`, `TestEveryTableIsIsolated`. The server serves with a login that owns nothing and refuses to start with one that could change the schema (`TestOwnerCannotServe`, `TestOrdinaryDatabaseUsers`); CI checks the Compose logins. A connection cannot move to another Entra tenant |
| K10 | Partly | Strict content security policy; names that people enter refuse invisible characters. Names from a provider show them as codes in the web pages and in CSV, and CSV cells cannot start a formula (`TestVisible`, `TestCell`, `TestExport`). Names in alert emails and webhooks cannot add headers, links or hidden characters (`TestEmail`) |
| K11 | Met | `TestVerifyDetectsTampering`, `TestDatabaseRefusesEdits`, `TestConcurrentWritesKeepOneChain`. A chain rebuilt by someone who holds no key is detected (`TestForgedChainIsDetected`) |
| K12 | Partly | Checkpoints are signed, and anything else is refused (`TestCheckpointsMustBeSigned`). They still go to a file and the log on the same host, so the operator must copy them elsewhere (S6). The signing key is stored wrapped by the master key, so whoever holds the master key and the database can still sign (R4) |
| K13 | Partly | Graph answers are decoded into named fields only. Text from a provider that looks like a secret is redacted before it is stored (`TestHostileText`). A full scan with planted hints, provider messages and people's names leaves none of them in the database, log output or API answers (`TestEntraConnectionFromStartToFinish`) |
| K14 | Partly | `TestSecretsAreRedacted` covers nested values and Entra-style secrets in audit details. Free-text fields do not yet warn about secrets, and other secret formats can pass (R9) |
| K15 | Met | The worker key alone wraps the keys that sign in to providers (`TestUpgradeToWorkerKey`). `TestSealOpen`, `TestOlderDataKeysStillOpen`, `TestWrapKey`, `TestMigrateTwiceAndWrongKey`, `TestRotateKeys`. CI replaces both outside keys in a running installation. Replacing a data key itself is not built; the stored format allows it |
| K16 | Partly | Go, npm, container image and committed-secret checks run in CI. Base images are pinned by digest. A bill of materials and signed releases come with the first release |
| K17 | Met | Scans go through the same check. `TestRegistryRefusesWriteCapabilities`, `TestDiscoverHoldsConnectorToDeclaration` |
| K18 | Met | No write interface, credential or call exists. `TestDemonstrationNeverMixesWithRealData` |
| K19 | Met | Microsoft's two hosts, webhooks and one mail server, all from the worker. Webhooks reach only public addresses on port 443, checked at connection time, with no redirects, and their answers are never read (`TestWebhooksStayOutside`). The operator can allow exact host and port pairs inside the network (`TestExceptionIsExact`); nobody can in the app. Mail is never sent without TLS. `TestTokenStaysWithGraph`, `TestClientRefuses`. Code that creates another client or raw connection fails the build (`TestNoOtherClient`), except the health check. The test covers Go's standard library; a new dependency that brings its own client needs review |
| K20 | Partly | Built in stage 2. Only a complete scan marks records as missing; a gap, failure, timeout or suddenly empty answer marks none (`TestChangesBetweenScans`, `TestScansThatFail`). Scans that died are given up (`TestQueue`). Entra scans report every answer that did not arrive, and one odd or deleted record cannot hold up the rest (`TestDiscoverReportsWhatItCouldNotRead`, `TestDiscoverWhileRecordsAreDeleted`, `TestDiscoverHostileRecords`). Two incomplete scans in a row, data older than two scan intervals and a channel that fails three times each raise an alert (`TestScanProblems`, `TestBrokenChannel`), and an incomplete scan ends none (`TestResolution`). A worker that stopped cannot send anything; the web pages say so, but only to someone who looks (R18). Proven with simulated data only |
| K21 | Partly | A read identity that can write, holds a permission Keyphoenix cannot recognize, or holds any Entra role fails the connection test, which every scan runs first (`TestCheckOutcomes`, `TestReadOnlyNames`, `TestEntraRoleIsRefused`, `TestOwnAccessReadsEveryPage`). Roles that reach the identity through a group are not read. Keyphoenix's own certificates raise the same alerts as others (`TestOwnCertificate`) |
| K24 | Met | Standard Webhooks signatures over id, time and body (`TestWebhookSignature`). Messages carry names and dates, but no directory ids, thumbprints or owners (`TestDemonstration`). Addresses and signing keys are stored encrypted, and a webhook's address is never shown again, because it often works like a password (`TestAlertRoutes`) |

### Entra discovery, 26 December 2026

Reviewed separately before merging. The review found no way for a token or secret to leave, and five weaknesses. Four are fixed: a name that looks like a secret could blank an application's list of permissions, a name could pass for a permission (`TestDiscoverHostileNames`), deleting applications during a scan could keep it partial, and a password could be taken for part of a SAML certificate. The fifth remains: a thumbprint is what Entra reports, and an application's owner can choose it. Nothing may rely on it before the certificate itself is read.

Discovery adds no permission, host or write call. Directory.Read.All and User.Read.All stay optional. The first is broad: it also allows reading users and groups, which Keyphoenix does not do with it.

### Okta discovery, 27 December 2026

| Threat | What was done |
|---|---|
| C2, C3. The address comes from a person, not from the code | Only one name directly under `okta.com`, `oktapreview.com` or `okta-emea.com`, checked when entered and again before each sign-in. The connection can reach no other host. Next-page links must match it (`TestSettings`, `TestStoredAddressIsCheckedAgain`, `TestTokenStaysInTheOrg`) |
| C5. Lost access looks like deleted credentials | Okta answers an application without a role with an empty success. That fails the test, which every scan runs first. An application that signs with a certificate but shows none makes the scan partial (`TestCheckOutcomes`, `TestDiscoverMissingCertificateIsAGap`, `TestOktaConnectionFromStartToFinish`). A role narrowed to some applications cannot be detected |
| C6. Okta can return whole client secrets | No structure has a place for the value, its last characters or its hash. The permission that shows them is off by default and explained where it is turned on (`TestDiscoverWithoutClientCredentials`) |
| K21. The identity can change something | The test asks for 17 scopes that allow changes and fails unless Okta refuses all of them (`TestOwnAccess`). It also refuses the two most powerful roles, if it can see its role. Any other scope that allows changes stays unnoticed |
| Theft of an access token | Tokens are bound to a key that exists only in the worker's memory, unless the application in Okta turns that off. The test then warns |

Reviewed separately before merging. The review found no way for a token or secret to leave and no way to steer requests to another host. Its main finding was that an empty list of certificates passed for a complete scan; that and its other findings are fixed.

### Azure Key Vault discovery, 27 December 2026

| Threat | What was done |
|---|---|
| Keyphoenix becomes a way to every secret in a vault, because somebody gave it a broad role | Before a scan contacts a vault, it asks Azure what Keyphoenix may do there, and leaves the vault alone if that includes reading a value or changing anything (`TestVaultWithExcessAccessIsNotContacted`). The connection test fails for the same reason (`TestCheckOutcomes`). A group in an access policy stays unnoticed. This limits what Keyphoenix does. It does not stop whoever stole its certificate from using the access, which is why the excess is reported as a failure |
| A secret's value reaches Keyphoenix | No code asks for one, and every request made in the connector's tests is compared with a list of allowed addresses (`assertReadOnly`). Tags and content types, where people write notes, have no place in the structures |
| C2, C3. A vault's name or next-page link steers a token elsewhere | The host is made from a checked name and always ends in `.vault.azure.net`. Each vault gets a client that reaches only it. Links must match it (`TestTokenStaysWithItsHost`, `TestVaultIdentifiers`, `TestClientsAreLimitedToTheirHost`) |
| C5. Lost access looks like deleted secrets | An unreadable vault or list is a gap, an answer without a list is an error, and no vault at all fails the test (`TestDiscoverGaps`, `TestDiscoverFailures`, `TestKeyVaultConnectionFromStartToFinish`). A role narrowed to some vaults cannot be detected |

Reviewed separately before merging. The review found no way for a value or token to leave, and no way to steer a token to another host. Its five smaller findings are fixed: many closed vaults could end a scan, a certificate could briefly be listed as a secret, a next-page link was held to its host but not to its list, a loop of links could fill the memory, and a certificate without a date kept scans partial.

K3 applies once single sign-on exists. Nothing found in this check blocks stage 1 from merging. Key rotation (R14) and separate database logins (R17) are now built. A second factor or single sign-on (R15) must land before stage 3 enables any write.

## 7. Write access to Entra

Microsoft Graph has no permission that means "renew credentials only", so this is the largest risk Keyphoenix adds to a tenant.

| Option | Reach if stolen | Recommendation |
|---|---|---|
| No write access, guided steps | None | **Default.** Every workflow must be usable this way |
| Entra custom role with [`servicePrincipals/credentials/update`](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/custom-enterprise-app-permissions), assigned for chosen applications only | Credentials of those applications | **Preferred for writes, if it works in a test tenant.** Needs Entra ID P1. It has not been proven that this role covers every SAML step for an unattended application |
| `Application.ReadWrite.OwnedBy` | Full management of every application the write identity owns, not only credentials | Acceptable fallback. Add ownership one application at a time |
| `Application.ReadWrite.All` | Every application in the tenant, and through them any privilege they hold | Do not recommend. If chosen, require an explicit acknowledgement in setup |

A fifth option, which gives Keyphoenix no write access of its own, is proposed in [section 8](#8-design-proposals).

Even the narrow options allow impersonation of the applications they cover. Highly privileged applications should stay in guided mode (K22).

K22 stops Keyphoenix from misusing the access. It does **not** stop a thief who takes the key and calls Graph directly. Only a narrower grant, key protection (K15, K30) and Entra-side monitoring limit that.

## 8. Design proposals

A second review on 2026-12-25 proposed three changes to the plan for later stages. P3 was approved and built the same day. P1 and P2 are neither built nor proven, and the project owner has not decided on them. They are recorded here so that later work does not close them off by accident.

### P1. Hold no standing write access

Every option in section 7 except guided steps gives Keyphoenix its own permanent permission to change applications, which is why R1 is the largest risk. The alternative is to run an approved change with the approving administrator's own Entra sign-in.

At execution the administrator signs in to Microsoft, with their own second factor and any just-in-time role activation. Keyphoenix receives a short-lived delegated token, uses it for that one change and discards it. It requests no refresh token and stores nothing. In this mode an application [cannot do what the signed-in user could not](https://learn.microsoft.com/en-us/graph/permissions-overview), and `addTokenSigningCertificate` [accepts a delegated token](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addtokensigningcertificate?view=graph-rest-1.0).

| | |
|---|---|
| Gain | A stolen server, database or master key gives no ability to change Entra. Entra's own audit log names the person. It fits the principle of no autonomous destructive actions |
| Cost | Nothing can change unattended. The token passes through the server while the change runs, so a server compromised at that moment could misuse it until it expires. The delegated permission is broad on paper, and inert without a privileged person's sign-in |
| Proposal | Make this the default way to write. Keep a permanent write identity as an explicit choice for unattended rotation |
| To prove | The whole SAML and secret-removal sequence with a delegated token, in a test tenant |

### P2. Make an approval a signature

K25 makes an approval a stored record tied to a hash of the plan. Whoever can write to the database, or steal a session, can create such a record.

If approvers hold passkeys, an approval can be a passkey signature whose challenge is the hash of the exact plan and step. The part that runs the change checks it against the approver's registered key. A forged approval then needs the approver's device, the signature gives the fresh sign-in that K25 asks for, and the stored approval can be checked by anyone later.

- **This decides K1.** Choose passkeys as the second factor for local accounts, not one-time codes, or this design is closed off. Passkeys also resist phishing.
- **Limit.** A passkey signs what the server sends and does not show the plan on the device. A web server that is compromised at the moment of approval can show one plan and ask for a signature on another. Passkey registrations must go through the audit log, and the part that runs changes should learn new keys only from an entry that an existing approver signed.

### P3. Keep the Entra key away from the network (built)

One process used to parse requests from the network and also unwrap the key that signs in to Entra, so a flaw in request handling could reach both.

`keyphoenix worker` is now a second process from the same program, with no listening port. A worker key that only it has wraps the connection keys. It creates certificates, tests connections and runs scans, taking its work from the database. The server refuses to start if it is given that key.

| | |
|---|---|
| Gain | Someone who breaks into the server gets the inventory and can queue tests and scans, but cannot sign in to Microsoft |
| Cost | One more service and one more key to back up |
| Limits | Both processes share a database login and the audit keys, so whoever controls the server can still write false audit entries that no outside checkpoint covers (R4). Someone who controls the host has both keys (R2). `keyphoenix migrate` needs both keys, and runs only during installation and upgrades |
| Proof | `TestWorker`, `TestUpgradeToWorkerKey`, `TestRotateKeys`, and CI checks which container has the key |

## 9. Residual risks

R1 to R13 remain after every control works. R14 to R17 come from the stage 1 design, and R18 and R19 from alerts. R14 and R17 closed on 2026-12-25 and are kept for the record; R15 should close before stage 3. The open ones should appear in the installation guide.

| # | Residual risk | Level | Why it remains, and what reduces it |
|---|---|---|---|
| R1 | Theft of the write identity allows impersonation of every application it covers | High | Entra has no renewal-only permission. Stay in guided mode, or limit the scope and monitor Entra |
| R2 | Full control of the host defeats every control | High | Keys must be readable to be used. A hardware or cloud key service would limit copying, and is not in the first release |
| R3 | In a one-administrator organization, one person or one stolen account can request and approve | High | Requiring two people would lock small teams out. Fresh sign-in, second approval and audit marking only reduce it |
| R4 | Someone holding both the database and the audit key can forge entries made after the last external checkpoint | Medium | Tamper-evident is not tamper-proof. Checkpoint more often, to a store they do not control |
| R5 | A credential may be retired while still in use somewhere | High | Entra cannot show every place a secret is stored, and per-credential usage data is a preview API. Relies on a person's confirmation |
| R6 | An application may fail even though every available check passed | Medium | Entra shows that it issued a sign-in, not that the application accepted it. Needs a person's test sign-in |
| R7 | Prompt injection can still produce misleading text | Medium | No known defense is complete. The assistant cannot act, but it can influence a person who does |
| R8 | An external AI provider sees the metadata sent to it | Medium | Application and owner names can be sensitive. Use a local model, or leave AI off |
| R9 | An administrator can type a secret that detection does not recognize | Medium | Pattern matching misses some formats |
| R10 | The inventory itself is useful to an attacker who gets read access | Medium | Its purpose requires it. Limit roles and exposure to the internet |
| R11 | Changes made directly in Entra are found late, or not at all if logs are unavailable | Medium | Depends on scan frequency, permissions and log retention |
| R12 | An allowed internal address, such as Ollama, is a path into the internal network | Low | Limited to an exact host and port |
| R13 | A flaw in a dependency may be exploited before it is publicly known | Medium | Scanning finds only known flaws |
| R14 | **Closed.** The master key could not be rotated | – | `keyphoenix rotate-master-key` rewraps the data keys. After a suspected leak of the master key together with a copy of the database, the data keys must be treated as known too: replace the connection certificates in Keyphoenix, and treat audit entries not covered by an outside checkpoint as unproven |
| R15 | Stage 1 sign-in is protected by a password alone, so a phished or reused password gives full access to that account | High until K1 is complete | Rate limits and password hashing do not stop phishing. Stage 1 cannot change Entra, which limits the harm. Keep it off the public internet |
| R16 | Networks that force outbound traffic through a proxy cannot run Keyphoenix | Low | A deliberate trade for address checking. Affects availability, not confidentiality |
| R17 | **Closed.** Migrations and the running server shared one database login | – | `keyphoenix migrate` uses the owner's login. The server refuses to start with it |
| R18 | If the worker or its host stops, no alert is sent and nobody is told | Medium | Nothing inside Keyphoenix can report that it is off. Monitor the worker's container from outside |
| R19 | An administrator can send names and expiry dates of credentials to any public address | Low | Alerts are for people outside the app. Only an administrator can add a channel, and the audit log records it |

## 10. Requirement coverage

| Requirement | Controls |
|---|---|
| Secure authentication | K1, K2, K3 |
| Role-based access control | K3, K7 |
| Least-privilege connector permissions | K18, K21, K30 |
| Encryption in transit | K19, S5 |
| Encryption of sensitive stored configuration | K15 |
| Secure secret management | K13, K14, K15, K30 |
| Tenant isolation | K9 |
| Input validation | K8, K10 |
| API rate limiting | K5 |
| CSRF protection | K6 |
| Secure session management | K4 |
| Dependency vulnerability scanning | K16 |
| Sensitive data redaction | K13, K14 |
| Server-side request forgery protection | K19 |
| Prompt injection defenses | K31, K32, K34 |
| Approval enforcement | K7, K25, K26, K28 |
| Tamper-evident audit logging | K11, K12 |
| Discovery separated from execution; read-only by default | K18 |
| Explicit configuration and approval for privileged execution | K18, K25 |
| No secrets in code, logs, database plaintext or frontend state | K4, K13, K14, K15, K16 |
| Connector capability boundaries | K17 |

## 11. Keeping this current

Review this document at the end of each stage, and before merging any change that adds a connector or capability, a Graph permission, an outbound destination, an AI tool or data source, a role, or a way to approve. Record which tests now prove each control. An outside security review is planned before the first release.

Open items that could change the model:

- Decide on proposals P1 and P2 in section 8, and prove P1 in a test tenant.
- Prove the scoped custom role in section 7 in a test tenant.
- Choose the default checkpoint destination.
- Confirm how a legal request to erase personal data is met when names appear in the audit chain. Storing directory ids instead of names in entries would help.

## References

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/0x00_2025-Introduction/)
- [OWASP API Security Top 10 2023](https://github.com/OWASP/API-Security/blob/master/editions/2023/en/0x11-t10.md)
- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
- [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0): suggested checklist for the outside review, especially V6 to V10 and V16
- OWASP cheat sheets: [Threat Modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html), [Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html), [SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), [Multi-Tenant Security](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html), [LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- Microsoft: [Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference), [application registration security](https://learn.microsoft.com/en-us/entra/identity-platform/security-best-practices-for-app-registration), [security operations for applications](https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications)
- PostgreSQL: [row security policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
