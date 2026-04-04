# CVM Platform Research — Provider Evaluation Skill

Evaluate whether a platform is suitable for CVM integration by researching its API authentication model, credential lifecycle, and OIDC federation capabilities. Produce a structured assessment that maps directly to CVM's Provider trait, ProviderCapabilities struct, and ROADMAP.md appendix format.

## Input

$ARGUMENTS — The platform name(s) to research (e.g., "Snyk", "PagerDuty and Slack", "ServiceNow"). If empty, ask the user which platform(s) to evaluate.

## Instructions

For EACH platform specified, execute the following research phases IN ORDER. Do not skip phases or produce shallow summaries — the user expects meticulous API documentation research with exact endpoints, request schemas, and constraints.

### Phase 1: Discovery — Authentication Model Inventory

Research ALL authentication mechanisms the platform offers for API access. For each mechanism found, document:

- **Type name** (e.g., "API Key", "OAuth 2.0 Access Token", "Service Account Token", "Personal Access Token")
- **How it's created** (UI only? API? OAuth flow?)
- **What it authorizes** (full account access? scoped permissions? specific resources?)
- **Lifetime** (never expires? configurable TTL? fixed TTL? sliding window?)
- **Whether it can be revoked via API**

Present as a table:

```
| Mechanism | Create via API? | Scoped? | TTL? | Revoke via API? |
|-----------|----------------|---------|------|-----------------|
```

**Research methodology:** Search for:
1. `{platform} API authentication documentation`
2. `{platform} API token types OAuth`
3. `{platform} developer docs authentication reference`
4. Fetch the official API authentication/getting-started docs page directly

### Phase 2: OIDC Federation Assessment

Determine whether the platform supports OIDC federation for API access (NOT for SSO — specifically for programmatic API authentication):

- Does the platform accept external OIDC tokens for API access?
- Does the platform act as an OIDC provider (outbound only, like TFC)?
- Is there an open feature request for OIDC API authentication?
- Does the platform support OAuth 2.0 client credentials grant for machine-to-machine access?

**Classification:**
- **Native OIDC (Passthrough):** Platform accepts OIDC tokens directly for API auth → CVM adds policy/audit value only, not credential brokering
- **No OIDC (Broker):** Platform requires static credentials → CVM adds maximum value as STS broker
- **Partial:** Platform has OAuth but not OIDC federation → evaluate client credentials flow

### Phase 3: Deep Dive — CVM-Viable Credential Type

Identify the SINGLE BEST credential type for CVM to vend. Selection criteria (in priority order):

1. **Must be creatable via API** (UI-only = disqualified)
2. **Prefer scoped credentials** over full-access credentials
3. **Prefer credentials with native TTL** over never-expiring credentials
4. **Prefer credentials with API-based revocation** over UI-only revocation

For the selected credential type, document with EXACT details:

#### Creation API
```
HTTP_METHOD ENDPOINT_URL
Authorization: {auth_header_format}
Content-Type: application/json

{
  "exact": "request body schema",
  "with": "all required and optional fields"
}

Response: {status_code}
{
  "response": "schema with key fields noted"
}
```

Note: If the docs are JS-rendered and WebFetch fails, try:
- The `.md` suffix version of the URL
- The OpenAPI/Swagger spec
- Official SDK source code on GitHub
- Third-party API documentation aggregators

#### Scoping/Permissions Model
- How are permissions/scopes defined?
- Can scopes be set per-credential or only at the app/account level?
- What is the scope format? (e.g., `resource:action`, `resource.operation`, flat strings)
- List representative scopes (at least 8-10 examples)

#### TTL/Expiry Mechanism
- Does the platform support native TTL on credentials? What field? What format?
- What is the default lifetime? What is the minimum? Maximum?
- Can the org enforce TTL caps/policies?
- If no native TTL: what is the zombie credential risk?

#### Revocation API
```
HTTP_METHOD ENDPOINT_URL
Authorization: {auth_header_format}

Response: {status_code}
```

Also document:
- Can individual credentials be revoked, or only all-at-once?
- Is there a list/enumerate endpoint for cleanup?
- What is the propagation delay for revocation?

#### Verification/Status API
- Can CVM verify a credential is still active after creation?
- Can CVM verify the actual granted scopes match what was requested?

### Phase 4: CVM Integration Design

Map the research findings to CVM's architecture:

#### ProviderCapabilities

```rust
ProviderCapabilities {
    native_ttl: bool,       // Can set expiry at creation time?
    suspendable: bool,      // Can disable/suspend without deleting?
    revocable: bool,        // Can delete/revoke via API?
    scopeable: bool,        // Can limit permissions per-credential?
    verifiable: bool,       // Can verify scopes post-creation?
}
```

#### TTL Tier Classification

| Tier | Meaning | CVM Behavior |
|------|---------|-------------|
| **Tier 1** | Platform-native TTL (e.g., `expires_on`, `expired-at`, fixed 1h) | CLI mode safe. No CVM scheduler needed. |
| **Tier 2** | Platform supports suspend/disable | Server mode schedules suspend at TTL. |
| **Tier 3** | Revocation only, no native TTL | Server mode or `cvm gc` required. CLI warns. Zombie risk. |

#### Bootstrap Credential

What long-lived "admin" credential does CVM need to store in order to mint short-lived credentials for workloads? Document:
- What type of credential is it?
- How is it created (one-time setup)?
- What permissions does it need?
- Can it be rotated programmatically?

#### Architecture Diagram

```
┌─────────────┐    OIDC Token     ┌──────────┐   {API CALL}        ┌──────────┐
│  Workload   │ ────────────────→ │   CVM    │  ─────────────────→ │ Platform │
│             │ ← ─ ─ ─ ─ ─ ─ ─  │   STS    │ ← ─ ─ ─ ─ ─ ─ ─ ─ │   API    │
│             │  {credential}     │          │  {response}          │          │
└─────────────┘                   └──────────┘                     └──────────┘
```

Fill in the specific API call and credential type.

### Phase 5: Constraints & Red Flags

Document ALL constraints, limitations, and gotchas discovered:

- **API-creation constraints** (e.g., "API tokens are UI-only", "one token per org — creating replaces existing")
- **Scoping limitations** (e.g., "scopes fixed at app registration, not per-token")
- **Revocation gaps** (e.g., "no per-token revocation, rely on TTL")
- **Rate limits** on credential creation/deletion
- **Propagation delays** for credential operations
- **Prior art** — does any existing tool (Vault secrets engine, Aembit, etc.) already do this?
- **Secret visibility** — is the credential value shown once (OTR) or retrievable later?

### Phase 6: Verdict & Roadmap Output

#### Go/No-Go Decision

Classify the platform:

| Verdict | Criteria |
|---------|----------|
| **Strong candidate** | API-creatable + scoped + TTL or revocable + no OIDC federation |
| **Viable with caveats** | API-creatable but missing scoping OR revocation OR has significant constraints |
| **Not viable** | Cannot create credentials via API, OR platform has native OIDC federation (passthrough only) |
| **Defer** | Promising but API is in beta/preview, or key capabilities are undocumented |

#### ROADMAP.md Appendix Entry

Produce the exact text to append to ROADMAP.md Section 10 (Appendix: API Reality Constraints), following this template:

```markdown
### {Platform Name} (v0.X.0)

**What works for automated credential vending:**

1. **{Credential Type}** — {summary}
   - Create: `{METHOD} {ENDPOINT}`
   - Auth: {auth mechanism for the creation call}
   - TTL: {native TTL details or "None — Tier 3 only"}
   - Scope: {scoping mechanism}
   - Revoke: `{METHOD} {ENDPOINT}`

**Key constraints:**
- {constraint 1}
- {constraint 2}
- {constraint N}
```

#### Provider Section Entry

Produce the exact text to add to ROADMAP.md Section 5 (v0.2.0), following this template:

```markdown
**{Platform Name} — {Credential Type} (Tier {N}: {description})**

{1-2 sentence summary of CVM integration.}

- Create: `{METHOD} {ENDPOINT}`
- Auth: {bootstrap credential description}
- TTL: {TTL details}
- Scope: {scoping description}
- Revoke: `{METHOD} {ENDPOINT}`
- {Any additional key fields}
- Constraint: {most important constraint}

\```rust
ProviderCapabilities {
    native_ttl: {bool},
    suspendable: {bool},
    revocable: {bool},
    scopeable: {bool},
    verifiable: {bool},
}
\```
```

#### Platform Expansion Table Row

Produce the exact row to add to the ROADMAP.md Section 6.3 table:

```
| **{Platform}** | Broker | {credential type} | Tier {N} ({detail}) | No | Yes/No | Yes/No |
```

---

## Quality Gates

Before delivering results, verify:

- [ ] ALL authentication mechanisms inventoried (not just the obvious one)
- [ ] OIDC federation status confirmed with evidence (not assumed)
- [ ] Creation API has exact endpoint URL, HTTP method, and request body
- [ ] Scoping model includes real scope examples from the platform
- [ ] TTL mechanism documented with field names and formats
- [ ] Revocation endpoint documented OR explicitly noted as missing
- [ ] ProviderCapabilities booleans are justified by evidence
- [ ] TTL tier classification is correct and justified
- [ ] Bootstrap credential requirements documented
- [ ] All constraints/red flags captured
- [ ] Roadmap output text is ready for direct insertion
- [ ] Verdict is one of: Strong candidate / Viable with caveats / Not viable / Defer

## Parallel Execution

When researching multiple platforms, launch parallel background research agents — one per platform. Each agent should follow Phases 1-5 independently. Phase 6 (verdict + roadmap output) should be done by the primary agent after synthesizing all results.

## After Research

After delivering findings, ask the user:

1. Should I add these to ROADMAP.md now?
2. Should I add the provider crate(s) to the workspace structure and feature flags?
3. Should I update the AnyProvider enum?
