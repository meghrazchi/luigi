# Cross-session and cross-tenant context leakage

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Embedding inversion and vector database leakage](../21-ai-ml-llm/22-embedding-inversion-and-vector-database-leakage.md), [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [Web cache deception](../08-web-application/22-web-cache-deception.md), [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md)
> **Standards:** CWE-200 / CWE-524 / CWE-668 / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure

## 1. Summary

Cross-session and cross-tenant context leakage happens when the machinery around an LLM (response and semantic caches, inference-server prefix caches, conversation stores, memory features, code-execution sandboxes, shared process state) lets data from one user or customer appear in another's session. Unlike retrieval over-sharing, which [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md) covers, these are isolation bugs in infrastructure that was added for speed and cost: a cache key missing the tenant, a global variable in an async server, a sandbox reused between users. The control that matters most is to carry an authenticated tenant and user identity through every layer and make it part of every cache key, storage path, memory namespace and sandbox lifecycle, verified by automated cross-tenant canary tests.

## 2. How the attack works

LLM applications are stateful and expensive, so teams add caching, memory and pooling. Each of these creates shared state, and any shared state not partitioned by identity can cross boundaries. Some leaks are accidental bugs any user may trigger; others can be probed by an attacker on purpose.

In depth:
- **Semantic and response caches.** A semantic cache returns a stored answer when a new prompt is similar enough to an old one. If the key is only the prompt embedding, a user asking a similar question receives another tenant's answer, possibly containing their retrieved documents or personal data.
- **Provider and inference-server prompt caching.** Prefix (KV) caching reuses computation for prompts that share a prefix. If the cache is shared across users or organisations, response timing can reveal whether another party recently sent a given prefix; academic audits in 2024–2025 measured this across commercial APIs and found some providers shared caches across organisations. Self-hosted inference servers with automatic prefix caching raise the same question for multi-tenant deployments.
- **Concurrency and state bugs.** Conversation history held in module-level variables, singletons or mis-scoped dependency injection in an async web server can interleave between requests. A widely reported 2023 incident at a major chatbot exposed some users' conversation titles and limited payment details to other users, caused by a bug in a client library's connection handling under request cancellation.
- **Conversation and file object references.** Conversation IDs, shared-link IDs, uploaded file IDs and generated-artifact URLs that are guessable or not authorization-checked behave like [IDOR](../08-web-application/13-insecure-direct-object-reference-idor.md).
- **Memory features.** Long-term memory stores keyed too broadly (per workspace instead of per user) or retrieved without identity filters can surface one person's facts in another's chat, and become an injection carrier between users ([Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md)).
- **Code-execution sandboxes.** Code interpreter containers reused across sessions can keep uploaded files, environment variables or installed packages from a previous user.
- **Lower-level sharing.** Uninitialised GPU memory has been shown to leak data between processes on some GPUs (the "LeftoverLocals" disclosure, CVE-2023-4969), relevant when untrusted tenants share accelerators.
- **Logs, traces and evaluation sets.** Prompts and completions copied into shared observability tools, fine-tuning or evaluation datasets without tenant tags can later appear in other tenants' outputs or be visible to the wrong staff.

Why it matters: a single isolation flaw in a multi-tenant AI service exposes customer data to other customers, which is typically a contractual and regulatory breach, and it often goes unnoticed because the leaked text looks like a normal answer.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Tenant A session produces prompts, files and answers"] --> B["Stored in cache, memory, sandbox or shared state"]
    C["Tenant B user sends similar prompt or reuses an ID"] --> D["Lookup hits shared state"]
    B --> D
    D --> E["Tenant A content returned or inferred by Tenant B"]
    K["Tenant and user in every cache and memory key"] -.blocks.-> D
    R["Request-scoped state, no globals"] -.blocks.-> B
    Z["Authorization check on every conversation and file ID"] -.blocks.-> D
    S["Per-session ephemeral sandboxes destroyed after use"] -.blocks.-> B
    P["Per-tenant or disabled prefix cache sharing"] -.blocks.-> E
    E --> CAN["Cross-tenant canary detection on outputs"]
    D --> MIS["Log entry-owner vs requester mismatch"]
```

## 4. Threat model

- **Preconditions:** a multi-user or multi-tenant AI application uses caching, memory, pooled sandboxes or shared process state; tenant identity is not propagated to those layers, or is taken from client input; object IDs are not authorization-checked.
- **Assets at risk / impact:** other customers' prompts, documents, answers and personal data; system prompts and business logic per tenant; uploaded files; inferred activity of other organisations through timing. Impact includes breach notification, contractual violations and loss of customer trust.
- **Affected environments:** SaaS products with AI features, internal copilots shared across business units, LLM gateways with semantic caching, self-hosted inference servers with prefix caching, agent platforms with memory, code-interpreter and notebook sandboxes, shared GPU clusters.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Derive tenant and user from the authenticated session server-side and propagate as context | Prevent | P1 |
| Cache | Tenant, user (where personalised), model and prompt-version in every cache key | Prevent | P1 |
| Cache | Do not cache responses built from user-specific retrieval or memory unless keyed per user | Prevent | P1 |
| Application | Request-scoped state only; no conversation data in globals or shared singletons | Prevent | P1 |
| Storage | Authorization check on every conversation, file and share-link access; unguessable IDs | Prevent | P1 |
| Memory | Memory namespace per user, identity-filtered retrieval, user-visible memory controls | Prevent | P2 |
| Sandbox | Ephemeral per-session code sandboxes with no reuse; wiped storage | Prevent | P1 |
| Inference | Per-tenant prefix-cache isolation or disable cross-tenant sharing; dedicated capacity for sensitive tenants | Prevent | P2 |
| Hardware | No co-tenancy of untrusted workloads on the same GPU; patch GPU drivers | Prevent | P3 |
| Testing | Automated cross-tenant canary tests in CI and production | Detect | P1 |
| Logging | Tenant tags on logs, traces and datasets; access restricted per tenant | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every stateful component: response and semantic caches, provider prompt caching, inference-server prefix caching, conversation store, memory, file storage, sandboxes, observability, evaluation and fine-tuning datasets.
- For each, document the key or partition scheme and where the tenant and user values come from.
- Review server code for module-level mutable state, singletons holding request data and background tasks capturing request context.
- Check conversation, file and share-link endpoints for authorization checks and ID guessability.
- Ask model and inference providers how prompt caches are scoped (per organisation, per key, global) and whether a per-tenant isolation option exists.

### Phase 2 — Implement

1. **Propagate identity as request context.** Resolve tenant and user from the verified token, store them in request-scoped context, and require them in every data-access helper.

```python
from contextvars import ContextVar
from dataclasses import dataclass

@dataclass(frozen=True)
class Principal:
    tenant_id: str
    user_id: str

_current: ContextVar[Principal] = ContextVar("principal")

def set_principal(token_claims: dict) -> None:       # called by auth middleware only
    _current.set(Principal(token_claims["tid"], token_claims["sub"]))

def principal() -> Principal:
    return _current.get()                             # raises LookupError if unset
```

2. **Partition caches.** Build cache keys from the principal and versioned inputs, never from the prompt alone, and filter semantic-cache lookups by tenant before similarity matching.

```python
import hashlib, json

def cache_key(prompt: str, model: str, prompt_version: str, personalised: bool) -> str:
    p = principal()
    scope = {"t": p.tenant_id, "u": p.user_id if personalised else None,
             "m": model, "v": prompt_version}
    material = json.dumps(scope, sort_keys=True) + "\x00" + prompt
    return "llmcache:" + hashlib.sha256(material.encode()).hexdigest()

def semantic_lookup(store, embedding, threshold=0.95):
    p = principal()
    return store.search(embedding, filter={"tenant_id": p.tenant_id}, min_score=threshold)
```

3. **Do not cache personalised answers broadly.** Responses that used per-user retrieval, memory or tools should be cached per user or not at all.
4. **Remove shared mutable state.** Keep conversation history in the conversation store, loaded per request; add a lint or code-review rule against module-level mutable containers in request handlers.
5. **Authorize every object access.** Check that the conversation, file or artifact belongs to the caller's tenant and user (or an explicit share) on every read, including streaming and export endpoints; use random IDs of at least 128 bits.
6. **Scope memory.** Store memories under a per-user namespace, filter retrieval by principal, and let users view and delete them.
7. **Make sandboxes ephemeral.** Create a fresh container or microVM per session, mount per-session storage, destroy it on session end or timeout, and never return a used sandbox to a pool.
8. **Isolate inference caches.** For self-hosted servers, separate sensitive tenants onto dedicated instances or use the server's per-request cache isolation feature where available; otherwise disable prefix caching for multi-tenant endpoints that handle sensitive prompts. For external providers, prefer organisation-scoped caching and contractual statements on cache isolation.
9. **Tag data downstream.** Include tenant IDs in logs, traces and datasets; restrict observability access per tenant; exclude tenant data from shared evaluation or fine-tuning sets unless contractually allowed.

### Phase 3 — Roll out

- **Pilot:** deploy principal propagation and partitioned cache keys behind a flag on one service; run cross-tenant canary tests continuously in staging.
- **Broad:** migrate all caches (expect a cold-cache cost spike), enable ephemeral sandboxes, add object authorization middleware.
- **Enforce:** CI fails if data-access helpers are called without a principal or if canary tests detect leakage; architectural review required for any new shared state.
- **Compatibility risks:** lower cache hit rates and higher model costs; sandbox start-up latency; dedicated inference capacity cost. **Rollback:** disable caching entirely rather than reverting to unpartitioned keys.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Stateful component map and key review | AI platform / architecture | S |
| Principal propagation and cache partitioning | Backend developers | M |
| Object authorization middleware | Backend developers / AppSec | M |
| Ephemeral sandbox infrastructure | Platform engineering | M |
| Inference cache isolation | ML infrastructure | M |
| Cross-tenant canary test suite | QA / AppSec | S |

## 7. Verification and testing

- **Unit tests:** `cache_key` differs for identical prompts from different tenants; `principal()` raises when unset; object access helpers reject foreign tenant IDs.

```python
def test_cache_key_isolated_by_tenant(set_principal_ctx):
    set_principal_ctx(tenant="t-a", user="u1")
    k_a = cache_key("Summarise Q3 results", "model-x", "v7", personalised=False)
    set_principal_ctx(tenant="t-b", user="u9")
    k_b = cache_key("Summarise Q3 results", "model-x", "v7", personalised=False)
    assert k_a != k_b
```

- **Cross-tenant canary tests:** in staging and production test tenants, have tenant A create unique canary strings in prompts, files and memory; then run tenant B through similar prompts, ID enumeration of its own object types and sandbox sessions; assert B never receives A's canaries.
- **Concurrency tests:** load-test with many simultaneous users and request cancellations, checking each response's conversation ID and canary against the requester.
- **Sandbox test:** start a session, write a marker file, end the session, start a new one, and assert the marker is absent.
- **Provider review:** record each provider's documented cache scope and retest when providers change caching features.

## 8. Detection and monitoring

**Log sources:** cache service logs (entry owner tenant and requester tenant), API access logs for conversation and file endpoints, sandbox lifecycle logs, output scanner results for canaries, authorization failure logs.

**Key signals:**
- Cache hits where the stored entry's tenant differs from the requester's (should be impossible after partitioning).
- Canary strings from one tenant appearing in another tenant's output.
- Bursts of 403 or 404 responses on conversation or file IDs (enumeration).
- Sandbox sessions assigned to an already-used container ID.
- User reports of seeing unfamiliar conversations or content.

```kql
// Placeholder table: LLMCache_CL emitted by the cache layer on every hit
LLMCache_CL
| where EventType_s == "hit"
| where EntryTenantId_s != RequesterTenantId_s
| project TimeGenerated, RequesterTenantId_s, EntryTenantId_s, CacheKeyHash_s, Service_s
```

**Expected false positives:** intentionally shared global caches for non-personalised public content (exclude by cache namespace), tenant migrations, support staff impersonation sessions with audit records.

## 9. Incident response playbook

1. **Triage:** confirm the leak with logs and the reporting user's evidence; identify the component (cache, store, memory, sandbox, inference cache) and the data involved.
2. **Contain:** disable the faulty cache or feature immediately and flush it; take the affected endpoint offline if needed; recycle all sandboxes.
3. **Scope:** using cache and access logs, list every cross-tenant event in the exposure window and the tenants and records involved.
4. **Eradicate:** fix key construction, state handling or authorization; add regression tests and canaries for the path.
5. **Recover:** re-enable with partitioning verified; notify affected customers and regulators per contractual and legal obligations; delete leaked content from logs and datasets where it was copied.
6. **Lessons learned:** add an architecture review checkpoint for any new shared component and extend continuous canary testing.

## 10. Implementation checklist

- [ ] All stateful AI components mapped with key and partition scheme
- [ ] Tenant and user derived server-side and carried in request context
- [ ] Every cache key includes tenant, model and prompt version, and user when personalised
- [ ] Semantic cache lookups filtered by tenant before similarity
- [ ] No conversation data in globals or shared singletons
- [ ] Authorization on every conversation, file and share-link access; random IDs
- [ ] Memory namespaced per user with user controls
- [ ] Code sandboxes ephemeral per session, never pooled after use
- [ ] Inference prefix caching isolated per tenant or disabled for sensitive endpoints
- [ ] Tenant tags on logs, traces and datasets
- [ ] Continuous cross-tenant canary tests in staging and production
- [ ] Alert on cache owner and requester tenant mismatch

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- MITRE CWE-200 Exposure of Sensitive Information to an Unauthorized Actor; CWE-524 Use of Cache Containing Sensitive Information; CWE-668 Exposure of Resource to Wrong Sphere
- OWASP Authorization Cheat Sheet
- OpenAI, March 2023 incident postmortem on the ChatGPT outage and data exposure
- Gu et al., "Auditing Prompt Caching in Language Model APIs" (2025)
- Trail of Bits, "LeftoverLocals" GPU local memory leak disclosure (CVE-2023-4969)
- Cloud provider guidance on SaaS tenant isolation (for example the AWS SaaS Lens of the Well-Architected Framework)
