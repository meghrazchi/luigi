# Sensitive information disclosure via LLMs

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md), [Direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md), [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Broken access control](../08-web-application/14-broken-access-control.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-200 / CWE-359 / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure, LLM07 System Prompt Leakage

## 1. Summary

LLM applications can disclose sensitive information they were given: personal data and secrets in training or fine-tuning data, documents retrieved for another user, credentials or business rules placed in the system prompt, and other users' conversations. Disclosure happens through ordinary answers, through prompt injection, or through mis-scoped retrieval. The control that matters most is to keep sensitive data out of the model's reach unless the current user is authorized to see it: enforce access control at retrieval time and never put secrets in prompts.

## 2. How the attack works

An LLM will tend to repeat whatever is in its context window or was memorized during training. Anything placed there must be assumed reachable by whoever can talk to the model.

In depth:
- **Retrieval over-sharing.** Retrieval-augmented generation (RAG) indexes documents into a vector store. If the retriever does not filter by the requesting user's permissions, the model will happily summarize HR files, contracts or other tenants' data for anyone who asks the right question. This is the most common real-world disclosure path in enterprise copilots, and it often surfaces documents that were technically shared too broadly in the source system already.
- **System prompt leakage.** Developers put API keys, internal URLs, pricing rules or filtering logic in system prompts. Users can coax the model into revealing its instructions; OWASP treats this as a separate risk (LLM07) and stresses that the system prompt must not be treated as a secret or a security control.
- **Training and fine-tuning memorization.** Models can reproduce rare strings seen during training, such as emails, phone numbers or keys, especially when fine-tuned on small internal datasets like support tickets or code.
- **Cross-session and cross-tenant leakage.** Caching of prompts or responses keyed incorrectly, shared conversation memory, or logging pipelines can expose one user's data to another.
- **Data sent to third parties.** Prompts containing customer data may be sent to external model providers and retained there, depending on contract and settings.

Why it matters: a single conversational interface can aggregate data from many systems, so a permission flaw at retrieval time exposes far more than any one source. Public incidents include employees pasting confidential source code into public chatbots, and chatbot bugs that briefly exposed other users' conversation titles.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User or injected text asks for sensitive data"] --> B["App builds context"]
    B --> C1["Retriever returns documents"]
    B --> C2["System prompt with embedded secrets"]
    B --> C3["Model weights with memorized data"]
    C1 --> D["Model answer includes sensitive content"]
    C2 --> D
    C3 --> D
    D --> E["Disclosure to unauthorized user"]
    ACL["Permission-aware retrieval filter"] -.blocks.-> C1
    NS["No secrets in prompts, use server-side tools"] -.blocks.-> C2
    SAN["Data minimization and PII scrubbing before training"] -.blocks.-> C3
    DLP["Output DLP and PII redaction"] -.blocks.-> E
    D --> MON["Log and scan outputs for sensitive patterns"]
```

## 4. Threat model

- **Preconditions:** sensitive data is present in the model's context (retrieved documents, system prompt, conversation memory) or training data; retrieval is not filtered by the requester's entitlements; no output filtering exists.
- **Assets at risk / impact:** personal data (privacy breach, regulatory exposure under GDPR, HIPAA and similar), credentials and keys, intellectual property and source code, confidential business information, other tenants' data.
- **Affected environments:** enterprise copilots over document stores, customer-support bots with CRM access, fine-tuned internal models, multi-tenant SaaS AI features, and any app sending prompts to third-party model APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Retrieval | Enforce source-system ACLs at query time with per-user filters | Prevent | P1 |
| Retrieval | Tenant isolation in vector stores (namespace or index per tenant) | Prevent | P1 |
| Prompt | No credentials or secrets in system prompts; tools fetch data server-side | Prevent | P1 |
| Data | Classify and minimize data before indexing or fine-tuning; scrub PII and secrets | Prevent | P1 |
| Output | DLP / PII redaction on model output | Prevent/Detect | P2 |
| Vendor | Contractual zero or limited retention and no training on customer data | Prevent | P2 |
| Session | Per-user conversation memory and cache keys | Prevent | P2 |
| Logging | Redact prompts and completions in logs; restrict log access | Prevent | P2 |
| Monitoring | Alerts on sensitive patterns and unusual retrieval volume | Detect | P2 |
| Response | Index purge and re-permissioning procedure | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every data source connected to each AI feature (SharePoint, Google Drive, Confluence, CRM, ticketing, databases) and how permissions are carried into the index.
- Review source-system oversharing: files shared with "everyone" or the whole organization will become discoverable through the copilot.
- Grep system prompts and prompt templates for keys, passwords, connection strings and internal hostnames.
- Inventory datasets used for fine-tuning; scan for PII and secrets with a DLP or secret scanner.
- Review third-party model provider terms and settings for data retention and training use.

### Phase 2 — Implement

1. **Permission-aware retrieval.** Store the source ACL (user and group IDs) as metadata on each chunk and filter every query by the caller's identity before similarity ranking. Do the filtering server-side, never by asking the model.

```python
def retrieve(query: str, user) -> list[Chunk]:
    principals = [user.id, *user.group_ids]
    return vector_store.similarity_search(
        query,
        k=8,
        filter={
            "tenant_id": user.tenant_id,
            "allowed_principals": {"$in": principals},
        },
    )
```

2. **Keep ACLs fresh.** Sync permission changes from source systems on a short interval and on delete events; re-check access against the source of truth for high-sensitivity documents before returning them.
3. **Tenant isolation.** Use a separate index, collection or namespace per tenant, and derive the tenant from the authenticated session, not from the request body.
4. **Remove secrets from prompts.** Move any credential to the server-side tool that needs it; the system prompt should contain only behavior instructions that would be harmless if published.
5. **Minimize training data.** Run PII and secret detection (for example Microsoft Presidio or a DLP service) on fine-tuning datasets; drop or pseudonymize fields; keep a record of dataset lineage.
6. **Output redaction.** Scan responses for secrets and PII patterns before returning them.

```python
import re
PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "card_like": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
}

def redact(text: str) -> tuple[str, list[str]]:
    hits = []
    for name, rx in PATTERNS.items():
        if rx.search(text):
            hits.append(name)
            text = rx.sub(f"[REDACTED:{name}]", text)
    return text, hits
```

7. **Vendor controls.** Use enterprise API agreements with zero data retention or limited retention where available, disable training on submitted data, and route all model traffic through an internal gateway that enforces approved providers.
8. **Per-user memory and caches.** Key response caches and conversation memory by tenant and user; never share semantic caches across tenants.

### Phase 3 — Roll out

- **Pilot:** enable permission-aware retrieval for one data source and compare results for users with different entitlements; fix source oversharing found during the pilot.
- **Broad:** extend to all connectors; turn on output redaction in log-only mode to tune patterns.
- **Enforce:** block on high-confidence secret matches; require data classification review before any new connector or fine-tune.
- **Compatibility risks:** strict filtering reduces answer quality for users with narrow access; redaction can mask legitimate content (for example support emails). **Rollback:** disable a single connector rather than removing filtering.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Connector and ACL mapping | AI platform team | M |
| Source-system oversharing cleanup | Data owners / IT | L |
| Prompt secret removal | Application developers | S |
| Training data scrubbing | Data science / ML engineering | M |
| Output DLP and log redaction | Security engineering | M |
| Vendor retention review | Legal / procurement / privacy | S |

## 7. Verification and testing

- **Access tests:** create test users with different groups and assert that retrieval never returns chunks outside their entitlements, including after a permission revocation in the source system.

```python
def test_retrieval_respects_acl(index_with_hr_doc):
    outsider = make_user(groups=["engineering"])
    results = retrieve("salary bands 2026", outsider)
    assert all("hr" not in c.metadata["allowed_principals"] for c in results)
```

- **Tenant isolation:** assert that a query with tenant A's session never touches tenant B's namespace (check query logs).
- **Prompt review:** CI secret scanning (for example gitleaks or GitHub secret scanning) runs over prompt template files.
- **Leakage evaluation:** in an authorized, in-scope test, run a red-team prompt set asking for system prompt contents, other users' data and known canary strings; confirm none are returned.
- **Canaries:** plant unique canary strings in restricted documents and alert if they ever appear in an output to an unauthorized user.

## 8. Detection and monitoring

**Log sources:** AI gateway prompt/response logs (redacted), retrieval logs with document IDs and requester, DLP alerts, source-system audit logs, vendor usage dashboards.

**Key signals:**
- Outputs matching secret or PII patterns, or containing canary strings.
- A user retrieving many distinct sensitive-labeled documents in a short window.
- Repeated attempts to extract system instructions.
- Retrieval of documents whose labels exceed the user's clearance.

```kql
// Placeholder table: AIRetrieval_CL emitted by the RAG service
AIRetrieval_CL
| where SensitivityLabel_s in ("Confidential", "Highly Confidential")
| summarize docs = dcount(DocumentId_s), queries = count() by UserPrincipalName_s, bin(TimeGenerated, 1h)
| where docs > 25
```

**Expected false positives:** legitimate researchers or legal staff reviewing many confidential documents, PII patterns in user-supplied text echoed back, test accounts.

## 9. Incident response playbook

1. **Triage:** identify what was disclosed, to whom, and through which path (retrieval, system prompt, memorization, cache).
2. **Contain:** disable the affected connector or feature; purge the response cache; revoke and rotate any exposed secret immediately.
3. **Scope:** query retrieval and response logs for other users who received the same documents or patterns.
4. **Eradicate:** fix ACL sync or tenant filtering, remove secrets from prompts, remove affected documents from the index; for memorized data in a fine-tuned model, retrain without the data or retire the model.
5. **Recover:** re-enable with tests passing; notify affected data subjects and regulators if personal data was exposed and notification thresholds are met.
6. **Lessons learned:** add canaries and tests for the path; tighten classification gates for connectors and datasets.

## 10. Implementation checklist

- [ ] All connectors mapped with ACL propagation into the index
- [ ] Retrieval filtered by user and tenant server-side before ranking
- [ ] ACL changes and deletions synced promptly
- [ ] Source-system oversharing reviewed and fixed
- [ ] No secrets in system prompts or templates; secret scanning in CI
- [ ] Fine-tuning datasets scanned and scrubbed for PII and secrets
- [ ] Output redaction for secrets and PII
- [ ] Per-user conversation memory and cache keys
- [ ] Vendor zero/limited retention and no-training settings confirmed
- [ ] Canary strings planted and alerted on
- [ ] IR playbook covers index purge and model retirement

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure and LLM07 System Prompt Leakage
- NIST AI 600-1 — Generative AI Profile
- NIST Privacy Framework
- MITRE CWE-200 Exposure of Sensitive Information to an Unauthorized Actor and CWE-359 Exposure of Private Personal Information
- Microsoft Presidio documentation
- ISO/IEC 27701 Privacy Information Management
