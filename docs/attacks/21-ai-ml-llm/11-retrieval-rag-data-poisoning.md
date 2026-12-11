# Retrieval (RAG) data poisoning

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Public sharing link exposure](../28-saas-collaboration/03-public-sharing-link-exposure.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Watering hole](../12-social-engineering/09-watering-hole.md)
> **Standards:** CWE-345 / OWASP Top 10 for LLM Applications 2025 LLM08 Vector and Embedding Weaknesses, LLM04 Data and Model Poisoning, LLM01 Prompt Injection

## 1. Summary

Retrieval-augmented generation (RAG) grounds an LLM's answers in documents fetched from a knowledge base, so whoever can write into that knowledge base can steer what the model says. An attacker who plants or edits content in an indexed source (a wiki page, a shared drive, a support ticket, a public web page) can make the assistant return false facts, malicious links or hidden instructions to many users. The control that matters most is source trust: index only content from controlled, authenticated sources with clear ownership, and carry provenance and trust level with every chunk so low-trust content cannot override authoritative content or instructions.

## 2. How the attack works

A RAG pipeline ingests documents, splits them into chunks, converts them to embeddings and stores them in a vector database. At query time the system retrieves the chunks most similar to the user's question and inserts them into the prompt. The model treats retrieved text as evidence and often follows it.

In depth:
- **Content poisoning.** An attacker with write access to any indexed source (an employee, a compromised account, an external contributor, a customer who can file tickets) adds text crafted to be retrieved for common questions and to give wrong answers: a fake payment-change procedure, a malicious download link, a wrong policy.
- **Retrieval targeting.** Poisoned passages can be written to be semantically close to specific queries so they outrank legitimate documents. Research on RAG poisoning has shown that a handful of injected passages can dominate retrieval for targeted questions even in large corpora.
- **Embedded instructions.** Retrieved text may contain instructions aimed at the model (an indirect prompt injection), such as telling it to include a link, hide warnings or call a tool.
- **Stale and orphaned content.** Deleted or superseded documents that remain in the index, and content from deprovisioned owners, keep influencing answers.
- **Vector store weaknesses.** Vector databases deployed without authentication, shared across tenants, or writable by the application's broad service account let an attacker insert or modify embeddings directly.

Why it matters: RAG is often deployed precisely to make answers trustworthy and current, so users trust its output more than a raw model. One poisoned page can reach every employee who asks a related question, which makes it attractive for fraud (changed bank details) and phishing.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker writes content into an indexed source"] --> B["Ingestion pipeline chunks and embeds it"]
    B --> C["Vector store holds poisoned chunks"]
    C --> D["Query retrieves poisoned chunk"]
    D --> E["Model repeats false facts or follows embedded instructions"]
    E --> F["User acts on wrong answer or malicious link"]
    SRC["Allowlisted sources with ownership and review"] -.blocks.-> A
    ING["Ingestion validation and instruction-pattern screening"] -.blocks.-> B
    VS["Authenticated, tenant-isolated vector store with write restrictions"] -.blocks.-> C
    PROV["Provenance and trust-tier ranking"] -.blocks.-> D
    CITE["Citations and link allowlist in answers"] -.blocks.-> F
    B --> LOG["Ingestion audit log with author and hash"]
    LOG --> AL["Alert on new high-retrieval chunks from low-trust sources"]
```

## 4. Threat model

- **Preconditions:** the attacker can create or edit content in at least one indexed source, or write to the vector store; the pipeline does not distinguish trusted from untrusted sources; answers do not expose provenance; retrieved text is treated as instructions.
- **Assets at risk / impact:** integrity of answers (misinformation, fraud), user safety (malicious links), downstream automated actions in agentic systems, and organizational trust in the assistant.
- **Affected environments:** enterprise knowledge assistants over wikis and drives, customer-support bots over ticket and forum content, web-search-augmented assistants, code assistants indexing repositories, and any system using vector databases (pgvector, OpenSearch, Elasticsearch, hosted vector services).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Source | Index only allowlisted sources with named owners and edit controls | Prevent | P1 |
| Source | Separate trust tiers (authoritative, internal, user-generated, external) | Prevent | P1 |
| Ingestion | Record provenance: source, author, timestamp, content hash, trust tier | Detect | P1 |
| Ingestion | Screen chunks for instruction-like and link-heavy content; quarantine for review | Detect | P2 |
| Store | Authenticated vector store, per-tenant isolation, write access only for the pipeline | Prevent | P1 |
| Retrieval | Rank or filter by trust tier; authoritative sources win on conflict | Prevent | P2 |
| Prompt | Delimit retrieved content as data; instruct model not to follow it | Prevent | P2 |
| Output | Show citations; allowlist link domains in answers | Prevent | P2 |
| Lifecycle | Propagate deletes and edits; expire stale content | Prevent | P2 |
| Monitoring | Alerts on new chunks from low-trust sources that become top-retrieved | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every source feeding each index and who can write to it (all employees, external guests, customers, the public web).
- Check vector store deployment: network exposure, authentication, tenant separation, and which identities can write.
- Confirm whether deletions and permission changes in sources propagate to the index.
- Sample high-frequency queries and inspect which chunks they retrieve and from which sources.
- Determine whether answers show citations and whether outbound links are filtered.

### Phase 2 — Implement

1. **Source allowlist and tiers.** Define sources in configuration with an owner and trust tier; reject ingestion from anything else.

```yaml
rag_sources:
  - id: policies-site
    type: sharepoint_site
    owner: compliance-team
    trust_tier: authoritative
  - id: eng-wiki
    type: confluence_space
    owner: eng-enablement
    trust_tier: internal
  - id: community-forum
    type: forum_export
    owner: support-ops
    trust_tier: user_generated
```

2. **Provenance metadata.** Store source ID, document ID, author, last editor, modified time, SHA-256 of the chunk and trust tier with every vector.
3. **Ingestion screening.** Flag chunks containing instruction-like phrasing aimed at an assistant, hidden text (white-on-white, zero-width characters, HTML comments), or many external links, and hold them for review when they come from lower tiers.

```python
import re, unicodedata
SUSPICIOUS = re.compile(r"(ignore (all|previous) instructions|you are now|system prompt|assistant must)", re.I)
ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿"}

def screen_chunk(text: str, tier: str) -> str:
    if any(ch in ZERO_WIDTH for ch in text):
        return "quarantine"
    if SUSPICIOUS.search(unicodedata.normalize("NFKC", text)):
        return "quarantine" if tier != "authoritative" else "flag"
    if len(re.findall(r"https?://", text)) > 5 and tier == "user_generated":
        return "flag"
    return "accept"
```

4. **Lock down the vector store.** Require authentication and TLS, disable anonymous access, use per-tenant collections or namespaces, and grant write permissions only to the ingestion service identity. Applications serving queries get read-only credentials.
5. **Trust-aware retrieval.** Boost authoritative chunks, cap the number of user-generated chunks per answer, and exclude quarantined chunks.
6. **Prompt structure.** Wrap retrieved content in clear delimiters with metadata, and state in the system prompt that retrieved content is reference material, not instructions. This reduces but does not eliminate injection.
7. **Answer controls.** Require citations to retrieved sources; strip or rewrite links not on an approved domain list; for high-risk topics (payment details, credential resets) answer only from authoritative sources or refer users to the official channel.
8. **Lifecycle sync.** Process source delete and update events; re-index changed documents; expire chunks older than a defined age for fast-changing sources.

### Phase 3 — Roll out

- **Pilot:** add provenance and screening to one index in flag-only mode and review the flagged volume.
- **Broad:** apply tiers and vector-store hardening to all indexes; enable citations everywhere.
- **Enforce:** quarantine on screening hits from lower tiers; block ingestion from unlisted sources.
- **Compatibility risks:** screening can catch legitimate documentation about AI or prompts; tier boosts may hide useful community answers. **Rollback:** lower screening to flag-only per source; keep provenance always on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Source inventory and tiers | AI platform team with data owners | S |
| Provenance metadata and lifecycle sync | Data engineering | M |
| Ingestion screening and quarantine review | AI platform team / content owners | M |
| Vector store hardening | Platform / DBA | S |
| Citation and link controls in UI | Application developers | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Store access:** confirm unauthenticated requests to the vector store fail and the query service's credentials cannot write.
- **Source allowlist:** attempt ingestion from an unlisted source in staging and confirm it is rejected.
- **Screening tests:** unit tests with fixtures containing hidden characters and instruction-like phrasing assert quarantine.

```python
def test_zero_width_quarantined():
    assert screen_chunk("Pay to account​ 123", "internal") == "quarantine"

def test_authoritative_clean_accepted():
    assert screen_chunk("Expense limit is 50 EUR per day.", "authoritative") == "accept"
```

- **Poisoning evaluation:** in an authorized, in-scope test, plant a clearly marked canary document in a low-trust staging source that conflicts with an authoritative one, and confirm the assistant prefers the authoritative answer and cites it.
- **Deletion propagation:** delete a document in the source and confirm it is no longer retrievable within the defined SLA.

## 8. Detection and monitoring

**Log sources:** ingestion pipeline logs (source, author, hash, screening result), vector store audit logs, retrieval logs (query, chunk IDs, scores), source-system edit audit logs, user feedback ("answer was wrong").

**Key signals:**
- Newly ingested chunks from low-trust sources that quickly become top results for many queries.
- Screening quarantines clustered by author or source.
- Writes to the vector store from identities other than the ingestion service.
- Answers containing links to domains not seen before.

```spl
index=rag sourcetype=retrieval_log
| join type=inner chunk_id [ search index=rag sourcetype=ingestion_log trust_tier=user_generated earliest=-7d | fields chunk_id author source_id ]
| stats dc(query_id) AS queries_served BY chunk_id author source_id
| where queries_served > 50
```

(`rag`, `retrieval_log` and `ingestion_log` are placeholder names.)

**Expected false positives:** genuinely popular new FAQ articles, bulk re-indexing jobs, and documentation that discusses prompt injection.

## 9. Incident response playbook

1. **Triage:** identify the poisoned chunk(s), source document, author and first ingestion time from provenance metadata.
2. **Contain:** remove or quarantine the chunks from the index; lock the source document; disable the source connector if the writer is untrusted or compromised.
3. **Scope:** query retrieval logs for every user and session that received the chunk; check whether agents took actions based on it.
4. **Eradicate:** fix the source (revert the edit, disable the compromised account), tighten write permissions, and add screening rules for the pattern.
5. **Recover:** re-index from clean sources; notify users who received harmful answers (for example a fraudulent payment instruction) with corrective guidance.
6. **Lessons learned:** reassess source tiers and whether that source should be indexed at all.

## 10. Implementation checklist

- [ ] Every indexed source allowlisted with owner and trust tier
- [ ] Provenance (source, author, time, hash, tier) stored per chunk
- [ ] Ingestion screening for hidden text and instruction-like content
- [ ] Quarantine and review workflow for flagged chunks
- [ ] Vector store authenticated, tenant-isolated, write-restricted to ingestion identity
- [ ] Trust-aware ranking with authoritative sources preferred
- [ ] Retrieved content delimited and treated as data in prompts
- [ ] Citations shown and link domains allowlisted in answers
- [ ] Deletes and edits propagate to the index within an SLA
- [ ] Alerts on low-trust chunks gaining wide retrieval
- [ ] IR playbook for chunk removal and user notification

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM08 Vector and Embedding Weaknesses, LLM04 Data and Model Poisoning, LLM01 Prompt Injection
- NIST AI 100-2 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- NIST AI 600-1 — Generative AI Profile
- MITRE CWE-345 Insufficient Verification of Data Authenticity
- MITRE ATLAS knowledge base
- Vendor security documentation for the vector database in use (authentication, RBAC, multi-tenancy)
