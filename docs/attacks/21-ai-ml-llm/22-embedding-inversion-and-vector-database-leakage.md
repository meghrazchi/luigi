# Embedding inversion and vector database leakage

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md)
> **Standards:** OWASP Top 10 for LLM Applications 2025 LLM08 Vector and Embedding Weaknesses / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure / CWE-306 / CWE-639

## 1. Summary

Retrieval-augmented generation (RAG) systems convert documents into embedding vectors and store them, often with the original text chunks and metadata, in a vector database. Teams frequently treat these vectors as anonymous numbers, but research shows text embeddings can be inverted to recover much of the original text, and in practice the stored chunks and metadata leak directly when the vector store is exposed, under-authenticated or queried without per-user permission filters. The control that matters most is to treat the vector store as a copy of the source data: authenticate and network-isolate it, and enforce the source documents' access rights at retrieval time for every query.

## 2. How the attack works

An embedding is a dense numeric representation designed to preserve meaning, which is exactly why it leaks: vectors close together represent similar text. A vector database adds the original text chunk, file path, author and other metadata so that the application can cite sources. Poisoning that store is covered in [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md); this page covers confidentiality.

In depth:
- **Embedding inversion.** Research demonstrated that a trained inversion model can iteratively reconstruct input text from its embedding, recovering a large share of short inputs exactly, including names and clinical details. Attribute and membership information can also be recovered from embeddings without full reconstruction. Vectors stolen from a backup or shared with a vendor are therefore not de-identified data.
- **Exposed vector databases.** Self-hosted vector databases and search engines are often deployed with authentication disabled by default or bound to all interfaces for convenience, and researchers have found many internet-reachable instances containing private documents, chat histories and personal data.
- **Missing permission-aware retrieval.** A common design flaw indexes documents from many sources (wikis, tickets, drives, mailboxes) into one collection and retrieves the nearest chunks for any user. A user without access to the HR folder can then ask a question whose answer is in the HR folder and receive it, summarised by the LLM. This is broken object-level authorisation moved into the retrieval layer.
- **Multi-tenant mixing.** SaaS products that share one index across customers and rely on a client-supplied tenant filter can leak across tenants if the filter is optional, mis-scoped or omitted in one code path.
- **Metadata and similarity probing.** Even when chunk text is withheld, returning similarity scores, document titles or file paths lets a caller confirm the existence of sensitive documents.
- **Stale and deleted data.** Documents deleted or re-permissioned at the source often remain in the vector index until a full re-sync, so revoked access and erasure requests are not honoured.

Why it matters: a RAG deployment can silently aggregate the organisation's most sensitive content into one weakly protected store with a natural-language query interface on top.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    S["Source documents with access rights"] --> I["Ingestion chunks and embeds content"]
    I --> V["Vector store holds vectors, text and metadata"]
    V --> Q["Retrieval for a user query"]
    Q --> L["LLM answer includes retrieved content"]
    X["Attacker reaches store, backup or API"] --> V
    U["Low-privilege user asks targeted question"] --> Q
    ACL["Ingest source ACLs as chunk metadata"] -.blocks.-> I
    NET["Authentication, private network and encryption"] -.blocks.-> X
    PAR["Mandatory server-side permission filter"] -.blocks.-> Q
    TEN["Per-tenant collections or row-level security"] -.blocks.-> Q
    SYNC["Deletion and permission change propagation"] -.blocks.-> V
    MIN["Withhold scores and sensitive metadata from clients"] -.blocks.-> L
    Q --> DET["Retrieval audit log and denied-document alerts"]
```

## 4. Threat model

- **Preconditions:** a vector store holds embeddings or chunks derived from non-public data; it is reachable without strong authentication, or retrieval does not enforce the source permissions of the requesting user or tenant; or vectors are shared or backed up without protection.
- **Assets at risk / impact:** internal documents, source code, customer records, HR and legal files, chat transcripts, personal data; cross-tenant data in SaaS; compliance with access-control and erasure obligations.
- **Affected environments:** dedicated vector databases (for example Pinecone, Weaviate, Qdrant, Milvus, Chroma), search engines with vector support (Elasticsearch, OpenSearch), PostgreSQL with pgvector, managed RAG services from cloud providers, and enterprise assistants that connect to drives, wikis and ticketing systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Classification | Treat embeddings and chunks with the classification of their source | Prevent | P1 |
| Network | Vector store on private network; no public listener | Prevent | P1 |
| Authentication | API keys or identity-based auth enabled; anonymous access disabled | Prevent | P1 |
| Authorisation | Store source ACLs per chunk; enforce server-side filter on every query | Prevent | P1 |
| Tenancy | Separate collections, namespaces or databases per tenant, or row-level security | Prevent | P1 |
| Lifecycle | Propagate deletions and permission changes from sources within a set SLA | Prevent | P2 |
| Data | Exclude or redact highly sensitive sources before indexing | Prevent | P2 |
| Encryption | Encryption at rest and in transit; protect backups and snapshots | Prevent | P2 |
| API design | Do not return raw vectors, scores or hidden metadata to clients | Prevent | P2 |
| Monitoring | Retrieval audit logging with user, query and document IDs | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every vector store, index and collection, the sources feeding each, and the highest data classification present.
- Scan your address space and cloud security groups for vector-database ports exposed beyond the application subnet.
- Check whether authentication is enabled and anonymous access disabled on each instance.
- Trace the retrieval code path: is the user's identity used to filter results, and can any code path skip the filter?
- Measure deletion lag: remove a test document at the source and time its disappearance from the index.

### Phase 2 — Implement

1. **Authenticate and isolate.** Enable API-key or OIDC authentication and bind to a private interface. For Qdrant, set an API key through configuration or environment; for Weaviate, disable anonymous access and enable API-key authentication with authorisation.

```yaml
# docker-compose excerpt (values from a secrets manager, not literals)
services:
  qdrant:
    image: qdrant/qdrant:<pinned-version>
    environment:
      QDRANT__SERVICE__API_KEY: ${QDRANT_API_KEY}
      QDRANT__SERVICE__ENABLE_TLS: "true"
    networks: [rag-private]
  weaviate:
    image: semitechnologies/weaviate:<pinned-version>
    environment:
      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: "false"
      AUTHENTICATION_APIKEY_ENABLED: "true"
      AUTHENTICATION_APIKEY_ALLOWED_KEYS: ${WEAVIATE_API_KEYS}
      AUTHENTICATION_APIKEY_USERS: rag-service
      AUTHORIZATION_ADMINLIST_ENABLED: "true"
      AUTHORIZATION_ADMINLIST_USERS: rag-admin
    networks: [rag-private]
```

2. **Capture ACLs at ingestion.** Store the principals allowed to read each source document (user IDs, group IDs, tenant ID) as metadata on every chunk.
3. **Enforce permission-aware retrieval server-side.** Build the filter from the authenticated session, never from client input, and make the unfiltered call impossible from application code.

```python
def retrieve(session, query_vector, store, k=8):
    """Only return chunks the authenticated user may read."""
    principals = [session.user_id, *session.group_ids]
    flt = {"must": [
        {"key": "tenant_id", "match": {"value": session.tenant_id}},
        {"key": "allowed_principals", "match": {"any": principals}},
    ]}
    hits = store.search(vector=query_vector, filter=flt, limit=k)
    return [{"text": h.payload["text"], "source": h.payload["title"]} for h in hits]
```

4. **Use database-enforced isolation where possible.** With pgvector, apply PostgreSQL row-level security so a missed filter fails closed.

```sql
ALTER TABLE doc_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE doc_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_and_acl ON doc_chunks
  USING (tenant_id = current_setting('app.tenant_id')::uuid
         AND allowed_principals && string_to_array(current_setting('app.principals'), ','));
-- application sets app.tenant_id and app.principals per transaction
```

5. **Separate tenants physically for high-sensitivity SaaS.** Use one collection, namespace or database per tenant, with per-tenant credentials.
6. **Propagate change.** Subscribe to source change events (deletions, permission changes) and update or delete affected chunks; run a periodic full reconciliation.
7. **Minimise what is indexed and returned.** Exclude sources classified above the assistant's audience; return chunk text and title only, never raw vectors or scores to end users.
8. **Protect at rest.** Encrypt volumes and snapshots, restrict backup access, and do not share embeddings with third parties as if anonymised.

### Phase 3 — Roll out

- **Pilot:** enable auth and permission-aware retrieval on one internal assistant; compare answers for users with different access.
- **Broad:** apply to all RAG applications; move multi-tenant indexes to per-tenant isolation or RLS.
- **Enforce:** network policy denies non-application access to vector-store ports; CI blocks retrieval calls that bypass the wrapper.
- **Compatibility risks:** ACL filtering reduces recall and can slow queries; nested group membership needs resolution. **Rollback:** keep the previous index read-only while re-ingesting with ACL metadata.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Vector store inventory and exposure scan | Cloud security | S |
| Authentication and network isolation | Platform engineering | S |
| ACL capture and permission-aware retrieval | AI application team | M |
| Tenant isolation or RLS | Backend engineering | M |
| Deletion and permission propagation | Data engineering | M |
| Retrieval audit logging and detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Exposure check:** from outside the application network, confirm vector-store ports are unreachable; from inside, confirm unauthenticated requests are rejected.
- **Authorisation tests:** integration tests create two users with disjoint document access and assert neither can retrieve the other's chunks through any API, including streaming and agent tool paths.
- **Tenant tests:** with RLS enabled, a query issued without tenant settings returns zero rows.
- **Propagation test:** delete or re-permission a seeded document at the source and assert it stops being retrievable within the SLA.
- **Static check:** a lint rule flags direct calls to the vector client's search method outside the approved retrieval wrapper.

## 8. Detection and monitoring

**Log sources:** vector-store access logs, retrieval audit log (user, tenant, query hash, returned document IDs), network flow logs, cloud security posture findings.

**Key signals:**
- Connections to vector-store ports from unexpected sources, or unauthenticated request errors.
- A user retrieving documents from many distinct sensitive sources in a short period.
- Retrieval returning documents whose ACL does not include the user (should be impossible; indicates a bypass).
- Bulk scroll or export operations on a collection.

```kql
// placeholder table: RagRetrievalAudit
RagRetrievalAudit
| where TimeGenerated > ago(1h)
| where AclCheck == "not_permitted" or TenantId != DocTenantId
| project TimeGenerated, UserId, TenantId, DocTenantId, DocumentId, Application
```

**Expected false positives:** administrative re-indexing jobs, ACL metadata lag after group changes, service accounts used by evaluation pipelines.

## 9. Incident response playbook

1. **Triage:** determine whether the leak came from an exposed store, a retrieval authorisation flaw or a tenant-filter bypass.
2. **Contain:** block network access or rotate keys; disable the affected assistant or retrieval path.
3. **Scope:** use retrieval audit logs and store access logs to list documents and tenants exposed and the identities involved.
4. **Eradicate:** fix authentication, add the missing filter or RLS policy, purge stale chunks, and re-ingest with correct ACLs.
5. **Recover:** restore service after authorisation tests pass; handle customer and regulatory notification with legal and privacy teams.
6. **Lessons learned:** add the bypass path to integration tests and the exposure pattern to posture checks.

## 10. Implementation checklist

- [ ] Inventory of vector stores with source classification
- [ ] No vector-store port reachable outside the application network
- [ ] Authentication enabled and anonymous access disabled
- [ ] Source ACLs stored on every chunk at ingestion
- [ ] Server-side permission filter on every retrieval path
- [ ] Per-tenant isolation or row-level security
- [ ] Deletion and permission changes propagated within SLA
- [ ] Raw vectors and scores not returned to clients
- [ ] Encryption at rest and protected backups
- [ ] Embeddings not shared externally as anonymised data
- [ ] Retrieval audit logging with alerts on ACL mismatches

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM08 Vector and Embedding Weaknesses
- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- OWASP Authorization Cheat Sheet
- Morris et al., "Text Embeddings Reveal (Almost) As Much As Text" (EMNLP 2023)
- Song and Raghunathan, "Information Leakage in Embedding Models" (ACM CCS 2020)
- PostgreSQL documentation — Row Security Policies
- Qdrant documentation — Security (API key and TLS configuration)
- Weaviate documentation — Authentication and Authorization
- NIST SP 800-53 Rev. 5 — AC-3 Access Enforcement
