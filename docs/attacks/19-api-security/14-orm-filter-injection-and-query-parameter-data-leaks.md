# ORM filter injection and query-parameter data leaks

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md), [Mass assignment](../19-api-security/03-mass-assignment.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [SQL injection](../08-web-application/01-sql-injection.md), [NoSQL injection](../08-web-application/27-nosql-injection.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-915 / CWE-200 / CWE-943 / CWE-639 / OWASP API Security Top 10 2023 API3 Broken Object Property Level Authorization and API4 Unrestricted Resource Consumption

## 1. Summary

List and search endpoints often let callers choose filters, sort order, related objects to include and fields to return, and many frameworks pass those choices straight into an ORM or query builder. When the allowed fields and operators are not restricted, a caller can filter or sort on properties they cannot read, such as password hashes, reset tokens, other tenants' identifiers or internal flags, and infer their values one character at a time from which records come back, or follow relations into objects they should not see. This "ORM leak" needs no SQL injection: the query is perfectly parameterized. The control that matters most is an explicit allowlist of filterable, sortable and expandable fields and operators per endpoint and role.

## 2. How the attack works

Generic REST and GraphQL frameworks make it easy to expose rich querying: filter syntax with operators (equals, starts-with, contains, regex, greater-than), relation traversal through nested field names, dynamic sorting and `include` or `expand` parameters. The convenience is that the client can build any query. The risk is the same.

In depth:
- **Filtering on hidden fields.** If the filter parser accepts any model field, a caller can filter users by a field that is never serialized, for example a password hash or API token prefix. Whether the result set is empty or not answers a yes-or-no question, and repeating it with starts-with operators reveals the full value.
- **Relation traversal.** Nested filter names follow foreign keys (for example from an article to its author to the author's sessions), reaching fields of other models that have their own, stricter permissions.
- **Sort-based inference.** Sorting by a hidden field and observing order reveals relative values even when filtering is restricted.
- **Expand and include.** Parameters that embed related objects return entire related records without running the related object's authorization.
- **Operator abuse.** Regex or contains operators on large text columns enable expensive queries (denial of service) and side-channel timing.
- **Tenant filter override.** Caller-supplied filters merged with, rather than constrained by, the server's tenant scope.

Public research in 2024 ("plORMbing your Django ORM" and follow-up work on Prisma and other ORMs) showed this pattern in real applications, including retrieval of password reset tokens and hashes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Caller sends filter or sort on arbitrary field"] --> B["Framework passes it to ORM"]
    B --> C["Query on hidden or related field"]
    C --> D["Result presence or order reveals values"]
    D --> E["Secrets or other tenants' data inferred"]
    W["Per-endpoint allowlist of fields and operators"] -.blocks.-> B
    T["Server-side tenant and ownership scope applied last"] -.blocks.-> C
    X["Expand runs related-object authorization"] -.blocks.-> C
    R["Rate limits on list endpoints"] -.blocks.-> D
    M["Alerts on rejected filters and filter enumeration"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** list or search endpoints accepting caller-controlled filter, sort or expand parameters; a framework or custom code that maps them to ORM lookups without an allowlist; sensitive fields stored in the same models.
- **Assets at risk / impact:** password hashes, reset and API tokens, MFA secrets, internal flags, other tenants' records, and database availability.
- **Affected environments:** Django REST Framework with generic filtering, Ruby on Rails with Ransack-style search, Node.js with Prisma or Sequelize where filter objects come from JSON, Spring Data REST, OData endpoints, GraphQL `where` arguments, and admin panels exposed to customers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| API design | Explicit allowlist of filterable, sortable and expandable fields per endpoint | Prevent | P1 |
| API design | Allowlist of operators per field; no regex or contains on sensitive columns | Prevent | P1 |
| Query | Server-side tenant and ownership scope applied after user filters, never merged | Prevent | P1 |
| Data model | Secrets (hashes, tokens) stored in separate models or tables not reachable by relation filters | Prevent | P2 |
| Expansion | Related objects loaded through their own authorization and serializers | Prevent | P2 |
| Abuse | Rate limits and query cost limits on list and search endpoints | Prevent | P2 |
| Validation | Unknown filter names rejected with 400 rather than ignored or passed through | Prevent | P2 |
| Monitoring | Log and alert on rejected filter fields and high-cardinality filter variation | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every endpoint that accepts filter, sort, order, search, `where`, `include`, `expand` or `fields` parameters.
- For each, determine how parameters map to the ORM: generic backends (all model fields), explicit field lists, or raw objects passed from JSON.
- Identify models whose fields include secrets or cross-tenant identifiers, and which relations reach them.
- Check whether tenant scoping is applied after user filters and whether user filters can override it.

### Phase 2 — Implement

1. **Declare allowlists.** In Django REST Framework, set explicit `filterset_fields` (or a `FilterSet` with named filters and lookups), `ordering_fields` and `search_fields`; never use `"__all__"`.

```python
class ArticleViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = ArticleSerializer
    filter_backends = [DjangoFilterBackend, filters.OrderingFilter]
    filterset_fields = {"status": ["exact"], "published_at": ["gte", "lte"]}
    ordering_fields = ["published_at", "title"]

    def get_queryset(self):
        # tenant scope applied server-side, after and independent of user filters
        return Article.objects.filter(tenant=self.request.user.tenant)
```

2. **Never pass client JSON into ORM query objects.** For ORMs that take filter objects (Prisma `where`, Sequelize `where`, Mongo-style queries), build the object from validated, named parameters.

```typescript
const Query = z.object({
  status: z.enum(["draft", "published"]).optional(),
  publishedAfter: z.coerce.date().optional(),
});
const q = Query.strict().parse(req.query);          // unknown keys rejected
const rows = await prisma.article.findMany({
  where: {
    tenantId: req.user.tenantId,                    // server scope
    ...(q.status && { status: q.status }),
    ...(q.publishedAfter && { publishedAt: { gte: q.publishedAfter } }),
  },
  select: { id: true, title: true, status: true, publishedAt: true },
});
```

3. **Move secrets out of reach:** store password hashes, reset tokens and API key hashes in separate tables that list endpoints do not expose as relations, or exclude them from any generic filter backend.
4. **Authorize expansions:** expand or include parameters go through the related resource's own permission checks and serializers.
5. **Limit operators and cost:** forbid regex and unanchored contains on large or sensitive columns; enforce page-size caps and query timeouts.
6. **Reject unknown parameters** with 400 so enumeration produces clear, detectable errors.

### Phase 3 — Roll out

- **Pilot:** apply allowlists to endpoints over user, account and token models first.
- **Broad:** add a lint or test that fails when a view uses a generic filter backend without explicit fields.
- **Enforce:** unknown filter names return 400 everywhere.
- **Compatibility risks:** front ends and partners using filters not on the allowlist. **Rollback:** add fields to the allowlist after review rather than reverting to open filtering.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Endpoint and filter inventory | AppSec / API owners | M |
| Allowlists and validated query building | Backend developers | M |
| Moving secret fields to separate models | Backend developers / DBA | M |
| Lint rule and tests | AppSec / QA | S |
| Monitoring for rejected filters | SOC / detection engineering | S |

## 7. Verification and testing

- **Negative tests per endpoint:** filters or sorts on a sensitive field, on a relation path into another model, or with a disallowed operator return 400.
- **Inference test:** for a seeded secret field, confirm that no combination of allowed filters changes the result set based on its value.
- **Tenant test:** user-supplied filters naming another tenant return no rows.
- **Expansion test:** expanding a related object the caller cannot read returns 403 or omits it.
- **Static check:** CI fails on generic filter backends without explicit field lists.

## 8. Detection and monitoring

**Log sources:** API access logs with query parameters (with secret values redacted), application validation logs, and database slow-query logs.

**Key signals:**
- Repeated 400 responses for unknown or disallowed filter fields from one caller.
- Many requests from one caller that vary only one filter value character by character.
- Slow queries driven by contains or regex filters.

```kql
ApiAccessLogs
| where TimeGenerated > ago(30m) and Path has "/api/" and isnotempty(QueryString)
| extend FilterKeys = extract_all(@"(?:^|&)(filter\[[^\]]+\]|[a-z_]+__[a-z_]+)=", QueryString)
| summarize requests = count(), distinctQueries = dcount(QueryString),
            rejected = countif(StatusCode == 400) by CallerId, Path, bin(TimeGenerated, 5m)
| where rejected > 10 or (requests > 200 and distinctQueries > 150)
```

`ApiAccessLogs` is a placeholder table name for your API access log source.

**Expected false positives:** search-as-you-type front ends, reporting tools that page through many filter combinations, and integration tests.

## 9. Incident response playbook

1. **Triage:** identify the endpoint and the fields that were filtered or sorted on, and whether responses could reveal secret values.
2. **Contain:** deploy the allowlist or disable dynamic filtering on the endpoint; rate-limit or block the caller.
3. **Eradicate:** rotate any secrets that may have been inferred (reset tokens, API keys, session tokens; force password resets if hashes were exposed).
4. **Recover:** review data accessed across tenants and notify affected customers where required.
5. **Lessons learned:** make explicit allowlists part of the API design review checklist.

## 10. Implementation checklist

- [ ] Every filter, sort and expand parameter inventoried
- [ ] Explicit allowlists of fields and operators per endpoint
- [ ] No client JSON passed directly into ORM query objects
- [ ] Tenant and ownership scope applied server-side and not overridable
- [ ] Secret fields unreachable by relation filters
- [ ] Expansions run the related object's authorization
- [ ] Unknown parameters rejected with 400
- [ ] Rate and cost limits on list and search endpoints
- [ ] CI lint for generic filter backends
- [ ] Alerts on rejected filters and filter enumeration

## 11. References

- OWASP API Security Top 10 2023 — API3 Broken Object Property Level Authorization; API4 Unrestricted Resource Consumption
- OWASP Mass Assignment Cheat Sheet and OWASP Authorization Cheat Sheet
- Django REST Framework documentation — Filtering (`filterset_fields`, `ordering_fields`, `search_fields`)
- Prisma documentation — Filtering and sorting
- elttam research — "plORMbing your Django ORM" (2024) and follow-up work on ORM leak vulnerabilities
- MITRE CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes; CWE-943: Improper Neutralization of Special Elements in Data Query Logic
