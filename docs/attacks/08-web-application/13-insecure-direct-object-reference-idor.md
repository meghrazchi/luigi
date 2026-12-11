# Insecure direct object reference (IDOR)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Broken access control](../08-web-application/14-broken-access-control.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-639 (Authorization Bypass Through User-Controlled Key) / OWASP Top 10 2021 A01 Broken Access Control / OWASP API Security Top 10 2023 API1 Broken Object Level Authorization

## 1. Summary

An insecure direct object reference exists when an object identifier (for example `/invoice?id=123`) is not checked against the current user's permissions, so changing it exposes other users' data. It is one of the most common and highest-impact access-control bugs, often leading to bulk data exposure. The control that matters most is per-object authorization enforced server-side on every access — ideally by scoping every query to the caller — with deny by default.

## 2. How the attack works

An object identifier is not checked against the current user's permissions, so changing it exposes other users' data.

The app authenticates the user but forgets to authorize the specific object, so incrementing or guessing IDs walks through everyone's records. The flaw lives in the gap between "who are you" (authentication) and "may you touch this object" (object-level authorization). It appears in REST paths, query strings, JSON bodies, GraphQL arguments, file download links and mobile APIs, and affects reads as well as updates and deletes. Sequential integer IDs make enumeration trivial, but unguessable IDs alone do not fix the bug — they only make it harder to find.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Authenticated user requests own object"] --> B["User changes object ID to another value"]
    B --> C["Server looks up object by ID only"]
    C --> D["Object returned or modified without ownership check"]
    D --> E["Repeated across many IDs for bulk exposure"]
    K1["Non-sequential external IDs such as UUIDv4 or ULID"] -.blocks.-> B
    K2["Query scoped by caller: id AND owner_id"] -.blocks.-> C
    K3["Central policy layer, default deny, 404 on no access"] -.blocks.-> D
    K4["Rate limits and anomaly alerting"] -.blocks.-> E
    T["CI two-user cross-access tests"] -.verifies.-> K2
    D1["Detect: many distinct IDs per session"] -.monitors.-> E
    D2["Detect: spike of 403 or 404 on object endpoints"] -.monitors.-> B
```

## 4. Threat model

- **Preconditions:** an endpoint accepts an object identifier from the client; the server retrieves the object by ID alone and does not check ownership, tenant or role; the attacker holds any valid account (or the endpoint is unauthenticated).
- **Assets at risk / impact:** other users' PII, invoices, documents, messages and payment data; integrity of records (update/delete IDOR); regulatory exposure (GDPR, HIPAA, PCI DSS) and breach notification obligations.
- **Affected environments:** any web or mobile API — REST, GraphQL, RPC — regardless of language; multi-tenant SaaS is especially exposed.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Data access | Scope every lookup by the caller (`WHERE id = ? AND owner_id = ?`, ORM relation scoping) | Prevent | P1 |
| Authorization | Central policy layer (Spring `@PreAuthorize`, Pundit/CanCanCan, OPA, AWS Cedar), default deny | Prevent | P1 |
| API design | Non-sequential external IDs (UUIDv4/ULID) as defense in depth | Prevent | P3 |
| Response | Return 404 (not 403) for objects the user cannot access | Prevent | P2 |
| Testing | Automated two-user-per-tenant authorization tests in CI | Prevent | P1 |
| Edge | Per-user rate limits on object endpoints | Prevent/Detect | P2 |
| Logging | Log authorization denials with user and object ID | Detect | P2 |
| Monitoring | Alert on high distinct-ID counts and 403/404 rates per session | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate every route that takes an object identifier (path, query, body, GraphQL argument). Generate the list from the router or OpenAPI spec.
- For each, record how the object is loaded and where (if anywhere) ownership is checked.
- Flag lookups by primary key alone (`Model.objects.get(pk=...)`, `findById(id)`, `Invoice.find(params[:id])`).
- Identify sequential IDs exposed externally.

### Phase 2 — Implement

1. **Scope every lookup by the caller.** Use `WHERE id = ? AND owner_id = ?` or ORM equivalents.

```python
# Django
from django.shortcuts import get_object_or_404

def invoice_detail(request, invoice_id):
    invoice = get_object_or_404(Invoice, pk=invoice_id, owner=request.user)
    return render(request, "invoice.html", {"invoice": invoice})
```

```ruby
# Rails: scoped through the association; raises RecordNotFound (404) otherwise
@invoice = current_user.invoices.find(params[:id])
```

2. **Centralize object-level checks in a policy layer** and default to deny.

```java
// Spring Security method security with a custom PermissionEvaluator
@PreAuthorize("hasPermission(#id, 'Invoice', 'read')")
@GetMapping("/invoices/{id}")
public InvoiceDto get(@PathVariable UUID id) {
    return invoiceService.get(id);
}
```

3. **Return 404, not 403,** for objects the user cannot access to avoid confirming existence.

4. **Use non-sequential identifiers** (UUIDv4/ULID) for externally exposed IDs as defense in depth — not as the access control.

5. **Write automated authorization tests** with two users per tenant asserting user A cannot read/modify user B's objects.

```python
def test_user_cannot_read_other_users_invoice(client, user_a, user_b):
    inv_b = InvoiceFactory(owner=user_b)
    client.force_login(user_a)
    for method in ("get", "put", "delete"):
        resp = getattr(client, method)(f"/invoices/{inv_b.pk}")
        assert resp.status_code == 404
```

6. **Log denials** with user, object type, object ID and route for correlation.

### Phase 3 — Roll out

- **Pilot:** fix and test the highest-sensitivity endpoints (financial, PII, file downloads) first.
- **Broad:** apply scoping to all ID-bearing routes; require a policy annotation or scoped query on new routes via code review checklist and lint.
- **Enforce:** fail CI if an ID-bearing route lacks a cross-user test.
- **Compatibility risks:** shared objects (delegated access, admins, support staff) need explicit policy rules or they will start returning 404; changing ID format breaks bookmarked URLs and integrations — keep old IDs resolvable through the scoped lookup during migration. **Rollback:** feature-flag the policy change per endpoint.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Route and lookup inventory | AppSec engineer | M |
| Query scoping refactor | Application developers | L |
| Central policy layer | Application architect | M |
| Two-user authorization tests | QA / developers | M |
| Denial logging and alerts | Detection engineering | S |

## 7. Verification and testing

- CI integration tests for cross-user access pass on every endpoint that takes an object ID; coverage report lists any ID-bearing route without such a test.
- An authorized test with two accounts in staging confirms 404s for read, update and delete of the other account's objects.
- Static checks: Semgrep rules flagging unscoped primary-key lookups in controllers.
- Review GraphQL resolvers and nested objects (for example `invoice.lineItems`) — authorization must apply at each resolver, not only the root.

## 8. Detection and monitoring

**Log sources:** application authorization logs (denials with user and object ID), API gateway access logs, web access logs.

**Key signals:**
- One session requests many distinct object IDs in a short window.
- High rate of 403/404 on object endpoints for a single user.
- Sequential ID access patterns.

```spl
index=app sourcetype=api_access route="/invoices/*"
| bin _time span=5m
| stats dc(object_id) as distinct_ids
        count(eval(status IN (403,404))) as denials by user_id, _time
| where distinct_ids > 50 OR denials > 20
```

**Expected false positives:** list views implemented as many single-object calls, data export jobs, back-office support tools and integration service accounts. Baseline per role and exclude known service principals.

## 9. Incident response playbook

1. **Triage:** confirm the endpoint and the missing check; from logs, determine which accounts accessed which object IDs not owned by them, and over what time window.
2. **Contain:** deploy the scoped-query fix or temporarily disable the endpoint; suspend abusing accounts and revoke their tokens; apply rate limits.
3. **Eradicate:** search the codebase for the same pattern on sibling endpoints and fix them together.
4. **Recover:** for modified or deleted objects, restore from backups or audit history; notify affected users and regulators as required.
5. **Lessons learned:** add cross-user tests for the endpoint class; make policy annotations mandatory in code review.

## 10. Implementation checklist

- [ ] Inventory of all routes that accept object IDs
- [ ] Every lookup scoped by owner/tenant or checked by the policy layer
- [ ] Central policy layer with default deny
- [ ] 404 returned for inaccessible objects
- [ ] External IDs non-sequential (UUIDv4/ULID)
- [ ] Two-user cross-access tests for read, update and delete in CI
- [ ] CI fails when an ID-bearing route lacks a test
- [ ] Authorization denials logged with user and object ID
- [ ] Alerts on distinct-ID and denial-rate anomalies
- [ ] Per-user rate limits on object endpoints
- [ ] IR playbook includes data-exposure scoping and notification

## 11. References

- OWASP Authorization Cheat Sheet
- OWASP Insecure Direct Object Reference Prevention Cheat Sheet
- OWASP API Security Top 10 2023 — API1 Broken Object Level Authorization
- OWASP Top 10 2021 — A01 Broken Access Control
- OWASP Web Security Testing Guide — Testing for Insecure Direct Object References
- MITRE CWE-639
- Django, Rails, and Spring Security documentation on object-level permissions
