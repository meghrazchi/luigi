# Broken object level authorization (BOLA)

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Web scraping and data harvesting](../30-privacy-data/01-web-scraping-and-data-harvesting.md)
> **Standards:** CWE-639 / CWE-284 / MITRE ATT&CK T1190 / OWASP API Security Top 10 2023 API1 Broken Object Level Authorization

## 1. Summary

Broken object level authorization (BOLA) occurs when an API endpoint accepts an object identifier from the caller and returns or modifies that object without checking that the authenticated caller is allowed to access it. It is the most common and most damaging API flaw, because one missing check usually exposes every record of that type across all users or tenants. The control that matters most is a centralized, deny-by-default authorization check that binds every object lookup to the caller's identity and tenant, enforced in the data-access layer rather than left to each handler.

## 2. How the attack works

APIs address resources by identifier: `/api/v1/orders/{orderId}`, `/accounts/{id}/statements`, a GraphQL `node(id:)` field, or an ID in a JSON body. Authentication proves who the caller is, but if the handler then loads the object purely by the supplied ID, any authenticated user can substitute another user's identifier and receive or change that user's data.

In depth:
- **Identifier substitution.** The caller changes an ID in the path, query string, body, header or GraphQL argument. Sequential integer IDs make this trivial to enumerate at scale; UUIDs raise the bar but do not fix the flaw, because IDs leak through other responses, URLs, logs and shared links.
- **Read and write variants.** Read BOLA leaks data (invoices, medical records, messages). Write BOLA lets a caller update or delete other users' objects, which is usually worse.
- **Nested and indirect references.** A check on the parent (`/users/me/...`) is skipped for a child object referenced by its own ID, or a batch endpoint checks only the first ID in a list.
- **Multi-tenant leakage.** In SaaS APIs, a missing tenant filter exposes data across customers, turning one bug into a cross-customer breach.
- **Why it is common.** Frameworks authenticate globally but leave object-level authorization to each handler; client apps only request "their" IDs, so functional testing never exercises the cross-user case.

Many large API breaches (telecom customer APIs, connected-car and fitness platforms, banking and ride-share apps) have followed this pattern: an authenticated endpoint returned records for any supplied identifier, and the data was harvested by iterating IDs.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker authenticates as a normal user"] --> B["Observes object IDs in own API traffic"]
    B --> C["Substitutes another user's object ID"]
    C --> D["Handler loads object by ID only"]
    D --> E["Foreign object returned or modified"]
    E --> F["Mass harvesting by iterating IDs"]
    R["Unpredictable IDs - UUIDv4"] -.blocks.-> B
    P["Policy check: owner or tenant matches caller"] -.blocks.-> D
    Q["Scoped repository queries with tenant filter"] -.blocks.-> D
    T["Two-user authorization tests in CI"] -.blocks.-> D
    L["Per-user rate limits"] -.blocks.-> F
    D --> D1["403 and 404 ratio alerts per caller"]
    F --> D2["Distinct object IDs per caller anomaly"]
```

## 4. Threat model

- **Preconditions:** an endpoint takes an object identifier from the request; the handler or data layer does not verify ownership, tenancy or sharing rights for that object; the attacker holds any valid session or token (often self-registered).
- **Assets at risk / impact:** confidentiality and integrity of every record of the affected type across users and tenants (PII, financial, health data); regulatory exposure (GDPR, HIPAA, PCI DSS); account takeover when the object holds credentials or contact details.
- **Affected environments:** REST, GraphQL and gRPC APIs; mobile back ends; microservices that trust an upstream gateway to authorize; multi-tenant SaaS; internal admin APIs exposed through the same gateway.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Centralized authorization check on every object access, deny by default | Prevent | P1 |
| Data access | Repository methods always scoped by caller ID and tenant ID | Prevent | P1 |
| Data access | Database row-level security for tenant isolation | Prevent | P2 |
| Design | Non-enumerable identifiers (UUIDv4 or opaque IDs) | Prevent | P2 |
| SDLC | Automated two-user and two-tenant authorization tests | Prevent | P1 |
| Gateway | Per-user and per-token rate limits on object endpoints | Prevent | P2 |
| Monitoring | Alerts on high distinct-ID counts and 403/404 bursts per caller | Detect | P2 |
| Response | Data-access review and notification playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the API inventory (OpenAPI specs, gateway routes, GraphQL schema) and list every operation that accepts an object identifier in path, query, body, header or GraphQL argument.
- For each operation, record how authorization is enforced: none, handler-level `if`, policy engine, scoped query, or row-level security.
- Identify multi-tenant tables and check whether every query path includes the tenant predicate.
- Review ID formats: sequential integers on externally reachable endpoints are a priority.
- Pull a baseline from gateway logs: per caller, how many distinct object IDs are accessed per hour, and the rate of 403/404 responses.

### Phase 2 — Implement

1. **Centralize the decision.** Route every object access through one policy function or engine (for example Spring Security method security, ASP.NET Core resource-based authorization, Open Policy Agent, Cedar) rather than ad-hoc checks.

```java
@GetMapping("/orders/{id}")
@PreAuthorize("@orderPolicy.canRead(authentication, #id)")
public OrderDto getOrder(@PathVariable UUID id) {
    return orderService.get(id);
}

// orderPolicy bean
public boolean canRead(Authentication auth, UUID orderId) {
    CallerPrincipal p = (CallerPrincipal) auth.getPrincipal();
    return orderRepo.existsByIdAndTenantIdAndOwnerId(
        orderId, p.tenantId(), p.userId());
}
```

2. **Scope queries by the caller, not the URL.** Load objects with the caller's identity in the predicate so a foreign ID simply returns nothing.

```python
def get_invoice(db, caller, invoice_id):
    inv = (db.query(Invoice)
             .filter(Invoice.id == invoice_id,
                     Invoice.tenant_id == caller.tenant_id,
                     Invoice.owner_id == caller.user_id)
             .one_or_none())
    if inv is None:
        raise NotFound()   # same response for missing and forbidden
    return inv
```

3. **Enforce tenant isolation in the database** with row-level security so a forgotten predicate still fails closed.

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
-- app sets per request: SET LOCAL app.tenant_id = '<tenant uuid>';
```

4. **Use non-enumerable identifiers** (UUIDv4 or opaque, signed references) for externally exposed objects; treat this as defense in depth, never as the authorization control.
5. **Return the same status for "not found" and "not yours"** (typically 404) so responses do not confirm the existence of other users' objects.
6. **Check every ID in batch and nested requests**, including GraphQL `node`/`nodes` resolvers and bulk endpoints; authorize each element, not the first.
7. **Do not trust identity from the client.** Take user and tenant IDs from the validated token, never from a request field or header the client controls.
8. **Rate-limit object endpoints per user and token** at the gateway to slow harvesting.

### Phase 3 — Roll out

- **Pilot:** apply the policy layer and two-user tests to the highest-risk resource types (payment, PII, documents) first; run row-level security in a staging copy with production-like data.
- **Broad:** migrate remaining endpoints; add a lint or review rule that flags repository calls like `findById` used directly in controllers.
- **Enforce:** make the authorization test suite a required CI check; block deploys of new endpoints without a declared policy.
- **Compatibility risks:** legitimate sharing features (delegated access, support staff, shared documents) must be modelled explicitly in the policy or they will break. **Rollback:** feature-flag the new policy per route and log decisions in "shadow mode" before enforcing.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Endpoint inventory and authorization mapping | AppSec / API owners | M |
| Central policy layer and scoped repositories | Application developers | L |
| Row-level security for tenant tables | DBA / platform team | M |
| Two-user authorization test suite in CI | QA / developers | M |
| Gateway rate limits | Platform / API gateway team | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Automated authorization tests:** for each object endpoint, create objects as user A and assert that user B (same tenant) and user C (other tenant) receive 404/403 for read, update and delete.

```python
def test_invoice_not_readable_by_other_tenant(client, user_a, user_c):
    inv = create_invoice(client, user_a)
    r = client.get(f"/api/invoices/{inv['id']}", headers=auth(user_c))
    assert r.status_code == 404
    r = client.patch(f"/api/invoices/{inv['id']}", json={"memo": "x"},
                     headers=auth(user_c))
    assert r.status_code == 404
```

- **Row-level security:** connect as the application role with `app.tenant_id` unset or set to another tenant and confirm queries return zero rows.
- **Authorized dynamic testing:** run an authorized, in-scope test with two or more test accounts using a tool that replays requests with swapped sessions (for example the Autorize extension for Burp Suite or OWASP ZAP access-control testing) against staging.
- **Code review:** confirm that controllers do not call unscoped lookups and that GraphQL node resolvers invoke the policy layer.

## 8. Detection and monitoring

**Log sources:** API gateway access logs (caller ID, route template, object ID, status), application authorization-decision logs, database audit logs for sensitive tables.

**Key signals:**
- One caller accessing an unusually high number of distinct object IDs on one route.
- Bursts of 403/404 responses on object routes from one caller or token.
- Sequential or patterned object IDs requested in short windows.
- Authorization-decision logs showing denied cross-tenant access.

```kql
// Placeholder table: ApiGatewayLogs
ApiGatewayLogs
| where TimeGenerated > ago(1h) and RouteTemplate has "{id}"
| summarize DistinctIds = dcount(ObjectId),
            Denied = countif(StatusCode in (403, 404)),
            Total = count() by CallerId, RouteTemplate
| where DistinctIds > 200 or (Total > 50 and Denied * 1.0 / Total > 0.3)
```

**Expected false positives:** back-office or support integrations, export jobs, sync clients, and legitimate heavy users; allowlist known service principals and tune thresholds per route.

## 9. Incident response playbook

1. **Triage:** confirm the endpoint and the missing check from logs; determine whether foreign objects were actually returned (2xx responses with object IDs not owned by the caller).
2. **Contain:** disable or hotfix the route (gateway block or feature flag), suspend the offending accounts and tokens, and add a temporary strict rate limit.
3. **Scope:** enumerate every object ID returned to the attacker's accounts and map them to affected users and tenants; check for write operations.
4. **Eradicate:** ship the policy fix, add the two-user regression test, and search for the same pattern on sibling endpoints.
5. **Recover:** restore modified records from backup or audit history; rotate any secrets or tokens exposed in the leaked objects; meet breach-notification obligations.
6. **Lessons learned:** add the resource type to the central policy coverage report and make the authorization suite mandatory for new routes.

## 10. Implementation checklist

- [ ] Every operation that takes an object ID is listed with its authorization mechanism
- [ ] Central policy function or engine used for all object access
- [ ] Repository queries scoped by caller and tenant from the validated token
- [ ] Row-level security enabled and forced on multi-tenant tables
- [ ] Batch, nested and GraphQL node resolvers authorize every element
- [ ] Externally exposed IDs are non-enumerable
- [ ] Missing and forbidden objects return the same response
- [ ] Two-user and two-tenant authorization tests required in CI
- [ ] Per-user rate limits on object endpoints at the gateway
- [ ] Alerts on distinct-ID and 403/404 anomalies per caller
- [ ] Authorized access-control test with multiple accounts before major releases
- [ ] Incident playbook covers affected-record enumeration and notification

## 11. References

- OWASP API Security Top 10 2023 — API1 Broken Object Level Authorization
- OWASP Authorization Cheat Sheet
- OWASP Insecure Direct Object Reference Prevention Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Insecure Direct Object References
- MITRE CWE-639: Authorization Bypass Through User-Controlled Key
- PostgreSQL documentation — Row Security Policies
- NIST SP 800-53 Rev. 5 — AC-3 Access Enforcement
