# Broken access control

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md), [Path traversal](../08-web-application/10-path-traversal.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md)
> **Standards:** CWE-284 / CWE-285 / CWE-862 / CWE-863 / CAPEC-1 / OWASP Top 10 2021 A01 Broken Access Control / OWASP API Security Top 10 2023 API5 Broken Function Level Authorization

## 1. Summary

Broken access control is missing or inconsistent authorization that lets users reach functions or data — admin endpoints, other tenants — beyond their role. It is the top category in the OWASP Top 10 2021 because it leads directly to data exposure and privilege escalation. The control that matters most is centralized, server-side, deny-by-default authorization evaluated on every request using roles and tenant derived only from server-side session or token claims.

## 2. How the attack works

Missing or inconsistent authorization lets users reach functions or data beyond their role.

Typical examples:

- Hidden admin URLs that are not actually protected — the UI hides the link, but the endpoint does not check the role.
- Trusting a client-side role flag, hidden form field, cookie or header to decide privileges.
- Forced browsing to privileged pages or API routes by guessing or discovering their paths.
- Missing checks on non-GET methods (an endpoint checks `GET` but not `POST`, `PUT` or `DELETE`).

**Horizontal escalation** reaches peers' data (another user or tenant at the same privilege level; IDOR is the object-level form). **Vertical escalation** reaches admin power (a normal user invoking administrative functions).

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Authenticated low-privilege user"] --> B["Discovers privileged route or other tenant resource"]
    B --> C["Sends request, possibly with tampered role flag"]
    C --> D["Server trusts client data or lacks a route rule"]
    D --> E["Vertical escalation to admin function"]
    D --> F["Horizontal escalation to other tenant data"]
    K1["Admin UI on separate host behind SSO and network restriction"] -.blocks.-> B
    K2["Role and tenant from server-side claims only"] -.blocks.-> C
    K3["Framework-level deny-by-default rules"] -.blocks.-> D
    K4["Database row-level security per tenant"] -.blocks.-> F
    T["Authorization matrix tests in CI"] -.verifies.-> K3
    D1["Detect: 403s on admin routes from non-admins"] -.monitors.-> C
    D2["Detect: any 2xx on privileged route from non-privileged role"] -.monitors.-> E
    D3["Detect: RLS-blocked cross-tenant queries"] -.monitors.-> F
```

## 4. Threat model

- **Preconditions:** authorization is implemented per-controller (and therefore inconsistently), enforced only in the UI, or based on client-supplied attributes; no default-deny rule for unmatched routes; tenant isolation relies solely on application code.
- **Assets at risk / impact:** administrative functions (user management, configuration, billing), cross-tenant data, audit integrity; full application takeover via vertical escalation.
- **Affected environments:** all web applications and APIs; multi-tenant SaaS, microservices with inconsistent gateway/service checks, and single-page apps whose APIs assume the UI enforces roles.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Framework | Deny-by-default authorization (Spring Security, ASP.NET Core `FallbackPolicy`, Express router middleware) | Prevent | P1 |
| Identity | Derive role and tenant from server-side session/token claims only | Prevent | P1 |
| Data | Tenant isolation via row-level security (PostgreSQL RLS) | Prevent | P1 |
| Testing | Endpoint-to-role authorization matrix with generated tests; CI fails on routes without a rule | Prevent | P1 |
| Network | Admin interfaces on separate host/path behind SSO and network restrictions | Prevent | P2 |
| Logging | Log every authorization decision denial with principal, role, route | Detect | P2 |
| Monitoring | Alerts on privileged-route access by non-privileged roles and RLS denials | Detect | P2 |
| Operations | IR playbook for privilege escalation | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all routes (framework route listing or OpenAPI) and build an endpoint-to-role matrix: route, method, allowed roles, tenant scoping.
- Identify routes with no explicit rule, rules enforced only in UI code, and any use of client-sent role flags, hidden fields or headers (for example `X-Role`, `isAdmin` in a request body).
- Check whether the database enforces tenant isolation or relies only on application `WHERE` clauses.
- List admin interfaces and their network exposure.

### Phase 2 — Implement

1. **Make authorization deny-by-default at the framework level.**

```java
// Spring Security
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a
        .requestMatchers("/admin/**").hasRole("ADMIN")
        .requestMatchers("/health").permitAll()
        .anyRequest().authenticated());
    return http.build();
}
```

```csharp
// ASP.NET Core: every endpoint requires auth unless explicitly opted out
builder.Services.AddAuthorization(o =>
{
    o.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser().Build();
    o.AddPolicy("Admin", p => p.RequireRole("Admin"));
});
// Controllers: [Authorize(Roles = "Admin")] or [Authorize(Policy = "Admin")]
```

```javascript
// Express: router-level middleware applies to every admin route
const admin = express.Router();
admin.use(requireAuth, requireRole('admin'));
admin.get('/users', listUsers);
app.use('/admin', admin);
```

2. **Derive role and tenant from server-side session/token claims only**; ignore client-sent role flags, hidden fields or headers. Strip such fields from inbound DTOs (no mass assignment of `role`/`tenant_id`).

3. **Enforce tenant isolation in data access** with row-level security.

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid);
-- per request, inside a transaction, from the verified token claim:
-- SET LOCAL app.tenant_id = '<tenant uuid>';
```

   The application must connect as a role that is not the table owner and not `BYPASSRLS` (or use `FORCE ROW LEVEL SECURITY`), otherwise policies are skipped.

4. **Maintain an endpoint-to-role authorization matrix** and generate tests from it; fail CI if a new route lacks an explicit rule.

5. **Put admin interfaces on a separate host/path behind SSO and network restrictions** (VPN or IP allowlist, MFA-enforced IdP group).

### Phase 3 — Roll out

- **Pilot:** enable deny-by-default in staging in audit mode (log would-be denials) to discover routes lacking rules.
- **Broad:** add explicit rules for each route, then switch to enforcing; enable RLS table by table, starting with the most sensitive.
- **Enforce:** CI gate on the authorization matrix; architecture review required for any `permitAll`/`AllowAnonymous`.
- **Compatibility risks:** forgotten public endpoints (health checks, webhooks, static assets) start returning 401; RLS breaks background jobs and migrations that lack a tenant context — give them a dedicated, audited role. **Rollback:** feature-flag the fallback policy; `DISABLE ROW LEVEL SECURITY` per table as an emergency measure only.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Route inventory and authorization matrix | AppSec engineer / tech lead | M |
| Framework deny-by-default configuration | Application developers | M |
| Row-level security rollout | Database engineering | L |
| Matrix-generated CI tests | QA / developers | M |
| Admin interface isolation | Platform / network engineering | M |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- Authorization-matrix tests run in CI for anonymous, user and admin roles, asserting both allowed and denied outcomes for every route and method.
- `\d+ invoices` or `SELECT * FROM pg_policies WHERE tablename = 'invoices';` confirms RLS policies exist; `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'invoices';` confirms they are enabled.
- Integration test: with `app.tenant_id` set to tenant A, a query for tenant B rows returns zero rows.
- Test that tampered client role fields (body, header, cookie) have no effect.
- Authorized, in-scope testing with low-privilege accounts against staging for horizontal and vertical escalation.

## 8. Detection and monitoring

**Log sources:** application authorization logs, API gateway and web access logs, PostgreSQL logs, IdP logs for admin SSO.

**Key signals:**
- Non-admin principals receiving 403s on `/admin` or privileged APIs.
- Any 2xx for privileged endpoints from non-privileged roles (highest severity — indicates a missing rule).
- Cross-tenant query attempts blocked by RLS.
- Requests carrying role or tenant fields that the server ignores.

```kql
AppRequests
| where Url has "/admin/" or Url has "/api/admin/"
| extend role = tostring(Properties["user_role"])
| where role != "admin"
| summarize denied = countif(ResultCode == "403"),
            allowed = countif(ResultCode startswith "2") by UserId, bin(TimeGenerated, 10m)
| where allowed > 0 or denied > 10
```

**Expected false positives:** users clicking stale bookmarks after a role change, support staff with delegated roles, and security testing accounts. Maintain an allowlist of test principals.

## 9. Incident response playbook

1. **Triage:** identify the route and missing or bypassed check; enumerate principals who received 2xx on it and what they did.
2. **Contain:** add an explicit deny rule or WAF rule for the route; revoke sessions of abusing accounts; restrict admin host to VPN only if not already.
3. **Eradicate:** fix the authorization rule, remove trust in client-supplied attributes, and scan for the same gap in sibling routes.
4. **Recover:** revert unauthorized changes (role grants, config, data) using audit logs and backups; re-verify admin account membership; notify affected tenants.
5. **Lessons learned:** add the route to the matrix tests; review why deny-by-default did not catch it.

## 10. Implementation checklist

- [ ] Endpoint-to-role authorization matrix created and maintained
- [ ] Framework-level deny-by-default enabled
- [ ] Every route and method has an explicit rule
- [ ] Role and tenant derived only from server-side claims; client role fields ignored
- [ ] Mass assignment of `role`/`tenant_id` blocked
- [ ] PostgreSQL RLS enabled and forced on tenant tables; app role lacks `BYPASSRLS`
- [ ] Admin interfaces on separate host behind SSO, MFA and network restriction
- [ ] Matrix-generated tests in CI; CI fails on routes without rules
- [ ] Authorization denials logged with principal, role and route
- [ ] Alerts on privileged-route access by non-privileged roles and RLS denials
- [ ] IR playbook covers privilege-escalation rollback

## 11. References

- OWASP Authorization Cheat Sheet
- OWASP Top 10 2021 — A01 Broken Access Control
- OWASP API Security Top 10 2023 — API5 Broken Function Level Authorization
- OWASP Web Security Testing Guide — Authorization Testing
- Spring Security Reference — Authorize HTTP Requests
- Microsoft Learn — ASP.NET Core authorization policies and fallback policy
- PostgreSQL Documentation — Row Security Policies
- NIST SP 800-162 — Guide to Attribute Based Access Control (ABAC)
- MITRE CWE-284, CWE-285, CWE-862, CWE-863; CAPEC-1
