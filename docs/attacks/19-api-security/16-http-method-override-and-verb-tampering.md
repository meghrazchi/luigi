# HTTP method override and verb tampering

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Broken service-to-service authentication and gateway bypass](../19-api-security/12-broken-service-to-service-authentication-and-gateway-bypass.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-650 / CWE-863 / CWE-352 / OWASP API Security Top 10 2023 API5 Broken Function Level Authorization and API8 Security Misconfiguration

## 1. Summary

Access rules are frequently written per HTTP method, for example "GET is allowed for readers, DELETE only for admins", and enforced in a different layer from the one that routes the request. When a framework honors method-override headers or parameters, routes unknown methods to a default handler, or treats HEAD like GET, a caller can reach a protected action while the access rule sees a harmless method. The same gaps let state-changing actions be triggered by simple GET requests, defeating CSRF defenses. The control that matters most is to enforce authorization in the same layer, on the same effective method, that dispatches the handler, and to disable method override except where explicitly needed.

## 2. How the attack works

HTTP methods carry intent, and gateways, WAFs, framework security filters and route handlers each look at them, sometimes differently.

In depth:
- **Method-override headers and parameters.** Some frameworks and proxies accept `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or a `_method` form field to tunnel PUT or DELETE through POST for old clients. If the access-control layer evaluates the outer method (POST) while the router dispatches the overridden one (DELETE), the rule for DELETE is never applied.
- **Rules that list methods.** Security constraints written as "require admin for GET and POST on /admin" leave other methods (HEAD, OPTIONS, PUT, arbitrary tokens) unconstrained. Classic Java EE `security-constraint` blocks with `http-method` lists were a well-known example.
- **HEAD treated as GET.** Many frameworks run the GET handler for HEAD and discard the body. If authorization middleware only matches GET, HEAD runs the handler, including side effects, without the check.
- **Unknown methods falling through.** Routers that send any method to a catch-all handler, or WAF rules that only inspect common methods.
- **State change on GET.** Endpoints that perform actions on GET (or accept both GET and POST) can be triggered by links and image tags, so SameSite cookie settings and CSRF tokens that only guard POST do not help.
- **Gateway and backend disagreement.** The gateway enforces method-based policy, but the backend accepts overrides the gateway never saw.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Request with override header or unusual method"] --> B["Access rule evaluates outer method"]
    B --> C["Router dispatches different effective method"]
    C --> D["Protected action runs without proper check"]
    O["Method override disabled or allowlisted"] -.blocks.-> A
    S["Authorization on the effective method in the dispatch layer"] -.blocks.-> C
    M["Allowlist of methods per route, 405 otherwise"] -.blocks.-> C
    G["No state change on GET or HEAD"] -.blocks.-> D
    L["Alerts on override headers and unusual methods"] -.detects.-> A
```

## 4. Threat model

- **Preconditions:** access control evaluated in a different layer or on a different method than dispatch; method override enabled; routes accepting more methods than needed; security rules that enumerate methods rather than deny by default.
- **Assets at risk / impact:** administrative functions, deletion or modification of records, and CSRF protection.
- **Affected environments:** frameworks with override middleware (for example Rails `_method`, Laravel and Symfony method spoofing, Express `method-override`), Java servlet containers with declarative security constraints, API gateways with method-based policies, and legacy SOAP-to-REST bridges.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Framework | Disable method-override middleware and headers unless a route explicitly needs it | Prevent | P1 |
| Authorization | Enforce authorization in the handler or dispatch layer on the effective method | Prevent | P1 |
| Routing | Allowlist methods per route; return 405 for everything else | Prevent | P1 |
| Design | No state-changing behavior on GET, HEAD or OPTIONS | Prevent | P1 |
| Gateway | Strip override headers at the edge, or evaluate policy on the overridden method | Prevent | P2 |
| Security rules | Deny-by-default constraints that do not enumerate methods | Prevent | P2 |
| Monitoring | Alert on override headers, rare methods and 405 bursts | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Check each framework for method-override middleware and configuration, and the gateway for headers it forwards.
- List routes and the methods each accepts in practice, including HEAD and OPTIONS.
- Review declarative security rules for method lists.
- Find endpoints that change state on GET.

### Phase 2 — Implement

1. **Disable override** where not required. In Express, do not mount `method-override`; in frameworks that enable it by default for HTML forms, restrict it to form posts from the application's own pages with CSRF protection, and never for API routes.
2. **Strip override headers at the edge:**

```nginx
# nginx in front of the API
proxy_set_header X-HTTP-Method-Override "";
proxy_set_header X-HTTP-Method "";
proxy_set_header X-Method-Override "";
if ($request_method !~ ^(GET|POST|PUT|PATCH|DELETE|OPTIONS)$) { return 405; }
```

3. **Authorize per route and method in code** with deny by default, so unlisted methods have no handler at all.

```python
@router.delete("/projects/{project_id}", dependencies=[Depends(require_role("project-admin"))])
def delete_project(project_id: UUID): ...

@router.get("/projects/{project_id}", dependencies=[Depends(require_role("project-reader"))])
def get_project(project_id: UUID): ...
# No catch-all route: other methods on this path return 405
```

4. **Fix declarative rules:** in Java servlet security constraints, protect URL patterns without `http-method` elements (or use `http-method-omission` deliberately), and use `deny-uncovered-http-methods` in `web.xml` (Servlet 3.1 and later).
5. **Move state changes off GET:** require POST, PUT, PATCH or DELETE with CSRF protection for browser clients.

### Phase 3 — Roll out

- **Pilot:** log requests that use override headers or uncommon methods for two weeks to find legitimate users.
- **Broad:** disable override, add 405 handling and fix GET side effects.
- **Enforce:** CI tests confirm each route accepts only its declared methods.
- **Compatibility risks:** old clients or proxies that cannot send PUT or DELETE, and HTML forms relying on `_method`. **Rollback:** re-enable override only for specific routes behind CSRF protection.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Framework and gateway configuration review | AppSec / platform | S |
| Disable override and add method allowlists | Backend developers | S |
| Move state changes off GET | Backend developers | M |
| Edge header stripping | Platform engineering | S |
| Method tests in CI | QA / AppSec | S |

## 7. Verification and testing

- **Route method tests:** for each route, send every standard method plus HEAD, OPTIONS and an unknown token; only declared methods succeed, others return 405.
- **Override tests:** a POST carrying override headers or a `_method` field to an API route is treated as POST or rejected, never dispatched as DELETE or PUT.
- **Authorization tests:** HEAD on a protected GET route requires the same role as GET.
- **Side-effect tests:** GET and HEAD never change state (compare database state before and after in integration tests).

## 8. Detection and monitoring

**Log sources:** gateway and web server access logs (method, headers of interest, status), application logs.

**Key signals:**
- Requests containing method-override headers or form fields after override was disabled.
- Unusual methods (anything outside the standard set) and bursts of 405 responses.
- HEAD requests to administrative routes.

```kql
GatewayAccessLogs
| where TimeGenerated > ago(1h)
| where isnotempty(RequestHeaders["x-http-method-override"]) or isnotempty(RequestHeaders["x-http-method"])
    or Method !in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")
| summarize count(), methods = make_set(Method), paths = make_set(Path, 20) by ClientIp, bin(TimeGenerated, 10m)
```

`GatewayAccessLogs` is a placeholder table name for your gateway log source.

**Expected false positives:** monitoring tools using HEAD, WebDAV clients on file services, and vulnerability scanners run by your own team.

## 9. Incident response playbook

1. **Triage:** identify requests whose effective method differed from the method seen by access control, and what they changed.
2. **Contain:** strip override headers at the edge and block the caller.
3. **Eradicate:** disable override in the framework, apply per-route method allowlists and authorization on the effective method.
4. **Recover:** restore deleted or modified records from backups or audit history.
5. **Lessons learned:** add the method test matrix to CI for all routes.

## 10. Implementation checklist

- [ ] Method-override middleware disabled for API routes
- [ ] Override headers stripped at the edge
- [ ] Authorization enforced on the effective method in the dispatch layer
- [ ] Each route allowlists its methods; others return 405
- [ ] No state change on GET, HEAD or OPTIONS
- [ ] Declarative security rules deny uncovered methods
- [ ] Method test matrix in CI
- [ ] Alerts on override headers and unusual methods

## 11. References

- OWASP Web Security Testing Guide — Test HTTP Methods (WSTG-CONF-06)
- OWASP API Security Top 10 2023 — API5 and API8
- IETF RFC 9110 — HTTP Semantics (safe and idempotent methods)
- Jakarta Servlet specification — security constraints and `deny-uncovered-http-methods`
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet
- MITRE CWE-650: Trusting HTTP Permission Methods on the Server Side; CWE-863: Incorrect Authorization
