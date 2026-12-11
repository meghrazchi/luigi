# Broken function level authorization (BFLA)

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Shadow and zombie APIs](../19-api-security/07-shadow-and-zombie-apis.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-285 / CWE-862 / MITRE ATT&CK T1190 / CAPEC-1 / OWASP API Security Top 10 2023 API5 Broken Function Level Authorization

## 1. Summary

Broken function level authorization (BFLA) occurs when an API exposes privileged operations (admin actions, other roles' functions, management endpoints) and checks only that the caller is authenticated, not that the caller's role is allowed to invoke that function. A regular user who discovers the route can then create users, change roles, approve payments or export data. The control that matters most is deny-by-default, role- or permission-based authorization declared on every operation and enforced centrally, with administrative APIs separated from user-facing ones.

## 2. How the attack works

APIs often serve several audiences from one code base: end users, support staff, partners and administrators. The client application hides functions a user should not see, but the server still accepts the request if the route exists and the token is valid.

In depth:
- **Hidden-but-reachable admin routes.** Paths such as `/api/admin/users` or `/api/v1/users/{id}/role` are discoverable from JavaScript bundles, mobile app binaries, API documentation or predictable naming, and are protected only by not being linked in the UI.
- **HTTP method confusion.** `GET /users/{id}` is correctly restricted to read, but `PUT`, `PATCH` or `DELETE` on the same path reaches a handler that lacks the role check.
- **Inconsistent enforcement across layers.** The gateway checks scopes for one API version but not for an older version or an internal route that is also exposed.
- **Role logic in the client.** The token carries a role claim, but the server reads a role from a request field or trusts a client-side flag.
- **Why it matters.** BFLA usually grants privilege escalation: an attacker turns a self-registered account into an administrator, or performs a high-value business action (refunds, approvals) that should require a privileged role.

BFLA is closely related to BOLA: BOLA is "the right function on the wrong object", BFLA is "a function the caller should never reach at all".

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker with low-privilege account"] --> B["Discovers privileged route from client code or docs"]
    B --> C["Calls admin function or alternate HTTP method"]
    C --> D["Handler checks authentication only"]
    D --> E["Privileged action executes"]
    E --> F["Privilege escalation or business impact"]
    S["Admin API on separate host and network"] -.blocks.-> B
    G["Gateway scope check per operation"] -.blocks.-> C
    P["Deny-by-default role annotations"] -.blocks.-> D
    T["Role matrix tests in CI"] -.blocks.-> D
    C --> D1["403 on admin routes from non-admin callers"]
    E --> D2["Audit log of role and config changes"]
```

## 4. Threat model

- **Preconditions:** a privileged operation is reachable on an endpoint the attacker can address; the server checks authentication but not role, permission or scope for that operation; the attacker can obtain any valid account.
- **Assets at risk / impact:** administrative control of the application (user and role management, configuration), high-value business functions (refunds, payouts, approvals), bulk data export, and the integrity of audit trails.
- **Affected environments:** REST and GraphQL APIs with mixed user and admin operations, mobile back ends, microservices that assume the gateway authorized the call, legacy API versions, and internal management APIs reachable from the internet.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Explicit permission declared on every operation, deny when absent | Prevent | P1 |
| Code | Role and scope taken only from validated token or server-side session | Prevent | P1 |
| Architecture | Admin APIs on separate host, network segment or gateway with stronger auth | Prevent | P1 |
| Gateway | Per-operation OAuth scope enforcement, including all HTTP methods | Prevent | P2 |
| SDLC | Role-by-operation matrix tests in CI | Prevent | P1 |
| SDLC | OpenAPI lint requiring a security requirement on every operation | Prevent | P2 |
| Monitoring | Alerts on denied privileged calls and on role or config changes | Detect | P2 |
| Response | Privilege-change review and rollback playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a role matrix: every operation (method + route or GraphQL field) against every role, with the intended allow/deny.
- Compare the intended matrix with the code: list operations lacking any authorization annotation, middleware or policy.
- Search client bundles and mobile apps for privileged routes that are shipped to all users.
- Check whether admin and user APIs share a hostname and gateway, and whether old API versions route to the same handlers without the same checks.
- Confirm that no handler reads role or privilege from request bodies, query strings or custom headers.

### Phase 2 — Implement

1. **Deny by default.** Configure the framework so an endpoint without an explicit policy is rejected. In ASP.NET Core, set a `FallbackPolicy` so endpoints without metadata are never anonymous, and attach a named policy to every privileged endpoint; in Spring Security, end the rule chain with `denyAll()`.

```csharp
builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser().Build();
    options.AddPolicy("UserAdmin", p => p.RequireClaim("scope", "users:admin"));
});

app.MapPut("/api/users/{id}/role", ChangeRole)
   .RequireAuthorization("UserAdmin");
```

```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers(HttpMethod.GET, "/api/users/**").hasAuthority("SCOPE_users:read")
    .requestMatchers("/api/admin/**").hasRole("ADMIN")
    .requestMatchers(HttpMethod.PUT, "/api/users/*/role").hasRole("ADMIN")
    .anyRequest().denyAll());
```

2. **Authorize every HTTP method separately.** Rules keyed only on path miss `PUT`/`PATCH`/`DELETE`; declare methods explicitly and reject unlisted methods with 405.
3. **Separate administrative surfaces.** Serve admin APIs from a distinct hostname behind a separate gateway, reachable only from the corporate network or a zero-trust access proxy, with phishing-resistant MFA.
4. **Take privilege from trusted sources only.** Read roles and scopes from the validated access token or server-side session; ignore any client-supplied role field.
5. **Enforce scopes at the gateway too.** Map each operation to required OAuth scopes in the gateway configuration as a second layer, not a replacement for in-service checks.
6. **Lint the API contract.** Require a `security` requirement on every OpenAPI operation so new routes cannot ship unprotected.

```yaml
# Spectral ruleset fragment
rules:
  operation-must-have-security:
    description: Every operation must declare a security requirement
    given: "$.paths[*][get,put,post,delete,patch]"
    severity: error
    then:
      field: security
      function: truthy
```

7. **Do not ship privileged routes in general-audience clients.** Build separate admin front ends so route names are not disclosed to every user.

### Phase 3 — Roll out

- **Pilot:** enable deny-by-default fallback in a staging environment and run the full role matrix; fix endpoints that break because they lacked a declared policy.
- **Broad:** move admin operations to the separate host; add gateway scope enforcement per operation.
- **Enforce:** make the role-matrix tests and the OpenAPI lint required CI checks.
- **Compatibility risks:** health checks, metrics and webhook receivers may rely on anonymous access and must be explicitly allowed. **Rollback:** keep the fallback policy behind a configuration switch for the first release and log denials before enforcing.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Role-by-operation matrix | Product owner / AppSec | M |
| Deny-by-default and per-operation policies | Application developers | M |
| Separate admin host and access proxy | Platform / network team | M |
| Gateway scope enforcement | API gateway team | S |
| Role-matrix tests and OpenAPI lint | QA / DevOps | M |
| Privilege-change alerting | SOC / detection engineering | S |

## 7. Verification and testing

- **Role-matrix tests:** a parameterized test calls every operation with a token for each role and asserts the status code matches the matrix.

```python
import pytest

MATRIX = [  # (method, path, role, expected_status)
    ("PUT", "/api/users/42/role", "user", 403),
    ("PUT", "/api/users/42/role", "admin", 200),
    ("DELETE", "/api/users/42", "support", 403),
]

@pytest.mark.parametrize("method,path,role,expected", MATRIX)
def test_function_level_authz(client, tokens, method, path, role, expected):
    r = client.request(method, path, headers={"Authorization": f"Bearer {tokens[role]}"})
    assert r.status_code == expected
```

- **Unlisted methods:** assert that `TRACE`, `PATCH` or other unsupported methods on each path return 405, not 200.
- **Contract lint:** CI fails a test branch that adds an operation without a `security` block.
- **Network check:** confirm the admin hostname is not reachable from the internet (external scan from an authorized, in-scope vantage point).
- **Authorized testing:** an in-scope access-control test with low-privilege and admin test accounts replays admin requests using the low-privilege session.

## 8. Detection and monitoring

**Log sources:** API gateway logs, application authorization-decision logs, application audit logs for role, permission and configuration changes, identity provider logs.

**Key signals:**
- Non-admin principals receiving 403 on admin or management routes, especially repeatedly.
- Any successful call to a privileged operation by a principal without the admin role (should be zero).
- Role grants or permission changes outside change windows or by unexpected actors.
- New, never-before-seen routes or methods appearing in gateway logs.

```spl
index=api_gateway uri_path="/api/admin/*" OR (uri_path="/api/users/*/role" http_method IN ("PUT","PATCH"))
| eval is_admin=if(match(caller_roles, "admin"), 1, 0)
| where is_admin=0
| stats count values(status) AS statuses values(uri_path) AS paths BY caller_id, src_ip
| where count > 3
```

**Expected false positives:** users with stale UI caches calling removed features, automated monitoring probes, and role changes during legitimate provisioning; correlate with ticketing.

## 9. Incident response playbook

1. **Triage:** identify the operation, the principals that invoked it without the required role, and whether the calls succeeded.
2. **Contain:** block the route at the gateway or add an emergency role check; suspend accounts that escalated; revoke their tokens and sessions.
3. **Scope:** review the audit log for roles granted, users created, configuration changes and data exports performed by the attacker accounts.
4. **Eradicate:** add the missing policy, revert unauthorized role grants and configuration changes, and audit sibling routes and older API versions.
5. **Recover:** restore affected configuration and data, reverse fraudulent business actions (refunds, payouts) with finance, and notify affected parties if required.
6. **Lessons learned:** add the operation to the role matrix, enable deny-by-default where it was missing, and move the function behind the admin surface.

## 10. Implementation checklist

- [ ] Role-by-operation matrix documented and owned
- [ ] Framework fallback policy denies endpoints without explicit authorization
- [ ] Every HTTP method on every path has its own rule
- [ ] Roles and scopes read only from validated tokens or server sessions
- [ ] Admin APIs on a separate host, not reachable from the internet
- [ ] Gateway enforces OAuth scopes per operation
- [ ] OpenAPI lint requires a security requirement on every operation
- [ ] Role-matrix tests required in CI
- [ ] Privileged routes removed from general-audience client bundles
- [ ] Alerts on non-admin access to admin routes and on role changes
- [ ] Incident playbook covers reverting unauthorized role grants

## 11. References

- OWASP API Security Top 10 2023 — API5 Broken Function Level Authorization
- OWASP Authorization Cheat Sheet
- OWASP REST Security Cheat Sheet
- OWASP Web Security Testing Guide — Authorization Testing
- MITRE CWE-285: Improper Authorization; CWE-862: Missing Authorization
- Microsoft ASP.NET Core documentation — Policy-based authorization
- Spring Security reference — Authorize HttpServletRequests
- NIST SP 800-53 Rev. 5 — AC-6 Least Privilege
