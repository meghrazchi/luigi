# Cross-site request forgery (CSRF)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Clickjacking](../08-web-application/19-clickjacking.md), [CORS misconfiguration](../08-web-application/20-cors-misconfiguration.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md)
> **Standards:** CWE-352 / CAPEC-62 / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

CSRF tricks a logged-in user's browser into sending an authenticated, state-changing request to a site they trust. The browser attaches session cookies automatically, so a hostile page can change a password or move money in the user's name without ever reading the response. The most important control is the framework's built-in anti-CSRF token check, applied to every state-changing endpoint that uses cookie auth. `SameSite` cookies and Fetch Metadata checks add a second layer.

## 2. How the attack works

A victim's browser is tricked into sending an authenticated, state-changing request to a site where the victim is already logged in.

Browsers attach cookies to requests automatically. A page the attacker controls can auto-submit a form, or trigger an image or other resource request, aimed at the target site. That request can transfer funds or change a password using the victim's session. The attacker never needs to read the response, so the same-origin policy, which blocks cross-origin reads, does not prevent the attack.

Factors that make it worse:
- State changes allowed over `GET` turn any image tag or link into a forged action.
- Cookies without `SameSite` (or set to `SameSite=None`) are sent on cross-site subresource and form requests.
- JSON APIs that accept `text/plain` or form-encoded bodies, or that skip token checks because "it's an API", while still authenticating by cookie.
- Sensitive actions (email, password, payout, MFA changes) that need no re-authentication.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Victim logged in to target site"] --> B["Victim visits attacker-controlled page"]
    B --> C["Page triggers cross-site request to target"]
    C --> D["Browser attaches session cookie"]
    D --> E["Server performs state change"]
    E --> F["Funds moved or account settings changed"]
    S1["SameSite Lax or Strict cookies"] -.blocks.-> D
    S2["Fetch Metadata check rejects cross-site"] -.blocks.-> C
    S3["Anti-CSRF token verified server-side"] -.blocks.-> E
    S4["Re-auth or step-up for sensitive actions"] -.blocks.-> F
    S5["No state changes on GET"] -.blocks.-> C
    E --> L["CSRF failure logs and foreign Origin alerts"]
```

## 4. Threat model

- **Preconditions:** the victim has an active session at the target; the app authenticates by something the browser attaches automatically (cookies, HTTP Basic, client certificates); the state-changing request is predictable (no unguessable token); the cookie is sent on cross-site requests.
- **Assets at risk / impact:** account takeover through email or password change, unauthorized transactions, privilege changes made in an admin's name, data deletion, MFA enrollment by the attacker.
- **Affected environments:** any cookie-session web app (server-rendered or SPA with cookie auth), admin consoles, router and IoT web UIs, internal tools reachable from a user's browser. APIs that only use `Authorization: Bearer` headers set by script are generally not exposed.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Framework anti-CSRF tokens on all state-changing routes | Prevent | P1 |
| Application | No state changes on `GET`/`HEAD` | Prevent | P1 |
| Session | `SameSite=Lax` or `Strict`, `Secure`, `__Host-` prefix on session cookie | Prevent | P1 |
| Application | Fetch Metadata (`Sec-Fetch-Site`) resource-isolation guard | Prevent | P2 |
| Application | Custom header or strict `Content-Type` for JSON APIs | Prevent | P2 |
| Business logic | Re-auth or step-up (password/WebAuthn) for sensitive changes | Prevent | P1 |
| Application | `Origin`/`Referer` verification as a fallback | Prevent | P3 |
| Monitoring | Alerts on CSRF validation failures and foreign `Origin` | Detect | P2 |
| Notification | User notification on email/password/MFA changes | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every route that changes state, including `GET` handlers that write data.
- Search the code for disabled protection: `csrf().disable()` / `csrf(csrf -> csrf.disable())` in Spring, `@csrf_exempt` in Django, `skip_before_action :verify_authenticity_token` in Rails, `[IgnoreAntiforgeryToken]` in ASP.NET Core.
- Record how each API authenticates (cookie or bearer header). Cookie-authenticated APIs need CSRF protection.
- Capture `Set-Cookie` headers from login and session-refresh responses and check `SameSite`, `Secure`, `HttpOnly` and the prefix.

### Phase 2 — Implement

1. Turn on the framework's CSRF protection: Django `CsrfViewMiddleware`, Spring Security CSRF (on by default; don't disable it for cookie-auth apps), ASP.NET Core `[ValidateAntiForgeryToken]` or a global `AutoValidateAntiforgeryTokenAttribute`, Rails `protect_from_forgery with: :exception`.
2. Set session cookies to `SameSite=Lax` (or `Strict`) with `Secure` and the `__Host-` prefix.
3. Never change state on `GET`. Require `POST/PUT/DELETE` with a token, or a custom header for JSON APIs.
4. Add a Fetch Metadata resource-isolation check: reject state-changing requests whose `Sec-Fetch-Site` is `cross-site` (allow `same-origin`, `same-site`, `none`).
5. Require re-auth or step-up (password/WebAuthn) for password, email, payout, and MFA changes.

Fetch Metadata guard (Python/Django):

```python
def fetch_metadata_guard(request):
    site = request.headers.get("Sec-Fetch-Site")
    if request.method not in ("GET", "HEAD", "OPTIONS") and site == "cross-site":
        return HttpResponseForbidden()
```

Django settings:

```python
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    # ...
]
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
CSRF_TRUSTED_ORIGINS = ["https://app.example.com"]
```

ASP.NET Core global antiforgery filter:

```csharp
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
});
builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "__Host-X-CSRF";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Strict;
});
```

Spring Security (keep CSRF on, expose the token to an SPA by cookie):

```java
http.csrf(csrf -> csrf
    .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));
```

For SPAs, read the token from the cookie and send it in a header (for example `X-CSRF-Token`) on each unsafe request. The server compares it against the session-bound or signed value.

### Phase 3 — Roll out

- **Pilot:** turn on the Fetch Metadata guard in log-only mode for a week. Check for legitimate cross-site POSTs such as payment-provider callbacks or SSO form posts.
- **Broad:** apply token validation globally. Exempt only machine-to-machine webhooks that authenticate by signature, not cookie.
- **Enforce:** switch the Fetch Metadata guard to reject. Move cookies to `SameSite=Lax`, and to `Strict` where the UX allows it.
- **Compatibility risks:** SAML/OIDC `form_post` flows need cross-site POSTs to the callback (exempt that route only). Older browsers don't send `Sec-Fetch-*` (treat a missing header as allowed). Cached pages may embed stale tokens.
- **Rollback:** the Fetch Metadata guard and cookie attributes are config flags; keep the framework token check on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Route inventory and exemption audit | AppSec engineer | M |
| Enable framework CSRF and fix forms/SPA client | Application developers | M |
| Cookie attribute hardening | Platform/backend engineer | S |
| Fetch Metadata middleware | Backend engineer | S |
| Step-up auth for sensitive actions | Identity team | M |
| Detection rules and dashboards | Security operations | S |

## 7. Verification and testing

- Integration tests assert that state-changing endpoints return 403 without a valid token or with `Sec-Fetch-Site: cross-site`.
- Check `Set-Cookie` attributes in responses (`curl -sI https://app.example.com/login` and inspect `SameSite`, `Secure`, `__Host-`).
- A CI lint step fails the build on new `@csrf_exempt`, `csrf().disable()` or `[IgnoreAntiforgeryToken]` without an approved exemption comment.
- A route test enumerates the URL map and asserts no `GET` route writes data.
- Authorized, in-scope DAST (for example an OWASP ZAP baseline/active scan in staging) reports no missing anti-CSRF tokens.

```python
def test_transfer_rejects_cross_site(client, logged_in_user):
    r = client.post("/transfer", {"amount": 10},
                    HTTP_SEC_FETCH_SITE="cross-site")
    assert r.status_code == 403

def test_transfer_rejects_missing_token(csrf_client, logged_in_user):
    r = csrf_client.post("/transfer", {"amount": 10})
    assert r.status_code == 403
```

## 8. Detection and monitoring

- **Log sources:** application security logs (Django `django.security.csrf` logger, Spring `InvalidCsrfTokenException`/`MissingCsrfTokenException`, ASP.NET Core antiforgery validation failures), reverse proxy/WAF access logs with `Origin`, `Referer` and `Sec-Fetch-Site`, and account audit logs.
- **Key signals:** spikes in CSRF validation failures; state-changing requests with a foreign `Origin`/`Referer`; sensitive account changes followed soon after by a login from a new location.

Example (Splunk SPL):

```spl
index=web sourcetype=app_security ("django.security.csrf" OR "InvalidCsrfTokenException")
| bin _time span=5m
| stats count AS failures dc(src_ip) AS sources BY _time, uri_path
| where failures > 50
```

- **Expected false positives:** expired sessions or stale cached forms, browser extensions that strip headers, users with multiple open tabs after a token rotates, and legitimate SSO `form_post` callbacks.

## 9. Incident response playbook

1. **Triage:** confirm which endpoint was forged and when. Correlate account changes with `Origin`/`Referer` values and the referring domains.
2. **Contain:** turn the Fetch Metadata guard to enforce, or add an emergency token requirement to the affected route. Block the hostile referring domain at the WAF.
3. **Eradicate:** fix the root cause (missing token, `GET` state change, exempted route, `SameSite=None`). Invalidate all sessions for affected users.
4. **Recover:** revert unauthorized changes (restore email/password, reverse transactions, remove attacker MFA devices), notify affected users, and force credential resets where needed.
5. **Lessons learned:** add a regression test for the route, add a lint rule for the bypass pattern, and review other routes with the same pattern.

## 10. Implementation checklist

- [ ] Inventory all state-changing routes and how each authenticates
- [ ] Framework CSRF protection enabled globally (no unapproved exemptions)
- [ ] No `GET` handler changes state
- [ ] Session cookie uses `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, and the `__Host-` prefix
- [ ] Fetch Metadata guard rejects `cross-site` unsafe requests
- [ ] JSON APIs require a custom header or token and reject form/`text/plain` content types
- [ ] Step-up auth on password, email, payout and MFA changes
- [ ] Integration tests for missing token and cross-site requests in CI
- [ ] CI lint blocks new CSRF exemptions
- [ ] SIEM alert on CSRF failure spikes and foreign `Origin` on unsafe methods
- [ ] User notifications for sensitive account changes
- [ ] IR runbook covers session invalidation and change reversal

## 11. References

- OWASP Cross-Site Request Forgery Prevention Cheat Sheet
- OWASP Application Security Verification Standard (ASVS), session management and CSRF requirements
- W3C Fetch Metadata Request Headers specification
- RFC 6265 HTTP State Management Mechanism and the RFC 6265bis draft (SameSite)
- Django documentation: Cross Site Request Forgery protection
- Spring Security reference: Cross Site Request Forgery (CSRF)
- Microsoft Learn: Prevent Cross-Site Request Forgery (XSRF/CSRF) attacks in ASP.NET Core
- Ruby on Rails Security Guide: CSRF
- MITRE CWE-352
