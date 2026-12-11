# Cross-site leaks (XS-Leaks)

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Clickjacking](../08-web-application/19-clickjacking.md), [CORS misconfiguration](../08-web-application/20-cors-misconfiguration.md), [Reverse tabnabbing](../24-browser-client-side/04-reverse-tabnabbing.md), [Browser fingerprinting and tracking](../30-privacy-data/03-browser-fingerprinting-and-tracking.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md)
> **Standards:** CWE-203 Observable Discrepancy / CWE-1021 Improper Restriction of Rendered UI Layers

## 1. Summary

Cross-site leaks (XS-Leaks) are a class of browser side channels where a malicious site makes cross-origin requests on behalf of a logged-in visitor and infers private information from observable side effects — timing, frame counts, error events, cache state, window references or redirects — without being able to read the response directly. They can reveal whether a user is logged in, whether a search returns results, or membership in a group. The control that matters most is opting out of cross-site interaction for sensitive endpoints: SameSite cookies plus a Fetch Metadata resource isolation policy, backed by COOP, CORP and framing restrictions.

## 2. How the attack works

The same-origin policy stops a page from reading other origins' responses, but the browser still exposes small signals about cross-origin resources. An attacker page loaded in the victim's browser sends requests that carry the victim's cookies and measures those signals.

In depth:
- **Error and load events.** Whether a cross-origin `<script>`, `<img>` or `<link>` fires `onload` or `onerror` can reveal whether an authenticated endpoint returned 200 or an error.
- **Frame counting.** A window reference (from `window.open` or an iframe) exposes `window.length`, revealing how many frames a page contains — which can differ when, for example, search results exist.
- **Timing.** Response size or server processing time differences, measured with timers or performance APIs, reveal data-dependent behavior (for example a "search within my mailbox" endpoint).
- **Cache probing.** Historically, checking whether a resource was cached revealed browsing history; modern browsers partition the HTTP cache by top-level site, reducing this.
- **Navigation and redirects.** Whether a navigation ends on a login page or a dashboard, or whether a URL fragment change triggers a reload, leaks state.
- **XS-Search.** Repeating a boolean leak across many queries can reconstruct secrets character by character.

These leaks matter for privacy-sensitive apps (health, messaging, dating, email) and for deanonymization; browsers have added partitioning and isolation features, but applications must opt in to the strongest protections.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Victim visits attacker page while logged in elsewhere"] --> B["Attacker page triggers cross-site requests"]
    B --> C["Browser attaches victim cookies"]
    C --> D["Target returns state-dependent response"]
    D --> E["Attacker measures side effect"]
    E --> F["Private state inferred"]
    P1["SameSite Lax or Strict cookies"] -.blocks.-> C
    P2["Fetch Metadata resource isolation policy"] -.blocks.-> D
    P3["COOP, CORP and frame-ancestors"] -.blocks.-> E
    P4["Uniform responses and CSRF tokens on search"] -.blocks.-> F
    B --> D1["Logs of cross-site Sec-Fetch-Site requests"]
```

## 4. Threat model

- **Preconditions:** the target application uses ambient credentials (cookies) that are sent on cross-site requests; an endpoint's observable behavior depends on user-private state; the victim visits an attacker-controlled page.
- **Assets at risk / impact:** privacy of user state (logged in, account exists, search hits, group membership), deanonymization, and in some cases recovery of tokens via XS-Search.
- **Affected environments:** cookie-authenticated web apps, especially email, messaging, health and social platforms; internal apps reachable from employee browsers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Cookies | `SameSite=Lax` (or `Strict`) on session cookies | Prevent | P1 |
| Server | Fetch Metadata resource isolation policy rejecting unexpected cross-site requests | Prevent | P1 |
| Headers | `Cross-Origin-Opener-Policy: same-origin` | Prevent | P1 |
| Headers | `Cross-Origin-Resource-Policy: same-origin` on authenticated resources | Prevent | P2 |
| Headers | CSP `frame-ancestors 'none'` or `X-Frame-Options: DENY` | Prevent | P1 |
| Application | CSRF tokens or POST for state-dependent search endpoints | Prevent | P2 |
| Application | Uniform status codes and response shapes for private queries | Prevent | P3 |
| Monitoring | Log and alert on rejected cross-site requests to sensitive endpoints | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List endpoints whose response depends on private user state and are reachable by GET: search, existence checks, profile lookups, export endpoints.
- Audit session cookie attributes (`SameSite`, `Secure`, `HttpOnly`).
- Check current response headers for COOP, CORP, `frame-ancestors` and `Vary`.
- Log `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` for a week to learn legitimate cross-site traffic patterns.

### Phase 2 — Implement

1. **SameSite cookies.** Set `SameSite=Lax` at minimum; `Strict` for high-sensitivity apps where cross-site navigation logins are not needed.

```http
Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax
```

2. **Fetch Metadata resource isolation policy.** Reject cross-site requests except top-level navigations and explicitly allowed endpoints.

```python
ALLOWED_CROSS_SITE_PATHS = {"/oauth/callback", "/public/embed"}

@app.before_request
def resource_isolation():
    site = request.headers.get("Sec-Fetch-Site")
    if site is None or site in ("same-origin", "same-site", "none"):
        return  # older browsers send no header; same-site traffic is fine
    if request.path in ALLOWED_CROSS_SITE_PATHS:
        return
    mode = request.headers.get("Sec-Fetch-Mode")
    dest = request.headers.get("Sec-Fetch-Dest")
    if mode == "navigate" and request.method == "GET" and dest not in ("object", "embed"):
        return  # allow plain links to the app
    abort(403)
```

3. **Isolation headers.**

```nginx
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
add_header Content-Security-Policy "frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
```

4. **Harden state-dependent endpoints.** Move search and existence checks to POST with CSRF tokens, or require a custom header that cross-site requests cannot send without CORS preflight.
5. **Reduce signal.** Return the same status code and similar response shape for "found" and "not found" where privacy matters; avoid varying frame counts or redirects by private state.

### Phase 3 — Roll out

- **Pilot:** run the Fetch Metadata policy in log-only mode and review would-be blocks.
- **Broad:** enforce on authenticated API and HTML routes; add COOP/CORP.
- **Enforce:** treat missing isolation headers as a release blocker for new services.
- **Compatibility risks:** embeds, SSO callbacks, payment returns and partner widgets; maintain an explicit allowlist. **Rollback:** feature flag that switches the middleware to log-only.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Cookie attribute changes | Backend developers | S |
| Fetch Metadata middleware | Backend developers / AppSec | M |
| COOP, CORP and framing headers | Platform / web infrastructure | S |
| Endpoint hardening for search/existence checks | Backend developers | M |

## 7. Verification and testing

- **Headers and cookies:**

```bash
curl -sI https://app.example.com/inbox | grep -iE 'cross-origin-(opener|resource)-policy|frame-ancestors|set-cookie'
```

- **Middleware unit tests:** requests with `Sec-Fetch-Site: cross-site` and `Sec-Fetch-Mode: no-cors` to protected paths return 403; same-origin and top-level navigation requests pass.
- **Browser integration test:** from a separate test origin, embed a protected resource and assert it is blocked (CORP/Fetch Metadata) and framing fails.
- **Review:** compare against the XS-Leaks Wiki defense checklist for each sensitive endpoint.

## 8. Detection and monitoring

**Log sources:** application or reverse-proxy logs including `Sec-Fetch-*` headers, middleware block logs, CSP and COOP reports.

**Key signals:**
- Bursts of cross-site `no-cors` requests to search or existence endpoints from many users referred by the same external site.
- High-rate repeated variations of a search parameter from a single session (XS-Search pattern).

```spl
index=web sourcetype=nginx_access sec_fetch_site="cross-site" sec_fetch_mode="no-cors"
  uri_path IN ("/search*", "/api/users/exists*")
| stats count dc(user_id) AS users BY http_referer
| where users > 20
```

Field names above assume you log `Sec-Fetch-*` headers as custom fields; adjust to your schema.

**Expected false positives:** legitimate partner widgets, browser prefetching, and link-preview services.

## 9. Incident response playbook

1. **Triage:** confirm the leaking endpoint and the observable signal; identify the referring attacker site from logs.
2. **Contain:** enable the Fetch Metadata policy or a targeted block for the endpoint; block the referring domain if appropriate.
3. **Scope:** estimate affected users from cross-site request logs and what state could have been inferred.
4. **Eradicate:** ship header, cookie and endpoint fixes and add regression tests.
5. **Recover:** notify affected users if sensitive state (for example health or membership data) was exposed, per privacy obligations.
6. **Lessons learned:** add isolation headers to service templates and a design review question on cross-site observability.

## 10. Implementation checklist

- [ ] Session cookies use `SameSite=Lax` or `Strict`, plus `Secure` and `HttpOnly`
- [ ] Fetch Metadata resource isolation policy enforced with explicit allowlist
- [ ] COOP `same-origin` on authenticated pages
- [ ] CORP `same-origin` on authenticated resources
- [ ] Framing blocked with `frame-ancestors` and `X-Frame-Options`
- [ ] State-dependent search moved to POST with CSRF tokens
- [ ] Uniform responses for private existence checks
- [ ] Unit tests for middleware decisions
- [ ] Logging of `Sec-Fetch-*` headers and alerting on cross-site bursts

## 11. References

- XS-Leaks Wiki (xsleaks.dev) — attacks and defense mechanisms
- OWASP XS Leaks Cheat Sheet
- W3C Fetch Metadata Request Headers specification
- web.dev guidance: Protect your resources from web attacks with Fetch Metadata
- WHATWG Fetch Standard — Cross-Origin-Resource-Policy; HTML Standard — Cross-Origin-Opener-Policy
- MITRE CWE-203: Observable Discrepancy
