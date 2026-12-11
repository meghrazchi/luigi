# Clickjacking

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Reflected XSS](../08-web-application/03-reflected-xss.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** CWE-1021 (Improper Restriction of Rendered UI Layers or Frames) / CAPEC-103 (Clickjacking)

## 1. Summary

Clickjacking frames the target site invisibly over attacker-controlled UI, so the victim's clicks land on hidden buttons on the real site using their real session. It can enable settings, grant permissions or confirm payments the user never intended. The control that matters most: send `Content-Security-Policy: frame-ancestors 'none'` (or an explicit allowlist) on every HTML response, with `X-Frame-Options` as a fallback for older browsers.

## 2. How the attack works

The target site is framed invisibly over attacker-controlled UI, so the victim's clicks actually hit hidden buttons on the real site.

Transparent iframes positioned under decoy content trick users into performing actions (enabling a setting, confirming a payment) they never intended, with their real session. Because the request originates from the genuine site inside the frame, it carries the user's cookies and passes same-origin checks, so CSRF tokens do not help — the user is genuinely clicking the real button.

Variants include multi-step "likejacking"-style sequences, cursor-jacking (a fake cursor offset from the real one), and drag-and-drop tricks that move data between frames. All depend on one thing: the browser allowing the sensitive page to be framed by an untrusted origin.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker builds decoy page and lures victim"] --> A2["Decoy page loads target site in transparent iframe"]
    A2 --> A3["Framed site sends authenticated session cookies"]
    A3 --> A4["Victim clicks decoy, click hits hidden real button"]
    A4 --> A5["Unintended sensitive action with real session"]
    C1["CSP frame-ancestors none or allowlist"] -.blocks.-> A2
    C2["X-Frame-Options DENY for older browsers"] -.blocks.-> A2
    C3["SameSite cookies"] -.blocks.-> A3
    C4["JavaScript frame-busting as defense in depth"] -.blocks.-> A4
    C5["Re-auth or typed confirmation for sensitive actions"] -.blocks.-> A5
    D1["Detect: CSP frame-ancestors violation reports"] -.monitors.-> A2
```

## 4. Threat model

- **Preconditions:** the target page can be framed cross-origin (no `frame-ancestors` or `X-Frame-Options`); the user has an active session whose cookies are sent in a framed third-party context; the sensitive action completes in one or few clicks.
- **Assets at risk / impact:** account settings (email change, 2FA disable, sharing settings), payments and transfers, OAuth consent grants, social actions (follow, like, post), browser permission prompts (camera, microphone) granted by the framed origin.
- **Affected environments:** any browser-rendered web application, admin consoles, OAuth consent pages, payment confirmation pages, embedded widgets.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| HTTP headers | `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` / partner origins) | Prevent | P1 |
| HTTP headers | `X-Frame-Options: DENY` (or `SAMEORIGIN`) for older browsers | Prevent | P1 |
| Cookies | `SameSite=Lax` or `Strict` session cookies | Prevent | P2 |
| App UX | Re-auth, typed confirmation or second step for sensitive actions | Prevent | P2 |
| Client | JavaScript frame-busting check for legacy clients | Prevent | P3 |
| CI | Automated header check on sensitive pages | Prevent | P1 |
| Monitoring | CSP violation reports for `frame-ancestors` | Detect | P2 |
| Operations | Playbook for confirmed framing abuse | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Crawl the application and record response headers for all HTML pages; list pages lacking `frame-ancestors` or `X-Frame-Options`.
- Identify legitimate framing needs (partner portals, embedded widgets, same-origin iframes) and their exact origins.
- Rank pages by sensitivity: account settings, payment confirmation, OAuth consent, admin actions.
- Check session cookie `SameSite` attributes.

### Phase 2 — Implement

1. Send `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` / explicit partner origins) on all HTML responses; add `X-Frame-Options: DENY` (or `SAMEORIGIN`) for older browsers. Set it centrally. nginx with `add_header ... always;`:

```nginx
add_header Content-Security-Policy "frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
```

2. Apache with `Header always set`:

```apache
Header always set Content-Security-Policy "frame-ancestors 'none'"
Header always set X-Frame-Options "DENY"
```

3. Express with Helmet (`helmet.frameguard`, CSP):

```javascript
const helmet = require("helmet");
app.use(helmet.frameguard({ action: "deny" }));
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    frameAncestors: ["'none'"],
  },
}));
```

4. Spring Security `headers().frameOptions().deny()` (lambda DSL shown for current versions):

```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.headers(h -> h
        .frameOptions(f -> f.deny())
        .contentSecurityPolicy(csp -> csp.policyDirectives("frame-ancestors 'none'")));
    return http.build();
}
```

5. Where partners must frame specific pages, set `frame-ancestors` to the exact partner origins on only those routes; note `X-Frame-Options` cannot express multiple origins, so rely on CSP there.
6. Keep a JavaScript frame-busting check only as defense in depth for legacy clients.
7. Require re-auth, typed confirmation, or a second step for sensitive actions, and set `SameSite` cookies so framed cross-site contexts don't carry the session.

```text
Set-Cookie: session=<opaque>; Path=/; Secure; HttpOnly; SameSite=Lax
```

8. Add a `report-to` / `report-uri` endpoint to the CSP so `frame-ancestors` violations are collected.

### Phase 3 — Roll out

- **Pilot:** deploy `Content-Security-Policy-Report-Only: frame-ancestors 'none'` to identify legitimate framers without breaking them.
- **Broad:** enforce `frame-ancestors 'none'` globally, with per-route exceptions for documented partner origins.
- **Enforce:** add the CI header check as a blocking gate; centralize header config at the edge or shared middleware.
- **Compatibility risks:** breaks legitimate embeds (partner portals, internal dashboards, some SSO flows using hidden iframes). **Rollback:** switch the affected route to `'self'` or add the partner origin rather than removing the header globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Header inventory and framing needs | AppSec engineer | S |
| Central header config at edge/middleware | Platform / SRE | S |
| Per-route partner exceptions | Application developers | S |
| Re-auth / confirmation for sensitive actions | Product + application developers | M |
| SameSite cookie rollout | Application developers | S |
| CSP reporting pipeline and alerts | Detection engineering | M |

## 7. Verification and testing

- `curl -sI https://app.example.com/ | grep -iE 'frame-ancestors|x-frame-options'` on sensitive pages, plus an automated header check (e.g., securityheaders-style test) in CI.

```bash
#!/usr/bin/env bash
set -euo pipefail
for path in / /account/settings /billing/confirm /oauth/authorize; do
  hdrs=$(curl -sI "https://staging.example.com${path}")
  echo "$hdrs" | grep -qi "frame-ancestors" || { echo "missing CSP on $path"; exit 1; }
  echo "$hdrs" | grep -qi "x-frame-options" || { echo "missing XFO on $path"; exit 1; }
done
echo "framing headers present"
```

- Integration test: a local test page on a different origin attempts to frame a sensitive page; assert the browser (headless) refuses to render it.
- Verify headers are present on error pages and redirects too (the `always` flag in nginx/Apache).
- Confirm session cookies carry `SameSite` in browser dev tools or a cookie test.

## 8. Detection and monitoring

**Log sources:** CSP violation reports (`report-to` / `report-uri` endpoint), web access logs (Referer on sensitive actions), application audit logs for sensitive changes.

**Key signals:** CSP violation reports for the `frame-ancestors` directive from unknown framing origins; sensitive actions with a cross-site Referer.

```spl
index=csp_reports effective_directive="frame-ancestors"
| rex field=blocked_uri "^(?<framer_origin>https?://[^/]+)"
| search NOT framer_origin IN ("https://app.example.com", "https://partner.example.net")
| stats count dc(document_uri) as pages values(document_uri) as targets by framer_origin
| where count > 3
```

**Expected false positives:** browser extensions, translation and archive services, search-engine preview tools, and internal tools that frame pages.

## 9. Incident response playbook

1. **Triage:** identify the framing origin and targeted pages from CSP reports; check audit logs for sensitive actions performed in the same window from affected users.
2. **Contain:** ensure `frame-ancestors 'none'` is enforced on the targeted pages; request takedown of the framing site.
3. **Eradicate:** close any header gaps (error pages, legacy routes, CDN-served pages missing headers); add confirmation steps to the abused action.
4. **Recover:** revert unintended setting changes, refund or reverse unauthorized actions, and notify affected users.
5. **Lessons learned:** add the abused page to the CI header check list and review other one-click sensitive actions.

## 10. Implementation checklist

- [ ] Inventory framing headers on all HTML pages
- [ ] Document legitimate framing origins
- [ ] Set `Content-Security-Policy: frame-ancestors 'none'` (or allowlist) centrally
- [ ] Set `X-Frame-Options: DENY` or `SAMEORIGIN` for older browsers
- [ ] Use `always` so headers apply to error responses
- [ ] Add per-route partner exceptions via CSP only
- [ ] Set `SameSite` on session cookies
- [ ] Add re-auth or typed confirmation for sensitive actions
- [ ] Keep JavaScript frame-busting only as defense in depth
- [ ] Add CI header check for sensitive pages
- [ ] Collect CSP violation reports and alert on unknown framers
- [ ] Document IR playbook for framing abuse

## 11. References

- OWASP Clickjacking Defense Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Clickjacking
- MITRE CWE-1021 and CAPEC-103
- W3C Content Security Policy Level 3 — `frame-ancestors` directive
- IETF RFC 7034 — HTTP Header Field X-Frame-Options
- Helmet documentation — `frameguard` and `contentSecurityPolicy`
- Spring Security reference — Security HTTP Response Headers
