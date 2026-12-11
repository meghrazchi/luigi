# Session fixation

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Reflected XSS](../08-web-application/03-reflected-xss.md)
> **Standards:** CWE-384 / CAPEC-61 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Session fixation occurs when an application keeps the same session identifier across login, so an attacker who planted a known ID before authentication shares the victim's authenticated session. It needs no token theft — only that the app accepts an externally supplied ID and does not rotate it. The one control that matters most is regenerating the session ID (and destroying the old one) on every authentication and privilege change.

## 2. How the attack works

The attacker sets a known session ID before the victim logs in, then rides the now-authenticated session. If the app keeps the pre-login session identifier after authentication, an attacker who planted that ID (via a link carrying the ID, a cookie injected from a sibling subdomain, or a header/script injection) shares the authenticated session.

The attack depends on two weaknesses: the application accepting session IDs that it did not issue (or from non-cookie channels such as URL parameters), and the application not issuing a fresh ID at the moment of authentication.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker obtains or chooses a session ID"] --> A2["ID planted in victim browser via link or sibling-subdomain cookie"]
    A2 --> A3["Victim logs in carrying the planted ID"]
    A3 --> A4["App keeps the same ID after authentication"]
    A4 --> A5["Attacker reuses the known ID as the victim"]
    C1["Accept IDs only from __Host- cookies, never URLs"] -.blocks.-> A2
    C2["Strict mode rejects IDs the server never issued"] -.blocks.-> A3
    C3["Regenerate ID on login and destroy old record"] -.blocks.-> A4
    C4["Idle and absolute timeouts"] -.blocks.-> A5
    D1["Detect: session ID in query string"] -.monitors.-> A2
    D2["Detect: ID pre-issued to a different client than the one that logged in"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** The app accepts client-supplied or URL-borne session IDs, or a sibling subdomain can set cookies for the parent domain; the ID is not rotated at login.
- **Assets at risk / impact:** The victim's authenticated session and everything it permits; for admin users, full application compromise.
- **Affected environments:** Server-side session frameworks (PHP, Java servlet containers, ASP.NET, Express, legacy custom frameworks), especially those with URL-rewriting session support.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Regenerate session ID on login and privilege change | Prevent | P1 |
| Application | Destroy server-side record of the old ID | Prevent | P1 |
| Application | Accept IDs only from cookies, never URL parameters | Prevent | P1 |
| Application | Strict mode rejecting uninitialized IDs (PHP `session.use_strict_mode=1`) | Prevent | P1 |
| Application | `__Host-` cookie prefix to block sibling-subdomain planting | Prevent | P2 |
| Application | Idle and absolute timeouts | Prevent | P2 |
| Edge | WAF rule logging session IDs in query strings | Detect | P3 |
| Monitoring | Alert on session whose pre-login issue context differs from login context | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- For each app, record the session cookie before login, log in, and compare — any unchanged ID is a finding.
- Check configs for URL rewriting (`session.use_trans_sid`, servlet `tracking-mode` URL, `;jsessionid=` in links).
- Check whether session cookies are scoped with `Domain=` to a parent domain shared with less-trusted subdomains.

### Phase 2 — Implement

1. **Regenerate on authentication.** PHP `session_regenerate_id(true)`, Express `req.session.regenerate()`, Spring Security `sessionManagement().sessionFixation().changeSessionId()` (default), Django `login()` (cycles the key automatically), ASP.NET Core issues a new auth cookie on sign-in.

```javascript
app.post('/login', async (req, res, next) => {
  const user = await authenticate(req.body);
  if (!user) return res.status(401).send('Invalid username or password');
  req.session.regenerate(err => {             // new ID, old one destroyed in store
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.save(err2 => err2 ? next(err2) : res.redirect('/'));
  });
});
```

2. **Cookies only, strict mode.** PHP `session.use_strict_mode=1` rejects uninitialized IDs supplied by the client.

```ini
; php.ini
session.use_strict_mode = 1
session.use_only_cookies = 1
session.use_trans_sid = 0
session.cookie_secure = 1
session.cookie_httponly = 1
session.cookie_samesite = "Lax"
```

3. **Java servlet containers.** Disable URL tracking.

```xml
<!-- web.xml -->
<session-config>
  <tracking-mode>COOKIE</tracking-mode>
  <cookie-config><http-only>true</http-only><secure>true</secure></cookie-config>
</session-config>
```

4. **Cookie prefix.** Use the `__Host-` cookie prefix so a sibling subdomain cannot plant a session cookie.
5. **Lifecycle.** Destroy the server-side record of the old ID and apply idle/absolute timeouts; rotate again on privilege elevation (sudo mode, role switch).

### Phase 3 — Roll out

- **Pilot:** Deploy regeneration on one app; confirm SSO callbacks and "return to" URLs still work.
- **Broad:** Push via shared auth middleware; turn off URL session tracking everywhere.
- **Enforce:** Add the integration test to CI as a release gate.
- **Compatibility risks:** Losing pre-login state (cart, CSRF token) on regeneration — copy needed values into the new session; clients without cookies (old embedded browsers) will no longer work with URL sessions.
- **Rollback:** Revert middleware change; regeneration has no data migration.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Regenerate-on-login in each framework | Application engineering | S |
| Disable URL session tracking | Application / platform | S |
| `__Host-` cookie migration | Application engineering | S |
| CI fixation test | QA / AppSec | S |
| WAF query-string rule | Edge team | S |

## 7. Verification and testing

- Integration test records the session cookie before login, logs in, and asserts the cookie changed and the old ID is now rejected.
- Test that a request with a server-unknown session ID gets a fresh ID (strict mode), not adoption of the supplied value.
- Test that a URL-borne session parameter is ignored.
- Authorized DAST (ZAP/Burp) session-management checks against staging.

```python
def test_session_rotates_on_login(client):
    client.get("/login")
    before = client.cookies.get("__Host-sid")
    client.post("/login", data={"username": "test", "password": "fixture-pw"})
    after = client.cookies.get("__Host-sid")
    assert before != after
    client.cookies.set("__Host-sid", before)
    assert client.get("/account").status_code in (302, 401)
```

## 8. Detection and monitoring

**Log sources:** WAF/reverse-proxy logs, application session logs.

**Key signals:** requests carrying a session ID in a query string; authenticated sessions whose ID was originally issued to a different IP/User-Agent before login; many logins in strict mode presenting unknown IDs.

```yaml
title: Session identifier supplied in URL query string
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - 'PHPSESSID='
      - 'jsessionid='
      - 'sid='
  condition: selection
falsepositives:
  - Legacy clients or bookmarks from before URL tracking was disabled
level: medium
```

**Expected false positives:** legacy bookmarks, crawlers following old links.

## 9. Incident response playbook

1. **Triage:** Confirm whether any authenticated session was used from a context different from the one that logged in; identify affected users.
2. **Contain:** Invalidate all sessions for affected users (or globally rotate if the flaw was app-wide).
3. **Eradicate:** Deploy ID regeneration and strict mode; remove URL session support; fix any subdomain allowing cookie planting.
4. **Recover:** Review and reverse actions taken in hijacked sessions; notify users.
5. **Lessons learned:** Add the CI test to all apps sharing the framework; review subdomain trust.

## 10. Implementation checklist

- [ ] Session ID regenerated on login in every app
- [ ] Session ID regenerated on privilege change
- [ ] Old session record destroyed server-side
- [ ] URL session tracking disabled (`use_trans_sid=0`, servlet `COOKIE` mode)
- [ ] PHP `session.use_strict_mode=1` where applicable
- [ ] `__Host-` cookie prefix adopted
- [ ] Idle and absolute timeouts set
- [ ] CI integration test for rotation and old-ID rejection
- [ ] WAF rule logging session IDs in query strings
- [ ] Runbook for global session invalidation

## 11. References

- OWASP Session Management Cheat Sheet
- OWASP ASVS V3 Session Management
- OWASP Web Security Testing Guide — Testing for Session Fixation
- PHP manual: Session security and `session.use_strict_mode`
- Spring Security reference: Session fixation attack protection
- CWE-384 Session Fixation
