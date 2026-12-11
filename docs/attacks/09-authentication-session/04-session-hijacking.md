# Session hijacking

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Session fixation](../09-authentication-session/05-session-fixation.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Reflected XSS](../08-web-application/03-reflected-xss.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [SSL stripping](../10-network/11-ssl-stripping.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md)
> **Standards:** CWE-614 / CWE-1004 / CWE-613 / MITRE ATT&CK T1539, T1550.004 / CAPEC-593 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Session hijacking is theft and replay of a valid session token (cookie or bearer token), letting an attacker act as the user without knowing the password or passing MFA. Tokens are stolen via XSS, network sniffing, malware/infostealers, or leaks in URLs and logs. The most important control is hardened, server-side, revocable sessions — `__Host-` cookies with Secure/HttpOnly/SameSite over TLS everywhere — plus short lifetimes and sender-constrained tokens where available.

## 2. How the attack works

The attacker steals a valid session token — via XSS, network sniffing, or malware — and reuses it to impersonate the user without the password. A captured session cookie or bearer token is replayed to act as the user until it expires or is revoked.

Tokens placed in URLs, written to logs, leaked in the `Referer` header, or sent over non-HTTPS traffic are especially exposed. Because the session is established after MFA, hijacking also defeats MFA; infostealer malware and adversary-in-the-middle phishing proxies have made post-authentication cookie theft a leading account-takeover path.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    U1["User authenticates and receives session token"] --> S1["Token exposed via XSS, sniffing, malware or URL leak"]
    S1 --> S2["Attacker captures token"]
    S2 --> S3["Attacker replays token from own device"]
    S3 --> S4["Server accepts session and attacker acts as user"]
    C1["HttpOnly cookie and strict CSP"] -.blocks.-> S1
    C2["TLS everywhere and HSTS"] -.blocks.-> S2
    C3["Never put tokens in URLs or logs"] -.blocks.-> S1
    C4["DPoP, mTLS or Token Protection binding"] -.blocks.-> S3
    C5["Short idle and absolute timeouts, server-side revocation"] -.blocks.-> S4
    D1["Detect: same session from new IP, ASN or User-Agent"] -.monitors.-> S3
```

## 4. Threat model

- **Preconditions:** A token is obtainable (script access to cookie, plaintext transport, URL/log leak, or endpoint compromise) and the server accepts it from any client until expiry.
- **Assets at risk / impact:** Full account access for the session lifetime, including actions behind MFA; data theft, fraud, privilege abuse if admin sessions are taken.
- **Affected environments:** Web apps, SPAs and APIs using bearer tokens, SaaS and IdP sessions (Microsoft 365, Google Workspace, Okta), mobile apps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | `__Host-` cookie with Secure, HttpOnly, SameSite=Lax/Strict | Prevent | P1 |
| Transport | TLS everywhere with HSTS | Prevent | P1 |
| Application | Server-side sessions with idle (15–30 min) and absolute (8–12 h) timeouts | Prevent | P1 |
| Application | Rotate ID on login and privilege change, revoke all on password reset | Prevent | P1 |
| Application | No tokens in URLs/logs, `Referrer-Policy: strict-origin-when-cross-origin` | Prevent | P2 |
| Application | Strict CSP and output encoding to reduce XSS | Prevent | P2 |
| Identity | Sender-constrained tokens: DPoP (RFC 9449), mTLS (RFC 8705), Entra Token Protection | Prevent | P2 |
| Monitoring | Session reuse from different IP/ASN/User-Agent, use after logout | Detect | P1 |
| Process | Session revocation endpoint and runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Capture `Set-Cookie` headers for every app and check flags, prefix, Path and Domain.
- Search code and logs for tokens in query strings (`?sid=`, `?token=`, `access_token=`).
- Confirm session storage model (server-side vs stateless) and whether revocation is possible.
- Review session lifetimes in apps and IdP (Entra sign-in frequency, Okta session policy).

### Phase 2 — Implement

1. **Cookie hardening.** Issue session cookies as `Set-Cookie: __Host-sid=…; Path=/; Secure; HttpOnly; SameSite=Lax` (the `__Host-` prefix blocks subdomain overwrite); serve HSTS and never put session tokens in URLs, logs, or `Referer`.

```javascript
app.use(session({
  name: '__Host-sid',
  secret: process.env.SESSION_SECRET,
  store: redisStore,                        // server-side, revocable
  resave: false, saveUninitialized: false, rolling: true,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax', path: '/', maxAge: 30 * 60 * 1000 },
}));
```

2. **Headers.** Add HSTS and Referrer-Policy at the edge.

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'none'" always;
```

3. **Server-side lifecycle.** Keep sessions in Redis/DB; enforce idle and absolute timeouts; rotate the ID on login and privilege change; revoke all sessions on password reset.

```python
# Django settings
SESSION_COOKIE_NAME = "__Host-sessionid"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 8 * 3600            # absolute cap
SESSION_ENGINE = "django.contrib.sessions.backends.cache"
# On password change: update_session_auth_hash for current session;
# delete other Session rows for the user to revoke them.
```

4. **Sender-constrained tokens.** For APIs, use DPoP (RFC 9449) or mTLS-bound tokens (RFC 8705); in Entra ID enable Conditional Access session control "Require token protection for sign-in sessions" for supported apps and platforms.
5. **XSS reduction.** Strict CSP and context-aware output encoding (see the XSS documents).
6. **Log hygiene.** Redact `Cookie`, `Authorization`, and token query parameters in reverse-proxy and APM logs.

### Phase 3 — Roll out

- **Pilot:** Deploy cookie flag changes and timeouts to one app; watch for broken cross-site flows (SameSite) and logout complaints.
- **Broad:** Apply via shared middleware/framework config; publish HSTS with a short max-age first, then increase.
- **Enforce:** Add a CI header check; enable Token Protection in report-only, then on.
- **Compatibility risks:** SameSite=Strict breaking inbound links and SSO POST callbacks (use Lax); `__Host-` requires `Path=/` and no Domain; HSTS `includeSubDomains` affecting HTTP-only subdomains.
- **Rollback:** Feature-flag the cookie name change (users re-login once); lower HSTS max-age only before preload.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Cookie and header hardening | Application engineering | S |
| Server-side sessions and revocation | Application engineering | M |
| Token binding (DPoP / Token Protection) | Identity + API team | L |
| Log redaction | Platform / observability | S |
| Session anomaly detection | SOC | M |

## 7. Verification and testing

- Inspect `curl -sI https://app.example/login` (or browser devtools) for the cookie flags and `__Host-` prefix.
- Let an authorized OWASP ZAP passive scan flag any cookie missing Secure/HttpOnly/SameSite.
- Integration test: after logout or password reset, replaying the old cookie returns 401.
- Integration test: session expires after idle timeout and after absolute timeout even with activity.
- Grep sample access logs for token patterns to confirm redaction.

## 8. Detection and monitoring

**Log sources:** application session logs (session ID hash, IP, ASN, User-Agent), reverse-proxy logs, Entra ID sign-in and Identity Protection, EDR (infostealer detections).

**Key signals:** one session ID used from different IPs/ASNs or User-Agents within a short window; use after logout/revocation; Entra ID Identity Protection "Anomalous token" and "Token issuer anomaly" detections.

```spl
index=app sourcetype=session_events
| stats dc(src_asn) AS asns, dc(user_agent) AS uas, values(src_ip) AS ips BY session_hash, user
| where asns > 1 OR uas > 1
```

**Expected false positives:** mobile users moving between Wi-Fi and cellular, corporate VPN toggling, browser updates changing User-Agent mid-session.

## 9. Incident response playbook

1. **Triage:** Confirm reuse from an unexpected context; identify the user, session(s), and actions taken by the suspicious client.
2. **Contain:** Revoke all sessions and refresh tokens for the user (app store purge; `Revoke-MgUserSignInSession` for Entra).
3. **Eradicate:** Find the theft vector — XSS bug, infostealer on the endpoint (EDR scan, reimage), plaintext transport — and fix it; reset password if malware was present.
4. **Recover:** Reverse unauthorized changes, re-enroll MFA if registrations were altered, notify the user.
5. **Lessons learned:** Shorten lifetimes for sensitive apps, expand token binding, add the vector to regression tests.

## 10. Implementation checklist

- [ ] All session cookies use `__Host-`, Secure, HttpOnly, SameSite
- [ ] HSTS deployed on all session-bearing hosts
- [ ] No tokens in URLs; Referrer-Policy set
- [ ] Server-side session store with revocation
- [ ] Idle and absolute timeouts enforced
- [ ] Session ID rotated on login and privilege change
- [ ] All sessions revoked on password reset
- [ ] Strict CSP deployed
- [ ] Token logging redacted
- [ ] DPoP/mTLS or Entra Token Protection evaluated and enabled where supported
- [ ] CI check for cookie flags; ZAP passive scan
- [ ] Session-reuse anomaly alert in SIEM

## 11. References

- OWASP Session Management Cheat Sheet
- OWASP ASVS V3 Session Management
- RFC 6265 HTTP State Management Mechanism and the cookie prefixes draft (RFC 6265bis)
- RFC 9449 OAuth 2.0 Demonstrating Proof of Possession (DPoP)
- RFC 8705 OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
- Microsoft Learn: Token protection in Conditional Access
- MITRE ATT&CK T1539 Steal Web Session Cookie
