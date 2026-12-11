# Remember-me and persistent token weaknesses

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Session cookie theft by infostealers](../24-browser-client-side/07-session-cookie-theft-by-infostealers.md)
> **Standards:** CWE-613 / CWE-539 / MITRE ATT&CK T1539, T1550.004 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

"Remember me" and other persistent login tokens let a user skip the password for days or months, so the token itself becomes a long-lived credential. When it is predictable, derived from user data, stored in plaintext on the server, never rotated, or not revoked on logout and password change, anyone who obtains it gets durable account access. The control that matters most is a random, server-side, hashed, single-use token (selector plus validator) that rotates on every use and is revoked by every security event, with re-authentication required for sensitive actions.

## 2. How the attack works

A persistent login feature issues a cookie (or mobile refresh token) that survives browser restarts. On a later visit the server accepts that cookie instead of a password and creates a fresh session. Because it outlives the session, its weaknesses have a long window.

In depth:
- **Derivable tokens.** Some designs build the cookie from the username, an expiry and a hash of the password or a static key. If the key leaks, or the construction is weak, tokens can be forged offline without ever touching the server.
- **Plaintext server storage.** If the token table stores raw tokens, a database read (for example through SQL injection or a backup leak) yields working login cookies for every remembered user.
- **No rotation, no theft detection.** A token that is reused unchanged for months lets a stolen copy and the legitimate copy coexist silently. Rotating designs (the "series and token" pattern) can detect that two parties hold the same series.
- **Not revoked.** Tokens that survive logout, "log out of all devices", password change, MFA reset or account disablement turn a remediated incident back into a live compromise.
- **Weak cookie attributes.** Missing `Secure`, `HttpOnly` or `SameSite`, overly broad `Domain`, or a very long `Max-Age` widen the theft surface (XSS, network interception, sibling subdomains).
- **Full privilege on resume.** If a remembered login is treated exactly like a fresh password login, a stolen cookie can change the email, password or MFA settings and lock the real owner out.

Infostealer malware that harvests browser cookie stores makes these tokens a prime target, because a remembered-login cookie is often worth more than the short session cookie beside it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Persistent token issued at login"] --> B["Token stolen or forged"]
    B --> C["Token replayed from attacker browser"]
    C --> D["Server creates new authenticated session"]
    D --> E["Sensitive changes and account takeover"]
    R["CSPRNG selector and validator, hashed at rest"] -.blocks.-> B
    K["Secure HttpOnly SameSite __Host- cookie"] -.blocks.-> B
    T["Rotate on use with series theft detection"] -.blocks.-> C
    V["Revoke on logout, password and MFA change"] -.blocks.-> C
    S["Step-up re-auth for sensitive actions"] -.blocks.-> E
    C --> D1["Alert on series reuse and new device or ASN"]
    E --> D2["Alert on credential change after remembered login"]
```

## 4. Threat model

- **Preconditions:** the application offers persistent login; the token is guessable, derivable, stored in plaintext, not rotated, or not revoked; the attacker can read the cookie (XSS, malware, shared device, leaked database or backup) or forge it.
- **Assets at risk / impact:** user accounts for the token lifetime, personal data and stored payment methods, ability to change credentials and lock out the owner, administrative consoles if admins use remember-me.
- **Affected environments:** web apps with custom remember-me code, framework features (Spring Security remember-me, ASP.NET Core persistent cookies, Django `SESSION_EXPIRE_AT_BROWSER_CLOSE=False` with long `SESSION_COOKIE_AGE`), mobile apps with long-lived refresh tokens, SaaS "keep me signed in" options.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Token design | 128+ bit CSPRNG selector and validator, validator stored as hash | Prevent | P1 |
| Token design | Rotate validator on every use, single active value per series | Prevent/Detect | P1 |
| Lifecycle | Revoke on logout, logout-all, password/MFA change, disable | Prevent | P1 |
| Lifecycle | Absolute lifetime cap (for example 30 days), no silent extension beyond it | Prevent | P1 |
| Cookie | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, path `/` | Prevent | P1 |
| Authorization | Step-up re-authentication for email, password, MFA, payout changes | Prevent | P1 |
| Policy | Disable remember-me for admin and privileged roles | Prevent | P2 |
| User control | Device list with per-device revoke and new-device notification | Detect/Respond | P2 |
| Monitoring | Series-reuse theft events and geo/ASN anomalies | Detect | P2 |
| Response | Bulk revocation runbook per user and globally | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every feature that keeps users logged in beyond a session: remember-me cookies, "trust this device" flags that skip MFA, mobile refresh tokens, magic-link sessions.
- Inspect how each token is built: random or derived from user data; length; whether the server stores it raw, hashed or not at all.
- Check revocation paths: logout, password change, password reset, MFA reset, admin disable, "sign out everywhere".
- Review cookie attributes in browser dev tools or with an authorized proxy against staging: `Secure`, `HttpOnly`, `SameSite`, `Domain`, `Max-Age`.
- List which sensitive actions are permitted on a remembered session without re-authentication.

### Phase 2 — Implement

1. **Split token, hashed at rest.** Issue `selector:validator`; look up by selector, compare the hash of the validator in constant time.

```python
import secrets, hashlib, hmac, datetime as dt

def issue_remember_token(db, user_id):
    selector = secrets.token_urlsafe(12)
    validator = secrets.token_urlsafe(32)
    db.insert("remember_tokens", selector=selector, user_id=user_id,
              validator_hash=hashlib.sha256(validator.encode()).hexdigest(),
              expires_at=dt.datetime.utcnow() + dt.timedelta(days=30))
    return f"{selector}:{validator}"

def consume_remember_token(db, cookie_value):
    selector, _, validator = cookie_value.partition(":")
    row = db.get("remember_tokens", selector=selector)
    if not row or row.expires_at < dt.datetime.utcnow():
        return None
    digest = hashlib.sha256(validator.encode()).hexdigest()
    if not hmac.compare_digest(digest, row.validator_hash):
        db.delete_where("remember_tokens", user_id=row.user_id)  # theft signal
        return None
    db.delete("remember_tokens", selector=selector)   # single use
    return row.user_id   # caller issues a new token and a fresh session
```

2. **Storage schema** with an index on selector and per-user revocation.

```sql
CREATE TABLE remember_tokens (
  selector       VARCHAR(32) PRIMARY KEY,
  user_id        BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  validator_hash CHAR(64) NOT NULL,
  created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at     TIMESTAMP NOT NULL,
  user_agent     VARCHAR(256)
);
CREATE INDEX ix_remember_user ON remember_tokens(user_id);
```

3. **Framework option (Spring Security).** Prefer the persistent token repository over the hash-based variant so tokens are random and revocable server-side.

```java
http.rememberMe(rm -> rm
    .tokenRepository(persistentTokenRepository)   // JdbcTokenRepositoryImpl
    .tokenValiditySeconds(30 * 24 * 3600)
    .useSecureCookie(true)
    .rememberMeCookieName("__Host-remember"));
```

4. **Cookie attributes.** Set `Set-Cookie: __Host-remember=<value>; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=2592000`. The `__Host-` prefix forbids a `Domain` attribute, so sibling subdomains cannot set or read it.
5. **Revoke on security events.** Delete all rows for the user on logout-all, password change or reset, MFA change, account disable and suspected compromise; also clear any "trusted device" MFA bypass.
6. **Mark the session as remembered.** Store an `auth_method=remember` flag and an `auth_time`; require password or MFA re-entry before changing email, password, MFA factors, payout details or API keys.
7. **Privileged roles.** Do not offer remember-me to admin roles; for mobile refresh tokens apply rotation with reuse detection and bind them to the device where the platform supports it.

### Phase 3 — Roll out

- **Pilot:** ship the new token format for new logins behind a flag; keep validating old tokens for one release while logging their use.
- **Broad:** after the transition window, invalidate all legacy tokens (users log in once more); enable step-up prompts.
- **Enforce:** remove the legacy validation path; add the cookie attribute and lifetime checks to CI.
- **Compatibility risks:** forced re-login causes support volume; parallel requests from one browser can race on rotation, so allow a short grace window for the immediately previous validator. **Rollback:** feature flag returns to the previous issuance path without re-enabling legacy forged-token acceptance.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Token redesign and storage migration | Application developers | M |
| Revocation hooks on security events | Application developers | S |
| Step-up re-authentication | Identity / application team | M |
| Cookie attribute and lifetime policy | AppSec | S |
| Detection rules for series reuse | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** a consumed token cannot be used twice; a wrong validator deletes all the user's tokens; expired tokens are rejected; tokens disappear after password change and logout-all.
- **Storage check:** query the token table and confirm only hashes are stored and no row exceeds the maximum lifetime.

```sql
SELECT COUNT(*) AS too_long FROM remember_tokens
WHERE expires_at > created_at + INTERVAL '30 days';   -- expect 0
```

- **Cookie check:** automated test asserts the `Set-Cookie` header contains `Secure`, `HttpOnly`, `SameSite` and the `__Host-` prefix.
- **Step-up test:** an integration test resumes via remember-me and asserts that a password or email change returns a re-authentication challenge.
- **Authorized review:** include persistent-login handling in the in-scope penetration test scope.

## 8. Detection and monitoring

**Log sources:** application authentication logs (remember-me login, theft-detection events, token issuance and revocation), WAF or reverse-proxy logs, identity provider sign-in logs.

**Key signals:**
- Theft-detection events (selector found, validator mismatch).
- Same selector or series used from two distant locations or ASNs within a short window.
- Credential or MFA changes shortly after a remembered login from a new device.

```kql
// AppAuthEvents is a placeholder table name for application auth logs
AppAuthEvents
| where EventType == "remember_me_login"
| summarize IPs = dcount(ClientIP), ASNs = dcount(ClientASN),
            First = min(TimeGenerated), Last = max(TimeGenerated) by UserId, Selector
| where ASNs > 1 and Last - First < 1h
```

**Expected false positives:** mobile users switching between Wi-Fi and cellular, VPN toggling, concurrent tabs racing on rotation.

## 9. Incident response playbook

1. **Triage:** confirm the theft-detection or anomaly event, identify the user, devices and source IPs, and check for credential or MFA changes.
2. **Contain:** revoke all persistent tokens and active sessions for the user; if a token-store leak or key compromise is suspected, revoke globally.
3. **Eradicate:** reset the password and re-enroll MFA if changes were made; remove attacker-added devices, API keys or forwarding rules; fix the root cause (XSS, weak token design, leaked signing key).
4. **Recover:** restore account settings, notify the user, and monitor the account for re-entry.
5. **Lessons learned:** shorten lifetimes if needed, extend step-up coverage, and add the infection vector (for example an infostealer on an endpoint) to endpoint controls.

## 10. Implementation checklist

- [ ] Remember-me tokens are CSPRNG selector plus validator, not derived from user data
- [ ] Only validator hashes stored server-side
- [ ] Token rotated on every use, reuse triggers revocation of the series
- [ ] Absolute lifetime cap enforced server-side
- [ ] Revocation on logout-all, password change, reset, MFA change and disable
- [ ] Cookie uses `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`
- [ ] Step-up re-authentication on sensitive account changes
- [ ] Remember-me disabled for privileged roles
- [ ] Device list with per-device revoke and new-device notifications
- [ ] Alerts on theft-detection events and multi-ASN reuse
- [ ] Global token revocation runbook tested

## 11. References

- OWASP Session Management Cheat Sheet
- OWASP Authentication Cheat Sheet
- OWASP Application Security Verification Standard (ASVS) — Session Management chapter
- NIST SP 800-63B — Reauthentication and session management guidance
- Spring Security reference — Remember-Me Authentication
- RFC 6265 and the cookie prefixes specification (`__Host-`, `__Secure-`)
- MITRE CWE-613: Insufficient Session Expiration
