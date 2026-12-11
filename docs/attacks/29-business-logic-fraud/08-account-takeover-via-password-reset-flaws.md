# Account takeover via password reset flaws

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [SIM swap account takeover](../29-business-logic-fraud/02-sim-swap-account-takeover.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md)
> **Standards:** CWE-640 Weak Password Recovery Mechanism for Forgotten Password / CWE-620 Unverified Password Change / CWE-204 Observable Response Discrepancy / MITRE ATT&CK T1078 Valid Accounts / CAPEC-50 Password Recovery Exploitation

## 1. Summary

The password reset flow is an alternate login path: whoever controls it controls the account. Flaws such as predictable or long-lived tokens, tokens leaked in links or logs, reset links built from an attacker-influenced host, weak security questions, SMS-only recovery and resets that silently skip MFA let an attacker take over accounts without ever knowing the password. Because reset is used rarely and tested little, it is often weaker than the primary login. The control that matters most is a reset design that follows the OWASP Forgot Password Cheat Sheet: random, single-use, short-lived, hashed tokens sent only to a pre-registered channel, plus MFA still required after the reset.

## 2. How the attack works

A reset flow normally has four steps: request (user identifies the account), delivery (a token or code is sent to a registered channel), verification (the token is checked) and change (a new password is set). Each step can fail.

In depth:
- **Weak tokens.** Tokens derived from time, user ID or a non-cryptographic random generator can be predicted; short numeric codes without attempt limits can be guessed.
- **Token lifetime and reuse.** Tokens that never expire, survive a successful reset, or remain valid after a newer token is issued widen the window for misuse.
- **Token leakage.** Tokens in URLs leak through the `Referer` header to third-party scripts, analytics, proxy logs and browser history; tokens returned in API responses leak directly.
- **Host header poisoning.** If the reset link is built from the request `Host` header, the emailed link can point to an attacker domain, leaking the token when the victim clicks.
- **Channel substitution.** Flows that accept a new email or phone in the reset request, or send the token to an unverified secondary address, deliver the token to the attacker.
- **Weak recovery factors.** Knowledge-based questions (mother's maiden name, first pet) are researchable; SMS recovery is exposed to SIM swap and number recycling.
- **MFA and session gaps.** Resets that disable MFA or log the user straight in skip the second factor; existing sessions are not revoked, so an attacker already inside keeps access.
- **Enumeration.** Different responses for known and unknown accounts tell the attacker which accounts to target.
- **Support-assisted reset.** Help desk agents reset passwords or change recovery email after weak identity checks.

Why it matters: reset-flow bugs give full account takeover without credential theft, and many high-profile account compromises have involved recovery or support-reset abuse rather than password cracking.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker targets known account"] --> B["Requests password reset"]
    B --> C["Token obtained by guessing, leakage or poisoned link"]
    C --> D["New password set"]
    D --> E["MFA skipped or recovery details changed"]
    E --> F["Persistent account takeover"]
    U["Uniform responses and rate limits"] -.blocks.-> B
    T["CSPRNG token, hashed, single use, short TTL"] -.blocks.-> C
    H["Fixed base URL and Referrer-Policy no-referrer"] -.blocks.-> C
    M["MFA required after reset"] -.blocks.-> E
    N["Notify user and revoke sessions"] -.blocks.-> F
    B --> D1["Alerts on reset volume per IP and account"]
    E --> D2["Alerts on reset then recovery change"]
```

## 4. Threat model

- **Preconditions:** a self-service or support-assisted reset path; at least one of weak token generation, long token lifetime, leakage path, host-derived links, unverified delivery channel, weak recovery questions or no MFA after reset.
- **Assets at risk / impact:** full account takeover with access to personal data, stored payment methods, balances and messages; follow-on fraud (purchases, transfers, gift card draining); lockout of the real owner; for admin accounts, tenant-wide compromise.
- **Affected environments:** consumer and enterprise web apps, mobile apps, identity providers and SSO portals, custom authentication in frameworks (Django, Rails, Spring, Express), help desk and call-center processes.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Token | CSPRNG token of at least 128 bits, stored hashed | Prevent | P1 |
| Token | Single use, short expiry, invalidated by newer request or password change | Prevent | P1 |
| Delivery | Send only to pre-registered, verified channel | Prevent | P1 |
| Delivery | Build links from configured base URL, never request Host | Prevent | P1 |
| Leakage | `Referrer-Policy: no-referrer` and no third-party scripts on reset page | Prevent | P2 |
| Flow | Uniform response for known and unknown accounts | Prevent | P1 |
| Flow | Rate limits per account, IP and device on request and verify | Prevent | P1 |
| Flow | MFA still required after reset; no security questions as sole factor | Prevent | P1 |
| Session | Revoke sessions and tokens after reset; notify user | Prevent/Respond | P1 |
| Support | Strong identity verification for agent-assisted reset | Prevent | P2 |
| Monitoring | Reset anomaly and reset-then-change alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every reset path: web, mobile, API, SSO provider, help desk, IVR, admin console.
- Review token generation code, storage, lifetime, single-use enforcement and how the reset link is built.
- Check responses for enumeration (message text, status code, timing) and whether third-party scripts load on reset pages.
- Confirm whether the reset flow bypasses MFA or changes recovery details.

### Phase 2 — Implement

1. **Token generation and storage.** Use a CSPRNG, store only a hash, and bind the token to the user and an expiry.

```python
import secrets, hashlib
from datetime import datetime, timedelta, timezone

TOKEN_TTL = timedelta(minutes=20)

def issue_reset_token(db, user_id: int) -> str:
    token = secrets.token_urlsafe(32)                     # 256 bits
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    db.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
    db.execute(
        "INSERT INTO password_resets (user_id, token_hash, expires_at) "
        "VALUES (%s, %s, %s)",
        (user_id, token_hash, datetime.now(timezone.utc) + TOKEN_TTL),
    )
    return token   # sent only by email to the verified address
```

2. **Verification, single use and session revocation.**

```python
def consume_reset_token(db, token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = db.fetchone(
        "DELETE FROM password_resets WHERE token_hash = %s "
        "AND expires_at > now() RETURNING user_id",
        (token_hash,),
    )
    return row[0] if row else None   # caller sets password, then:

def after_password_reset(db, user_id: int, notifier):
    db.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
    db.execute("DELETE FROM remember_tokens WHERE user_id = %s", (user_id,))
    notifier.send_security_notice(user_id, event="password_reset")
```

Lookup by a hash of a high-entropy token avoids timing leaks; deleting on read enforces single use atomically.

3. **Framework settings.** In Django, use the built-in `PasswordResetView` with `PASSWORD_RESET_TIMEOUT` set short (value in seconds) and a fixed site domain; in Rails 7.1+, `generates_token_for` with `expires_in` creates tokens that are invalidated when the embedded password value changes.
4. **Fixed base URL.** Build links from configuration (`settings.PUBLIC_BASE_URL`), and validate allowed hosts (Django `ALLOWED_HOSTS`, reverse-proxy host allowlist).
5. **Leakage controls.** Serve reset pages with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, load no third-party analytics, and redact token parameters in access logs.
6. **Uniform responses and limits.** Always return "If an account exists, we sent instructions"; rate-limit requests per account, IP and device; limit verification attempts for short codes.
7. **Keep MFA.** After setting a new password, require the user's existing second factor before creating a session; MFA reset is a separate, stronger recovery process with a waiting period. Do not rely on security questions; NIST SP 800-63B does not permit knowledge-based prompts as an authenticator.
8. **Recovery-detail changes.** Require recent re-authentication and send a notice to the old email/phone when recovery details change.
9. **Help desk.** Require strong verification (for example in-app push approval or verified callback) for agent resets and log every agent-initiated change.

### Phase 3 — Roll out

- **Pilot:** release new token logic behind a flag to a share of users; monitor reset success and support tickets.
- **Broad:** migrate all reset paths, including mobile and SSO, to the shared service; invalidate all outstanding legacy tokens at cut-over.
- **Enforce:** disable legacy endpoints and security-question recovery; enforce MFA after reset.
- **Compatibility risks:** shorter expiry frustrates users with delayed email; session revocation logs out other devices; email link scanners may pre-fetch links (use a confirmation page with a POST to consume the token). **Rollback:** keep the old flow behind the flag for one release, but never re-enable outstanding legacy tokens.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Token service rewrite | Identity / application developers | M |
| Host allowlist and fixed base URL | Application developers / platform | S |
| Headers, log redaction, script removal | Web platform team | S |
| MFA after reset and recovery-change controls | Identity team | M |
| Help desk verification procedure | IT service management | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** tokens are 256-bit and unique; only hashes persist; expired, reused and superseded tokens are rejected; password change invalidates outstanding tokens.
- **Integration tests:** a reset request with a forged `Host` header still produces links on the configured domain; responses for existing and non-existing accounts are identical in body and status; sessions are revoked after reset.
- **MFA test:** after reset, sign-in still requires the second factor.
- **Header checks:** the reset page returns `Referrer-Policy: no-referrer` and `Cache-Control: no-store` and loads no third-party origins.
- **Authorized testing:** include the reset flow, all channels and help desk process in in-scope penetration tests, using the OWASP Web Security Testing Guide section on testing for weak password change or reset functionalities.

## 8. Detection and monitoring

**Log sources:** authentication service logs, reset request and completion events, email/SMS provider delivery logs, help desk ticketing, IdP audit logs.

**Key signals:**
- Many reset requests for different accounts from one IP or device (enumeration or spraying).
- Reset completed from a new device or country followed within minutes by email, phone or MFA changes.
- Repeated failed code verifications for one account.
- Agent-initiated resets for high-value accounts.

```spl
index=auth (event=password_reset_completed OR event=recovery_email_changed OR event=mfa_removed)
| transaction user_id maxspan=30m startswith="event=password_reset_completed"
| where eventcount > 1
| table _time user_id src_ip country event
```

`auth` and its event names are placeholders for your own authentication event index.

**Expected false positives:** users who genuinely lost access and then update their details, travellers, and support-assisted recoveries.

## 9. Incident response playbook

1. **Triage:** confirm unauthorized reset (owner report, new device and location, recovery changes); identify the flaw used.
2. **Contain:** lock the account, revoke sessions and tokens, invalidate all outstanding reset tokens globally if the token mechanism is suspect, and block abusive sources.
3. **Scope:** search for the same pattern across other accounts; review actions taken inside compromised accounts (purchases, transfers, data exports).
4. **Eradicate:** fix the reset flaw, restore original recovery email, phone and MFA from verified records.
5. **Recover:** return accounts to owners through strong verification, reverse fraudulent transactions, and notify affected users and regulators where required.
6. **Lessons learned:** add regression tests for the flaw, update help desk scripts, and review other alternate-authentication paths.

## 10. Implementation checklist

- [ ] All reset paths inventoried, including help desk and mobile
- [ ] Tokens from a CSPRNG, at least 128 bits, stored hashed
- [ ] Tokens single use, short expiry, invalidated by newer request
- [ ] Tokens delivered only to verified, pre-registered channels
- [ ] Reset links built from a configured base URL with host allowlist
- [ ] `Referrer-Policy: no-referrer`, `no-store`, no third-party scripts on reset pages
- [ ] Token parameters redacted from logs
- [ ] Uniform responses and rate limits on request and verification
- [ ] MFA still required after reset; no security questions
- [ ] Sessions and remember-me tokens revoked after reset
- [ ] User notified on reset and on recovery-detail changes
- [ ] Strong verification for agent-assisted resets
- [ ] Alerts on reset followed by recovery or MFA changes

## 11. References

- OWASP Forgot Password Cheat Sheet
- OWASP Authentication Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Weak Password Change or Reset Functionalities
- MITRE CWE-640: Weak Password Recovery Mechanism for Forgotten Password
- MITRE CWE-620: Unverified Password Change
- MITRE CAPEC-50: Password Recovery Exploitation
- NIST SP 800-63B — Digital Identity Guidelines, Authentication and Lifecycle Management
- Django documentation — Authentication views and `PASSWORD_RESET_TIMEOUT`
