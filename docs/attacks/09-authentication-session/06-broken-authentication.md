# Broken authentication

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Session fixation](../09-authentication-session/05-session-fixation.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Broken access control](../08-web-application/14-broken-access-control.md)
> **Standards:** CWE-287 / CWE-640 / CWE-204 / OWASP Top 10 2021 A07 Identification and Authentication Failures / OWASP API Security Top 10 2023 API2 Broken Authentication

## 1. Summary

Broken authentication covers flaws in login, password reset, "remember me" and account-recovery flows that let an attacker take over accounts without valid credentials. Typical causes are predictable or non-expiring reset tokens, user-enumerating responses, reset links built from attacker-controlled headers, and secrets leaked in responses. The most important control is to rely on a vetted authentication framework or IdP and test it against OWASP ASVS, rather than hand-rolling auth logic.

## 2. How the attack works

Weak login flows — guessable password resets, missing checks, exposed credentials, flawed "remember me" — let attackers take over accounts. Examples include:

- Predictable reset tokens (derived from time, user ID, or a weak RNG).
- Reset links that do not expire or can be reused.
- User-enumerable error messages or timing differences on login, reset and sign-up.
- Reset links built from the request `Host` header, so a poisoned header sends the victim's token to an attacker-controlled domain.
- Secrets, hashes, or tokens exposed in API responses.
- Sensitive changes (email, MFA, password) allowed without re-authentication.

Each turns the login and recovery surface into a soft target that bypasses the strength of the password itself.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Probe login, reset and sign-up responses"] --> A2["Identify valid accounts via response differences"]
    A2 --> A3["Abuse weak reset flow: predictable, reusable or misrouted token"]
    A3 --> A4["Set new password or change email or MFA"]
    A4 --> A5["Persistent account takeover"]
    C1["Identical responses and timing"] -.blocks.-> A2
    C2["128-bit CSPRNG token, hashed, single-use, 15-60 min expiry"] -.blocks.-> A3
    C3["Reset links built from configured base URL"] -.blocks.-> A3
    C4["Re-authentication for sensitive changes and MFA"] -.blocks.-> A4
    C5["Revoke all sessions after reset"] -.blocks.-> A5
    D1["Detect: reset spikes and failed token redemptions"] -.monitors.-> A3
    D2["Detect: reset then new-device login plus MFA or email change"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** Custom or misconfigured auth code; reset/recovery endpoints reachable without strong rate limits; inconsistent responses.
- **Assets at risk / impact:** Any user account including admins; mass takeover if a token generation or verification flaw is systemic.
- **Affected environments:** Custom web and mobile backends, APIs, legacy apps, self-built SSO; also misconfigured IdP recovery flows.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Vetted framework or IdP (OIDC) for authentication | Prevent | P1 |
| Application | Reset tokens ≥ 128 bits from CSPRNG, stored hashed, single-use, 15–60 min | Prevent | P1 |
| Application | Reset links from configured base URL, not `Host` header | Prevent | P1 |
| Application | Uniform responses and timing for existing vs non-existing users | Prevent | P2 |
| Application | Re-authentication for email/MFA/password changes | Prevent | P1 |
| Application | Never return secrets, hashes, or tokens in API responses | Prevent | P1 |
| Identity | MFA for all users | Prevent | P1 |
| Monitoring | Reset spikes, failed redemptions, reset-then-change sequences | Detect | P2 |
| Process | Revoke sessions and notify on reset/sensitive change | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Map all auth flows: login, logout, sign-up, reset, recovery, remember-me, email change, MFA enrollment, API key issuance.
- Map them against OWASP ASVS V2 (Authentication) and V3 (Session Management) requirements.
- Grep code for custom token generation (`random.`, `Math.random`, timestamps, `uniqid`) and for `request.host` / `Host` usage in email links.
- Review API responses for fields like `password`, `hash`, `token`, `otp`.

### Phase 2 — Implement

1. **Use a framework or IdP.** Spring Security, ASP.NET Core Identity, Django auth, or Keycloak/Entra ID/Okta via OIDC; delete bespoke auth code where possible.
2. **Reset tokens.** ≥ 128 bits from a CSPRNG (`secrets.token_urlsafe`, `crypto.randomBytes`), stored hashed, valid 15–60 min, single-use, invalidated on password change; revoke all sessions after a reset.

```python
import secrets, hashlib
from datetime import datetime, timedelta, timezone
token = secrets.token_urlsafe(32)                  # sent only in the email link
db.save_reset(user.id, hashlib.sha256(token.encode()).hexdigest(),
              expires=datetime.now(timezone.utc) + timedelta(minutes=30))
# on redeem: look up by hash; reject if missing, used, or expired; then mark used
```

3. **Redeem safely.**

```python
def redeem(token: str, new_password: str):
    h = hashlib.sha256(token.encode()).hexdigest()
    rec = db.get_reset_by_hash(h)
    if not rec or rec.used or rec.expires < datetime.now(timezone.utc):
        raise InvalidToken()
    db.mark_used(rec.id)                            # single-use, before password update
    set_password(rec.user_id, new_password)
    revoke_all_sessions(rec.user_id)
    notify_user(rec.user_id, "Your password was changed")
```

4. **Link construction and enumeration.** Build reset links from a configured base URL, never the request `Host` header; return identical responses and timing for "user exists"/"user does not exist" on login, reset, and sign-up (e.g. "If an account exists, we have sent an email").
5. **Response hygiene.** Never return secrets, hashes, or tokens in API responses; use explicit response DTOs/serializers with allowlisted fields.
6. **Step-up.** Require re-authentication (password or MFA) for email, MFA and password changes, and notify the old email address on email change.
7. **Remember-me.** Implement as a separate random, hashed, rotating token with limited lifetime, not as stored credentials.

### Phase 3 — Roll out

- **Pilot:** Ship new reset flow behind a feature flag; outstanding old tokens expire naturally.
- **Broad:** Migrate apps to the shared IdP/framework; enforce uniform responses.
- **Enforce:** ASVS test suite in CI as a release gate.
- **Compatibility risks:** Users with old reset emails (show friendly "link expired"), support tooling that relied on user-exists responses, UX friction of re-auth prompts.
- **Rollback:** Feature flag off; tokens are stateless to the schema change if stored in a new table.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| IdP/framework migration | Application architecture | L |
| Reset-flow rewrite | Application engineering | M |
| Uniform responses and step-up | Application engineering | M |
| ASVS test suite in CI | AppSec / QA | M |
| Detection rules | SOC | S |

## 7. Verification and testing

- Run ASVS-derived test cases in CI: token reuse, expiry, enumeration responses, `Host` header ignored for links.
- Authorized DAST scan (ZAP/Burp) against staging focused on auth flows.
- Unit test asserting tokens are ≥ 32 bytes of entropy and that only the hash is persisted.
- Contract tests asserting API responses never contain password/hash/token fields.

```python
def test_reset_token_single_use(client, mailbox):
    client.post("/reset", data={"email": "user@test.example"})
    link = mailbox.last_link()
    assert client.post(link, data={"password": "N3w-long-passphrase"}).status_code == 200
    assert client.post(link, data={"password": "another-passphrase"}).status_code == 400
```

## 8. Detection and monitoring

**Log sources:** application auth/audit logs (reset requested, token redeemed, token rejected with reason, email/MFA change), IdP audit logs, email delivery logs.

**Key signals:** spikes of password-reset requests per account or IP; failed reset-token redemptions; a reset followed by login plus MFA/email change from a new device or location.

```kusto
AppAuthEvents
| where TimeGenerated > ago(24h)
| where Event in ("reset_redeemed", "mfa_changed", "email_changed", "login_success")
| summarize Events = make_set(Event), Devices = dcount(DeviceId) by UserId, bin(TimeGenerated, 1h)
| where Events has "reset_redeemed" and (Events has "mfa_changed" or Events has "email_changed") and Devices > 1
```

**Expected false positives:** legitimate user who lost a phone and re-enrolled after reset; support-assisted recoveries.

## 9. Incident response playbook

1. **Triage:** Determine which flow was abused and how many accounts were affected (redemptions, unusual email changes).
2. **Contain:** Disable the vulnerable flow or put it behind extra verification; invalidate all outstanding reset tokens.
3. **Eradicate:** Fix the flaw (token generation, expiry, link construction, response leak); revoke sessions for affected accounts.
4. **Recover:** Restore original email/MFA for affected accounts via verified support process; notify users.
5. **Lessons learned:** Add regression tests, review similar flows across apps, consider IdP consolidation.

## 10. Implementation checklist

- [ ] Auth flows inventoried and mapped to ASVS V2/V3
- [ ] Vetted framework or IdP in use
- [ ] Reset tokens CSPRNG ≥ 128 bits, hashed, single-use, short expiry
- [ ] All sessions revoked after reset
- [ ] Reset links built from configured base URL
- [ ] Uniform responses and timing on login, reset, sign-up
- [ ] API responses free of secrets and hashes
- [ ] Re-authentication for sensitive account changes
- [ ] MFA enforced
- [ ] ASVS test cases in CI; authorized DAST on staging
- [ ] Alerts on reset spikes and reset-then-change sequences
- [ ] Runbook for flow compromise

## 11. References

- OWASP Application Security Verification Standard (ASVS) V2 and V3
- OWASP Authentication Cheat Sheet
- OWASP Forgot Password Cheat Sheet
- OWASP Session Management Cheat Sheet
- OWASP API Security Top 10 2023 — API2 Broken Authentication
- NIST SP 800-63B Digital Identity Guidelines
