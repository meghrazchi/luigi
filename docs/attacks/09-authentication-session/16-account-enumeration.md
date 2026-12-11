# Account enumeration

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md), [Account lockout DoS](../16-denial-of-service/11-account-lockout-dos.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md)
> **Standards:** CWE-203 Observable Discrepancy / CWE-204 Observable Response Discrepancy / CWE-208 Observable Timing Discrepancy / MITRE ATT&CK T1589 Gather Victim Identity Information / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Account enumeration happens when an application reveals whether a username, email address or phone number is registered. The leak can be a different error message, status code, redirect, response time or side effect. On its own it is rarely a breach, but it turns blind password spraying and credential stuffing into targeted attacks, and it feeds phishing and privacy harm. The control that matters most is uniform behaviour: every authentication-adjacent endpoint (login, reset, registration, MFA, lookup APIs) returns the same response, in the same time, whether or not the account exists. Rate limiting and bot detection back this up.

## 2. How the attack works

An attacker submits candidate identifiers to an endpoint and watches for any observable difference between "exists" and "does not exist".

In depth:
- **Message and status differences.** "Unknown user" vs "wrong password", HTTP 404 vs 401, or a redirect to an MFA page only for real accounts.
- **Password reset and registration.** "We sent you a reset link" shown only for known emails, or "this email is already registered" during sign-up.
- **Timing.** The app hashes the password only when the user exists, so a real account takes noticeably longer (a slow hash such as bcrypt or Argon2 makes the gap large). Lockout, MFA lookup and external directory calls create similar gaps.
- **API and federation leaks.** Lookup endpoints (`/users/check`, "is this handle available"), GraphQL errors, SSO discovery that tells you which domain or IdP a user belongs to, and autocomplete in people pickers.
- **Side channels.** Account lockout that only triggers for real accounts, CAPTCHA shown only after a valid username, or different cookies being set.

It matters because a validated user list removes most of the noise from spraying and stuffing, lets attackers aim phishing at real employees, and on consumer services can itself be a privacy breach (for example revealing that a person uses a sensitive service). Some disclosure, such as a public username on a social site, may be a deliberate product choice. That choice should be documented and rate limited, not accidental.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker collects candidate identifiers"] --> B["Automated requests to login, reset or signup"]
    B --> C["Response differs by account existence"]
    C --> D["Validated user list"]
    D --> E["Targeted spraying, stuffing and phishing"]
    R["Rate limits and bot management"] -.blocks.-> B
    U["Uniform messages and status codes"] -.blocks.-> C
    T["Constant work with dummy hash"] -.blocks.-> C
    O["Out-of-band email for signup and reset"] -.blocks.-> C
    M["Phishing-resistant MFA"] -.blocks.-> E
    B --> X1["Many distinct usernames per source alert"]
    E --> X2["Spray pattern on validated accounts alert"]
```

## 4. Threat model

- **Preconditions:** an unauthenticated endpoint processes identifiers; its response, timing or side effects differ by account existence; automation is not throttled.
- **Assets at risk / impact:** user directory confidentiality, user privacy, and a raised success rate for credential stuffing, password spraying, lockout DoS and phishing.
- **Affected environments:** custom web and mobile login flows, password reset and registration, public APIs and GraphQL, SSO home-realm discovery, managed identity services (for example Amazon Cognito user pools), and email or VPN portals.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Generic login failure message and identical status code | Prevent | P1 |
| Code | Reset and signup always show the same message; details sent by email | Prevent | P1 |
| Code | Equalize timing with a dummy password hash for unknown users | Prevent | P1 |
| Code | Remove or authenticate "does user exist" APIs | Prevent | P2 |
| Platform | Managed IdP settings that hide user existence (e.g. Cognito `PreventUserExistenceErrors`) | Prevent | P1 |
| Edge | Per-IP and per-identifier rate limits, bot management, CAPTCHA on anomaly | Prevent | P1 |
| Identity | MFA so a valid username alone is not enough | Prevent | P2 |
| Monitoring | Alerts on many distinct identifiers per source | Detect | P2 |
| SDLC | Test cases asserting identical responses for known and unknown users | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every endpoint that accepts an identifier without authentication: login, MFA step, password reset, registration, email change, invite acceptance, username availability, SSO discovery, mobile APIs.
- For each, compare the response body, status code, headers, cookies, redirects and median latency for a known test account and a non-existent one.
- Check managed identity service settings (Cognito app client, Auth0, Okta, Entra) for user-existence disclosure options.
- Review rate limiting and bot protection on these endpoints.
- Decide with product owners where disclosure is intentional (public profiles) and record it.

### Phase 2 — Implement

1. **One message for every login failure.** Use "Invalid username or password" with the same status code, body shape and headers, whether the user is unknown, the password is wrong, or the account is locked or disabled.
2. **Equalize work.** Always run the password hash comparison, against a precomputed dummy hash when the user does not exist.

```python
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher()
DUMMY_HASH = ph.hash("dummy-password-not-used")  # computed once at startup
GENERIC = {"error": "Invalid username or password"}

def login(username: str, password: str):
    user = users.find_by_username(username)
    stored = user.password_hash if user else DUMMY_HASH
    try:
        ph.verify(stored, password)
        ok = user is not None and user.is_active
    except VerifyMismatchError:
        ok = False
    if not ok:
        audit.log_failed_login(username)   # log internally, never echo
        return GENERIC, 401
    return start_session(user), 200
```

3. **Reset and registration.** Always respond with "If an account exists for that address, we have sent instructions." For sign-up, accept the form and send an email instead. A new address gets a verification link, and an existing one gets a "you already have an account, sign in or reset" message. Process mail sending asynchronously, so its timing does not leak either.

```javascript
// Express: identical response and timing regardless of account existence
app.post("/password-reset", resetLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  await queue.add("password-reset", { email }); // worker looks up user
  res.status(202).json({
    message: "If an account exists for that address, we have sent instructions.",
  });
});
```

4. **Managed identity services.** For Amazon Cognito user pool app clients, set `PreventUserExistenceErrors` to `ENABLED`.

```bash
aws cognito-idp update-user-pool-client \
  --user-pool-id "$POOL_ID" --client-id "$CLIENT_ID" \
  --prevent-user-existence-errors ENABLED
# note: update-user-pool-client resets omitted settings to defaults,
# so pass the client's existing configuration alongside this flag
```

5. **Lookup APIs.** Remove unauthenticated "check if user exists" endpoints. Where availability checks are a product need (username picker), require a session or CAPTCHA and rate limit them hard.
6. **Rate limit and challenge.** Apply limits per source IP, per identifier and globally on login, reset and signup. Add bot management or an adaptive CAPTCHA when a source touches many distinct identifiers.
7. **Lockout without leaks.** Lock or throttle by identifier, but show the same generic message. Apply the same throttling path to unknown identifiers so lockout itself is not an oracle.

### Phase 3 — Roll out

- **Pilot:** change the login and reset flows on one application, and watch support tickets ("I never got the email") and conversion metrics.
- **Broad:** apply the pattern to registration, MFA steps, mobile APIs and every app behind the shared auth library or gateway.
- **Enforce:** add automated tests to CI that fail when known and unknown accounts produce different responses.
- **Compatibility risks:** generic messages can frustrate users who mistype their email, so offer clear help text and a support path. Front-end code may depend on specific error codes. **Rollback:** feature-flag the new messages, but keep the timing equalization permanently.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Endpoint inventory and response diffing | AppSec | S |
| Generic messages and dummy-hash timing | Application developers | M |
| Async email-based reset and signup | Application developers | M |
| Managed IdP setting changes | Identity / platform team | S |
| Rate limits and bot management | Platform / edge team | M |
| CI response-equivalence tests | QA / developers | S |

## 7. Verification and testing

- **Response equivalence test:** for each endpoint, send requests for a known test account and a random non-existent one, then assert the status, body and relevant headers are identical.

```python
def test_login_does_not_reveal_existence(client, existing_user):
    a = client.post("/login", json={"username": existing_user.username, "password": "wrong"})
    b = client.post("/login", json={"username": "no-such-user-7f3a", "password": "wrong"})
    assert a.status_code == b.status_code == 401
    assert a.get_json() == b.get_json()
    assert set(a.headers.keys()) == set(b.headers.keys())

def test_reset_does_not_reveal_existence(client, existing_user):
    a = client.post("/password-reset", json={"email": existing_user.email})
    b = client.post("/password-reset", json={"email": "nobody-7f3a@example.com"})
    assert a.status_code == b.status_code == 202
    assert a.get_json() == b.get_json()
```

- **Timing:** in staging, compare latency distributions (for example the median of several hundred requests each) for known and unknown accounts. The difference should be within normal jitter.
- **Config:** `aws cognito-idp describe-user-pool-client` shows `PreventUserExistenceErrors: ENABLED`.
- **Authorized testing:** include enumeration checks in an authorized, in-scope penetration test or DAST profile (OWASP WSTG identity management tests).

## 8. Detection and monitoring

**Log sources:** application authentication logs (log the attempted identifier internally), WAF / bot management logs, IdP sign-in logs, reset and signup endpoint access logs.

**Key signals:**
- One source (IP, ASN, device fingerprint) submitting many distinct identifiers with a high failure rate.
- High volume against reset or signup endpoints with few completed flows.
- Failures concentrated on unknown identifiers, followed by low-and-slow attempts against the known ones.

```spl
index=app_auth sourcetype=auth_events action IN ("login_failed","reset_requested","signup_attempt")
| bin _time span=10m
| stats dc(username) AS distinct_ids count AS attempts values(action) AS actions BY _time src_ip
| where distinct_ids > 50
| sort - distinct_ids
```

`index=app_auth` and `sourcetype=auth_events` are placeholders for your own log names.

**Expected false positives:** corporate NAT or proxy egress shared by many users, carrier-grade NAT on mobile networks, and authorized security scanners. Allowlist known egress and scanner IPs carefully.

## 9. Incident response playbook

1. **Triage:** confirm the pattern (distinct identifiers per source, endpoints hit) and test whether the targeted endpoint actually leaks existence.
2. **Contain:** block or challenge the offending sources at the WAF or bot layer, and tighten rate limits on the affected endpoint.
3. **Assess follow-on risk:** treat the identifiers attempted as a likely target list. Watch them for spraying or stuffing, and enforce MFA or step-up for them.
4. **Eradicate:** fix the leaking response or timing difference, deploy it, and add a regression test.
5. **Recover:** if a validated list may have been obtained, warn the affected users or the security awareness team about targeted phishing.
6. **Lessons learned:** add the endpoint to the response-equivalence test suite and the shared auth library guidelines.

## 10. Implementation checklist

- [ ] Inventory of every unauthenticated endpoint that accepts an identifier
- [ ] Login returns one generic message and status code for all failure causes
- [ ] Dummy-hash comparison equalizes timing for unknown users
- [ ] Password reset always returns the same message; work is done asynchronously
- [ ] Registration confirms by email instead of on-screen "already registered"
- [ ] Unauthenticated user-existence APIs removed or protected
- [ ] Cognito `PreventUserExistenceErrors` (or equivalent IdP setting) enabled
- [ ] Per-IP and per-identifier rate limits and bot management on auth endpoints
- [ ] Lockout and CAPTCHA behave the same for known and unknown identifiers
- [ ] CI tests assert identical responses for known and unknown accounts
- [ ] Alert on many distinct identifiers per source
- [ ] Intentional disclosures documented and rate limited

## 11. References

- OWASP Authentication Cheat Sheet (authentication and error messages)
- OWASP Forgot Password Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Account Enumeration and Guessable User Account
- MITRE CWE-203, CWE-204 and CWE-208
- NIST SP 800-63B — Digital Identity Guidelines (rate limiting of authentication attempts)
- Amazon Cognito Developer Guide — Managing error responses (PreventUserExistenceErrors)
- OWASP Top 10 2021 — A07 Identification and Authentication Failures
