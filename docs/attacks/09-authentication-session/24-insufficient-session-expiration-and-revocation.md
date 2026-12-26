# Insufficient session expiration and revocation

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Remember-me and persistent token weaknesses](../09-authentication-session/18-remember-me-and-persistent-token-weaknesses.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Session cookie theft by infostealers](../24-browser-client-side/07-session-cookie-theft-by-infostealers.md), [OAuth device code phishing](../09-authentication-session/21-oauth-device-code-phishing.md)
> **Standards:** CWE-613 Insufficient Session Expiration / CWE-384 Session Fixation / MITRE ATT&CK T1550.004 Use Alternate Authentication Material: Web Session Cookie / OWASP Top 10 2021 A07 Identification and Authentication Failures / OWASP ASVS V3 Session Management

## 1. Summary

A session or token that stays valid longer than intended turns every theft, shared computer and forgotten tab into a long-lived foothold. Common gaps are logout that only clears the browser cookie, sessions that survive a password reset or MFA change, stateless access tokens that cannot be revoked, and missing idle and absolute timeouts. These rarely appear as the first step of an attack, but they decide whether a stolen cookie is useful for minutes or for months. The control that matters most is server-side session state (or short-lived tokens backed by revocable refresh tokens) that is invalidated on logout, credential change and risk events.

## 2. How the attack works

Session expiration fails in several independent ways:

- **Client-only logout.** The logout endpoint deletes the cookie in the browser but the server still accepts the session identifier. Anyone who copied it earlier (infostealer, proxy log, shared device) keeps access.
- **No invalidation on credential change.** A user who resets a compromised password or removes a lost MFA device expects attackers to be locked out, but existing sessions and refresh tokens remain valid.
- **Unrevocable stateless tokens.** Long-lived JWT access tokens are validated only by signature and `exp`; there is no denylist or session reference, so a leaked token works until it expires, sometimes days or weeks later.
- **Missing timeouts.** No idle timeout and no absolute lifetime means a session created once lasts indefinitely as long as it is used periodically, including by an attacker.
- **Refresh token without rotation.** Refresh tokens that never rotate and never expire let a single theft mint access tokens forever, and reuse of a stolen refresh token cannot be detected.
- **Distributed systems that do not hear about revocation.** Downstream services cache sessions or tokens, and SaaS relying parties keep their own sessions after the identity provider session ends.

Why it matters: session theft through infostealers and adversary-in-the-middle phishing is now one of the most common account takeover routes. Expiration and revocation are what limit the damage after detection.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Session or token stolen or left on shared device"] --> B["User logs out or resets password"]
    B --> C["Server still accepts old session"]
    C --> D["Attacker keeps long-lived access"]
    P1["Server-side session invalidation on logout"] -.blocks.-> C
    P2["Revoke all sessions on credential or MFA change"] -.blocks.-> C
    P3["Short access tokens with rotating refresh tokens"] -.blocks.-> D
    P4["Idle and absolute timeouts"] -.blocks.-> D
    P5["Continuous access evaluation or shared signals"] -.blocks.-> D
    D1["Alert on refresh token reuse"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** an attacker holds a session cookie, access token or refresh token by theft, a shared device or a leaked log; the application does not invalidate it server-side.
- **Assets at risk / impact:** continued account access after the user believes they are safe; persistence after incident response resets credentials; regulatory findings for missing timeouts in finance and health applications.
- **Affected environments:** web and mobile applications, APIs using bearer tokens, single sign-on with many relying parties, and administrative consoles.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Server-side session invalidation on logout | Prevent | P1 |
| Application | Revoke all sessions and refresh tokens on password, MFA or email change | Prevent | P1 |
| Application | Idle and absolute timeouts sized by risk (shorter for admin) | Prevent | P1 |
| Tokens | Short-lived access tokens (minutes) with rotating, revocable refresh tokens | Prevent | P1 |
| Tokens | Refresh token reuse detection revokes the whole token family | Detect | P2 |
| Federation | Back-channel logout or shared signals to relying parties | Prevent | P2 |
| Federation | Continuous access evaluation where the IdP supports it | Prevent | P2 |
| User | "Sign out of all devices" and session list in account settings | Respond | P2 |
| Monitoring | Alerts on use of revoked or reused tokens | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- For each application, record session storage (server-side store, signed cookie, JWT), idle timeout, absolute lifetime and what happens on logout.
- Test whether a session identifier copied before logout or password reset still works afterwards (in a test environment).
- List token lifetimes at the identity provider and APIs: access, ID and refresh tokens, and whether refresh tokens rotate.

### Phase 2 — Implement

1. **Invalidate server-side** on logout and keep a per-user session index so all sessions can be ended at once:

```python
def logout(request):
    session_store.delete(request.session_id)          # server-side, not only the cookie
    response = redirect("/signed-out")
    response.delete_cookie("__Host-session", path="/", secure=True, samesite="Lax")
    return response

def on_credential_change(user_id: str, keep_session_id: str | None = None) -> None:
    for session_id in session_index.list(user_id):
        if session_id != keep_session_id:
            session_store.delete(session_id)
    refresh_tokens.revoke_all(user_id)
```

2. **Set timeouts** in the session framework, for example:

```yaml
session:
  idle_timeout_minutes: 30        # admin consoles: 15
  absolute_lifetime_hours: 12     # re-authenticate at least daily
  renew_id_on_privilege_change: true
  cookie: { name: "__Host-session", secure: true, http_only: true, same_site: "Lax" }
```

3. **Token design:** access tokens 5–15 minutes; refresh tokens rotated on every use with reuse detection; include a session ID (`sid`) claim so services can check a revocation list for high-risk operations.
4. **Federation:** implement OpenID Connect Back-Channel Logout or receive Shared Signals (CAEP) events so relying parties end sessions when the IdP does; enable continuous access evaluation for supported clients.
5. **User controls:** show active sessions and offer "sign out everywhere".

### Phase 3 — Roll out

- **Pilot:** apply invalidation and timeouts to one application and watch support tickets for unexpected logouts.
- **Broad:** roll to all applications; shorten token lifetimes in steps.
- **Enforce:** include session tests in the release checklist and the security test suite.
- **Compatibility risks:** shorter sessions affect users with long-running work; mobile clients must handle refresh rotation correctly. **Rollback:** lengthen idle timeouts temporarily; keep server-side invalidation on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Session inventory and testing | AppSec | S |
| Server-side invalidation and session index | Application developers | M |
| Timeouts and cookie settings | Application developers | S |
| Token lifetimes and refresh rotation | Identity team | M |
| Back-channel logout or shared signals | Identity team / developers | M |
| Monitoring and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- Automated test: log in, save the session identifier, log out, and confirm a request with the saved identifier returns 401 or a login redirect.
- Repeat for password reset, MFA removal and email change, from a second session.
- Confirm idle timeout by advancing a test clock or waiting in a test environment, and absolute lifetime likewise.
- Confirm refresh token rotation: using an old refresh token after rotation fails and revokes the family.
- OWASP ASVS V3 test cases in the regression suite.

## 8. Detection and monitoring

**Log sources:** application session logs (session ID hash, user, IP, user agent, revocation events), token service logs (refresh, reuse, revocation), IdP logs.

**Key signals:** a request with a session that was revoked; refresh token reuse; the same session used from two distant locations; sessions older than the absolute lifetime (indicates misconfiguration).

```spl
index=app sourcetype=auth_tokens event=refresh
| stats dc(src_ip) AS ips values(result) AS results BY token_family_id, user
| where mvfind(results, "reuse_detected") >= 0 OR ips > 3
```

**Expected false positives:** mobile clients retrying a refresh after a network error, and users moving between networks.

## 9. Incident response playbook

1. **Triage:** determine which sessions and tokens the attacker held and whether they were used after the user's logout or reset.
2. **Contain:** revoke all sessions and refresh tokens for affected users; push revocation to relying parties.
3. **Eradicate:** fix invalidation gaps found during triage and shorten lifetimes.
4. **Recover:** review actions taken by the stale sessions and reverse them; notify affected users.
5. **Lessons learned:** add the missed scenario (for example, survival across password reset) to automated tests.

## 10. Implementation checklist

- [ ] Logout invalidates the session server-side
- [ ] All sessions and refresh tokens revoked on password, MFA and email change
- [ ] Idle and absolute timeouts configured, shorter for administrators
- [ ] Access tokens short lived; refresh tokens rotate with reuse detection
- [ ] High-risk operations check a revocation list or session state
- [ ] Back-channel logout or shared signals implemented for SSO relying parties
- [ ] Users can see and end their sessions
- [ ] Alerts on revoked-token use and refresh token reuse
- [ ] Session expiration tests in the regression suite

## 11. References

- OWASP Session Management Cheat Sheet
- OWASP Application Security Verification Standard (ASVS) — V3 Session Management
- NIST SP 800-63B — Section 7, Session Management (reauthentication and timeouts)
- OpenID Connect Back-Channel Logout 1.0
- OpenID Shared Signals Framework and Continuous Access Evaluation Profile (CAEP)
- IETF RFC 9700 — Best Current Practice for OAuth 2.0 Security (refresh token rotation)
- MITRE CWE-613: Insufficient Session Expiration
