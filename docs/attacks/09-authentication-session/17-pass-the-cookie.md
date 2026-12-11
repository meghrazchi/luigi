# Pass-the-cookie

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Infostealer](../11-malware-endpoint/13-infostealer.md), [Remember-me and persistent token weaknesses](../09-authentication-session/18-remember-me-and-persistent-token-weaknesses.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md)
> **Standards:** MITRE ATT&CK T1550.004 Use Alternate Authentication Material: Web Session Cookie, T1539 Steal Web Session Cookie / CAPEC-60 Reusing Session IDs (aka Session Replay) / CWE-294 Authentication Bypass by Capture-replay / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Pass-the-cookie is the replay of a stolen, already-authenticated web session cookie or token from an attacker's browser. Because the session already passed MFA, the attacker gets in without the password or second factor. The cookies usually come from infostealer malware, adversary-in-the-middle phishing, or a compromised browser profile or sync. The control that matters most is making a stolen cookie worthless elsewhere: bind sessions to the device (token protection, device-bound session credentials), require compliant devices, keep session lifetimes short, and revoke sessions on any risk signal. Endpoint protection against infostealers cuts off the most common source.

## 2. How the attack works

After a successful login, the identity provider or application issues a session cookie (or a refresh token held by the browser or a desktop app). Whoever presents that value is treated as the user until it expires or is revoked.

In depth:
- **Theft from the endpoint.** Infostealers read browser cookie stores and session files, then upload them to the operator, who sells "logs" in bulk. Malicious browser extensions and remote access trojans do the same.
- **Theft in transit or at login.** AiTM phishing proxies capture the cookie the moment it is issued. Cross-site scripting can read cookies that lack `HttpOnly`, and unencrypted HTTP or a misconfigured proxy can expose them on the wire.
- **Replay.** The attacker imports the cookie into their own browser. If the service does not bind the session to a device or re-evaluate context, it accepts the cookie and MFA is never prompted.
- **Long-lived sessions.** "Stay signed in" options, persistent refresh tokens and SaaS sessions lasting weeks extend the attacker's window long after the theft.
- **Why it matters.** Many high-profile SaaS, code-hosting and cloud-console intrusions started with a session token taken from a single infected device. Password resets alone do not help unless sessions are revoked as well.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User signs in with MFA"] --> B["Session cookie issued"]
    B --> C["Cookie stolen by infostealer, AiTM proxy or XSS"]
    C --> D["Attacker imports cookie in own browser"]
    D --> E["Service accepts session without MFA"]
    E --> F["Data access, persistence, lateral SaaS movement"]
    EDR["EDR and app control against infostealers"] -.blocks.-> C
    FL["HttpOnly, Secure and SameSite flags"] -.blocks.-> C
    BIND["Token protection and device-bound sessions"] -.blocks.-> E
    CA["Compliant device and CAE checks"] -.blocks.-> E
    LIFE["Short lifetimes and step-up for sensitive actions"] -.blocks.-> F
    E --> X1["Same session from new IP, ASN or user agent alert"]
    C --> X2["EDR alert on browser credential store access"]
```

## 4. Threat model

- **Preconditions:** the attacker obtains a valid session cookie or refresh token; the service accepts it from a different device or network; the session has not expired or been revoked.
- **Assets at risk / impact:** everything the session can reach (email, source code, cloud consoles, CRM, SSO-linked apps), plus persistence through new API keys, OAuth grants or MFA methods created during the session.
- **Affected environments:** browser sessions for any SaaS or custom web app; IdP sessions (Entra ID, Okta, Google) that unlock many apps through SSO; desktop apps that cache tokens; unmanaged and BYOD devices, where infostealers are common.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Token protection / device-bound sessions for supported apps | Prevent | P1 |
| Identity | Conditional Access requiring a compliant or managed device | Prevent | P1 |
| Identity | Continuous Access Evaluation and risk-based session revocation | Prevent/Respond | P1 |
| App | Short idle and absolute session timeouts; rotate IDs on privilege change | Prevent | P1 |
| App | Step-up re-authentication for sensitive actions | Prevent | P2 |
| App | `HttpOnly`, `Secure`, `SameSite`, `__Host-` prefixed cookies | Prevent | P1 |
| App | Server-side sessions that can be revoked centrally | Respond | P1 |
| Endpoint | EDR, application control, extension allowlisting against infostealers | Prevent/Detect | P1 |
| Monitoring | Session reuse from a new IP, ASN, device or user agent | Detect | P1 |
| Response | Revoke-all-sessions playbook plus credential and token rotation | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- For each IdP and critical SaaS app, record session and refresh-token lifetimes, "keep me signed in" behaviour, and whether sessions can be revoked centrally.
- Check whether access from unmanaged devices is allowed and whether token protection or device binding is available.
- Audit your own apps' cookie attributes, timeouts, and whether sessions are stored server-side (revocable) or as long-lived stateless tokens.
- Review endpoint coverage: EDR on all devices that access corporate SaaS, browser extension policy, and browser password/cookie sync to personal accounts.
- Check whether infostealer-log monitoring (a threat intel service) covers corporate domains.

### Phase 2 — Implement

1. **Require managed devices** for sensitive apps through Conditional Access or an Okta device assurance policy, so a cookie replayed on an attacker's machine fails the device check.
2. **Bind tokens.** Enable Entra Conditional Access "Require token protection for sign-in sessions" for supported apps and platforms. Follow browser device-bound session credentials (DBSC), and adopt it in your own apps as support matures.
3. **Re-evaluate sessions.** Keep Continuous Access Evaluation enabled. Configure Identity Protection or the IdP's risk engine to revoke sessions on high risk, and set sign-in frequency for admin portals.
4. **Harden your own session cookies** and keep sessions server-side, so they can be revoked.

```javascript
// Express + express-session with a server-side store
app.use(session({
  name: "__Host-sid",
  secret: process.env.SESSION_SECRET,
  store: redisStore,                 // server-side, revocable
  resave: false,
  saveUninitialized: false,
  rolling: true,                     // idle timeout refreshed on activity
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
    maxAge: 30 * 60 * 1000,          // 30 min idle
  },
}));
```

5. **Absolute lifetime and context checks.** Store the creation time and a coarse device context with each session. Expire sessions at an absolute limit, and require re-authentication when the context changes sharply.

```python
import time
ABSOLUTE_LIMIT = 12 * 3600  # seconds

def validate_session(sess, request):
    if time.time() - sess["created_at"] > ABSOLUTE_LIMIT:
        return revoke(sess, reason="absolute_timeout")
    ctx = (request.headers.get("User-Agent", ""), asn_of(request.remote_addr))
    if sess.get("ctx") and ctx != sess["ctx"]:
        audit.warn("session_context_change", sid=sess["id"], new_ctx=ctx)
        return require_step_up(sess)   # re-auth, do not silently trust
    sess.setdefault("ctx", ctx)
    return sess
```

   Treat context checks as a signal, not a guarantee. Attackers can copy user agents and use residential proxies, which is why device binding is the stronger control.
6. **Step-up for sensitive actions:** re-authenticate with a strong factor before changing MFA methods, email or password, creating API keys or OAuth grants, exporting data, or performing admin operations.
7. **Reduce infostealer exposure:** EDR in block mode, application control, a browser extension allowlist, and blocking browser sync to personal accounts on managed devices.

```json
{
  "ExtensionInstallBlocklist": ["*"],
  "ExtensionInstallAllowlist": ["<approved-extension-id>"],
  "BrowserSignin": 0,
  "SyncDisabled": true,
  "PasswordManagerEnabled": false
}
```

   These are Chrome enterprise policy names. Replace the placeholder ID, and adjust `PasswordManagerEnabled` if you rely on the browser password manager. Edge offers equivalent policies.

### Phase 3 — Roll out

- **Pilot:** apply compliant-device and token-protection policies in report-only mode for admins and engineering, and shorten session lifetimes for admin portals first.
- **Broad:** extend device requirements to email, files, code hosting and cloud consoles, and roll the cookie and timeout changes out across your own apps.
- **Enforce:** move policies to enforced, revoke sessions automatically on high-risk detections, and review session lifetimes every quarter.
- **Compatibility risks:** shorter sessions increase sign-in prompts. Token protection supports only some clients. BYOD users may lose access, so offer a managed browser or VDI. **Rollback:** return policies to report-only, and lengthen timeouts per app rather than globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Device-based Conditional Access and token protection | Identity team | M |
| Session lifetime and CAE configuration | Identity team / SaaS owners | S |
| Cookie hardening and server-side sessions in apps | Application developers | M |
| Step-up re-authentication | Application developers | M |
| EDR, application control, browser policy | Endpoint team | M |
| Session-reuse detections and playbook | SOC / detection engineering | M |

## 7. Verification and testing

- **Cookie attributes:** an automated check confirms session cookies carry `HttpOnly`, `Secure`, `SameSite` and the `__Host-` prefix.

```bash
curl -s -o /dev/null -D - https://app.example.com/login \
  | grep -i '^set-cookie: __Host-sid' \
  | grep -i 'httponly' | grep -i 'secure' | grep -i 'samesite'
```

- **Revocation:** in staging, revoke a test user's sessions and confirm the old cookie is rejected on the next request (no grace period beyond what is documented).
- **Device binding:** using test accounts on two test devices you control, confirm that a session from a managed device cannot be used on an unmanaged one, where policies or token protection apply.
- **Timeouts:** integration tests show that idle and absolute timeouts expire sessions, and that sensitive actions demand step-up.
- **Endpoint:** confirm through the EDR console that the policies are applied and that tamper protection is on.

## 8. Detection and monitoring

**Log sources:** IdP sign-in logs (Entra `SigninLogs` / `AADNonInteractiveUserSignInLogs`, Okta System Log), SaaS audit logs, application session logs (session ID hash, IP, user agent), EDR telemetry, threat-intel infostealer-log feeds.

**Key signals:**
- The same session or token used from two IPs or ASNs within a short window, especially with impossible travel.
- Session activity with no preceding interactive sign-in from that device.
- A user agent or OS that changes mid-session.
- EDR alerts on non-browser processes reading browser cookie or login databases.
- Corporate domains or users appearing in infostealer-log intelligence.

```spl
index=app_sessions sourcetype=session_events
| bin _time span=1h
| stats dc(src_ip) AS ips dc(asn) AS asns dc(user_agent) AS uas values(src_ip) AS ip_list BY session_hash user _time
| where asns > 1 OR uas > 1
| sort - asns
```

`index=app_sessions`, `sourcetype=session_events` and the field names are placeholders. Log a hash of the session ID, never the raw value.

**Expected false positives:** mobile users moving between networks, VPN split tunnelling, browser updates changing the user agent string, and corporate proxies with several egress IPs.

## 9. Incident response playbook

1. **Triage:** confirm the anomalous session use and identify the source device. Check EDR for infostealer activity on the user's devices, and check email for AiTM lures.
2. **Contain:** revoke all sessions and refresh tokens for the user, at the IdP (Entra `Revoke-MgUserSignInSession`, Okta "Clear user sessions") and in critical SaaS apps that keep their own sessions. Isolate the infected endpoint.
3. **Rotate:** reset the password, and rotate any API keys, personal access tokens and secrets that were stored in the browser or reachable from the session.
4. **Remove persistence:** review and delete MFA methods, OAuth grants, API keys, inbox rules and admin changes created during the attacker's session.
5. **Scope and recover:** review audit logs for data accessed or exported. Reimage the infected device before the user signs in again, and notify data owners as required.
6. **Lessons learned:** extend device binding or compliant-device requirements to the affected app, shorten its session lifetime, and add the infection vector to endpoint controls.

## 10. Implementation checklist

- [ ] Session lifetimes and revocation capability documented for IdP and critical SaaS
- [ ] Compliant or managed device required for sensitive apps
- [ ] Token protection enabled for supported apps; CAE enabled
- [ ] Risk-based automatic session revocation configured
- [ ] App session cookies use `__Host-`, `HttpOnly`, `Secure`, `SameSite`
- [ ] Server-side, centrally revocable sessions with idle and absolute timeouts
- [ ] Step-up re-authentication for MFA, email, password, API key and admin changes
- [ ] EDR in block mode, extension allowlist, browser sync to personal accounts blocked
- [ ] Alert on the same session from multiple ASNs or user agents
- [ ] Infostealer-log intelligence monitored for corporate domains
- [ ] Playbook revokes sessions in the IdP and every SaaS app with its own sessions
- [ ] Revocation and cookie-attribute tests in CI or scheduled checks

## 11. References

- OWASP Session Management Cheat Sheet
- OWASP Web Security Testing Guide — Session Management Testing
- MITRE ATT&CK T1550.004 Web Session Cookie and T1539 Steal Web Session Cookie
- Microsoft Learn — Token protection in Conditional Access; Continuous Access Evaluation; Revoke user access in Microsoft Entra ID
- W3C / Chromium — Device Bound Session Credentials (DBSC) explainer
- NIST SP 800-63B — Digital Identity Guidelines, session management and reauthentication
- CIS Google Chrome Benchmark (extension and sync policies)
