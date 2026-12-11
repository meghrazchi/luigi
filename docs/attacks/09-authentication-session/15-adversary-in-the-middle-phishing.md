# Adversary-in-the-middle phishing

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** MITRE ATT&CK T1557 Adversary-in-the-Middle, T1566 Phishing, T1539 Steal Web Session Cookie / CAPEC-94 Adversary in the Middle

## 1. Summary

Adversary-in-the-middle (AiTM) phishing puts a reverse proxy between the victim and the real sign-in page. The victim completes a genuine login, MFA included, while the proxy captures the password and the session cookie the identity provider issues afterwards. Because the attacker replays an already-authenticated session, one-time codes and push approvals give no protection. The control that matters most is phishing-resistant authentication (FIDO2 security keys, passkeys, Windows Hello for Business, certificate-based auth). These bind the login to the real origin, so a proxy on a look-alike domain cannot complete it. Device-bound sessions and compliant-device Conditional Access limit replay of any cookie that does leak.

## 2. How the attack works

The victim receives a lure (email, QR code, Teams or SMS message) that links to an attacker-controlled domain. That domain does not host a static fake page. It relays every request to the real identity provider and every response back to the victim, so the page looks and behaves exactly like the genuine login, including the organization's branding and MFA prompt.

In depth:
- **Transparent relay.** The proxy forwards the username, password and MFA response to the real service in real time. The identity provider sees a valid login and issues a session cookie, which the proxy records before passing it on.
- **Session theft, not credential theft.** The prize is the post-MFA session cookie or refresh token. Replayed from the attacker's browser, it grants access without another MFA prompt until it expires or is revoked.
- **Why OTP and push fail.** Codes and push approvals prove the user is present, not which site they are on. A user who approves a prompt on a proxy page authenticates the attacker's session.
- **Why FIDO2 and passkeys resist.** WebAuthn signs a challenge that includes the origin the browser actually sees. A proxy on a look-alike domain receives an assertion for the wrong origin, which the real relying party rejects.
- **Phishing-as-a-service.** Kits sold as subscriptions provide the proxy, hosting, CAPTCHA gates and anti-analysis checks. This made AiTM a commodity technique against Microsoft 365, Google Workspace and Okta tenants.
- **Follow-on activity.** Typical next steps are mailbox access, inbox rules that hide replies, registering a new MFA method for persistence, and business email compromise or internal phishing from the victim's account.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Lure delivered to user"] --> B["User opens proxy domain"]
    B --> C["Proxy relays login to real IdP"]
    C --> D["User completes password and MFA"]
    D --> E["IdP issues session cookie"]
    E --> F["Proxy captures cookie"]
    F --> G["Attacker replays session"]
    G --> H["Mailbox access, MFA registration, BEC"]
    M["Email and URL filtering"] -.blocks.-> A
    W["DNS and web filtering of new domains"] -.blocks.-> B
    P["Phishing-resistant MFA FIDO2 and passkeys"] -.blocks.-> D
    T["Token protection and compliant device CA"] -.blocks.-> G
    R["Re-auth required to register MFA methods"] -.blocks.-> H
    G --> X1["Sign-in from new ASN after recent login alert"]
    H --> X2["New inbox rule or MFA method alert"]
```

## 4. Threat model

- **Preconditions:** users can authenticate with phishable factors (password plus OTP, SMS or push); the session cookie or token is not bound to a device; Conditional Access does not require a managed or compliant device; users can reach newly registered domains.
- **Assets at risk / impact:** email and files of the victim, cloud admin portals if an admin is phished, SSO-connected SaaS apps, payment processes (BEC fraud), and the tenant itself when attackers register their own MFA methods.
- **Affected environments:** Microsoft Entra ID / Microsoft 365, Google Workspace, Okta and other IdPs, plus any web app with its own login form; browser-based sessions on any OS.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Phishing-resistant MFA (FIDO2, passkeys, WHfB, CBA) required by policy | Prevent | P1 |
| Identity | Conditional Access requiring compliant or hybrid-joined device | Prevent | P1 |
| Identity | Token protection / device-bound session credentials where supported | Prevent | P2 |
| Identity | Re-authentication with strong method to register new MFA methods | Prevent | P1 |
| Identity | Continuous Access Evaluation and short sign-in frequency for risky apps | Prevent/Respond | P2 |
| Email | Anti-phishing, URL rewriting and detonation, QR code scanning | Prevent | P2 |
| Network | DNS / web filtering blocking newly registered and uncategorized domains | Prevent | P2 |
| Monitoring | Session reuse from new IP/ASN, risky sign-in, new inbox rule alerts | Detect | P1 |
| Response | Session revocation and MFA method review playbook | Respond | P1 |
| People | Report-phish button and training on unexpected login prompts | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the authentication methods registered per user (Entra "Authentication methods activity" report, Okta authenticator enrollment report) and count users with only phishable factors.
- List Conditional Access / sign-on policies and note which apps allow unmanaged devices.
- Identify privileged roles and confirm whether they already require phishing-resistant authentication.
- Check whether users can self-register new MFA methods from any location without re-authentication.
- Review email security: URL rewriting, time-of-click analysis, QR code inspection, and whether newly registered domains are blocked at DNS or proxy.

### Phase 2 — Implement

1. **Enable phishing-resistant methods.** In Entra ID, enable the Passkey (FIDO2) and Certificate-based authentication methods; in Okta, enable FIDO2 (WebAuthn) and Okta FastPass with phishing resistance; in Google Workspace, enforce security keys or passkeys for 2-Step Verification.
2. **Require them by policy.** Start with administrators, then high-value users, then everyone. In Entra, use the built-in "Phishing-resistant MFA" authentication strength.

```json
{
  "displayName": "CA01 - Admins require phishing-resistant MFA",
  "state": "enabledForReportingButNotEnforced",
  "conditions": {
    "users": { "includeRoles": ["62e90394-69f5-4237-9190-012177145e10"] },
    "applications": { "includeApplications": ["All"] },
    "clientAppTypes": ["all"]
  },
  "grantControls": {
    "operator": "OR",
    "authenticationStrength": { "id": "00000000-0000-0000-0000-000000000004" }
  }
}
```

   The role ID above is Global Administrator, and the strength ID is the built-in phishing-resistant strength. Confirm both in your tenant before deploying.
3. **Require a compliant device** for access to email, files and admin portals. A cookie replayed from an attacker's unmanaged machine then fails the device check.
4. **Protect method registration.** Create a policy on the "Register security information" user action that requires a trusted location or a strong authentication method. This stops attackers adding their own authenticator.
5. **Bind sessions where supported.** Enable Entra Conditional Access token protection for supported apps and clients, and track browser device-bound session credentials (DBSC) as support matures.
6. **Shorten exposure.** Keep Continuous Access Evaluation enabled. Set sign-in frequency for admin portals and sensitive apps.
7. **Filter the delivery path.** Turn on URL rewriting and time-of-click detonation, scan QR codes in mail, and block newly registered domains at the DNS resolver or secure web gateway.
8. **For your own web apps**, offer WebAuthn and check the origin server-side.

```python
# py_webauthn: verification fails if the origin or RP ID differs
from webauthn import verify_authentication_response

verification = verify_authentication_response(
    credential=credential,
    expected_challenge=session.pop("webauthn_challenge"),
    expected_rp_id="example.com",
    expected_origin="https://login.example.com",
    credential_public_key=stored.public_key,
    credential_current_sign_count=stored.sign_count,
    require_user_verification=True,
)
stored.sign_count = verification.new_sign_count
```

### Phase 3 — Roll out

- **Pilot:** IT and security staff enroll passkeys or security keys. Run Conditional Access policies in report-only mode for 2–4 weeks and review the impact in the sign-in logs.
- **Broad:** move administrators to enforced phishing-resistant MFA, then departments in waves. Issue hardware keys to users without supported devices.
- **Enforce:** remove SMS and voice as methods, and restrict push/OTP to break-glass or temporary access passes.
- **Compatibility risks:** legacy clients and some mobile apps cannot satisfy FIDO2 or token protection. Shared and kiosk devices need a separate approach. **Rollback:** switch the policy back to report-only, and keep two excluded, monitored break-glass accounts.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Enable and enroll phishing-resistant methods | Identity team / IT service desk | L |
| Conditional Access policies and device compliance | Identity team / endpoint team | M |
| Secure registration policy | Identity team | S |
| Email and DNS filtering | Messaging / network security | M |
| Detection rules and playbook | SOC / detection engineering | M |

## 7. Verification and testing

- **Policy coverage:** use the Conditional Access "What If" tool, or report-only results, to confirm admins are prompted only for the phishing-resistant strength.
- **Method inventory:** confirm that the share of users with only phishable methods trends to zero, and that SMS/voice is disabled in the authentication methods policy.
- **Device check:** sign in from an unmanaged test device with a test account and confirm the protected apps deny access.
- **Registration control:** attempt to add a new MFA method from an untrusted network with a test account and confirm a strong re-authentication is required.
- **Simulation:** run an authorized, in-scope phishing simulation that includes credential-harvest scenarios (for example Microsoft Defender Attack simulation training). Track report and compromise rates.

## 8. Detection and monitoring

**Log sources:** IdP sign-in logs (Entra `SigninLogs` and `AADNonInteractiveUserSignInLogs`, Okta System Log, Google Workspace login audit), Microsoft 365 unified audit log, email gateway click logs, DNS/proxy logs.

**Key signals:**
- A successful interactive sign-in followed within minutes by a session used from a different IP, ASN or country.
- A sign-in from a hosting provider ASN right after the user clicked a URL in email.
- New MFA method registration, new inbox rules (`New-InboxRule`, `Set-InboxRule`) or mail forwarding shortly after sign-in.
- Identity Protection risk detections such as anomalous token and unfamiliar sign-in properties.

```kql
let window = 30m;
SigninLogs
| where ResultType == 0
| project UserPrincipalName, T1 = TimeGenerated, IP1 = IPAddress, ASN1 = AutonomousSystemNumber
| join kind=inner (
    union SigninLogs, AADNonInteractiveUserSignInLogs
    | where ResultType == 0
    | project UserPrincipalName, T2 = TimeGenerated, IP2 = IPAddress, ASN2 = AutonomousSystemNumber
  ) on UserPrincipalName
| where T2 between (T1 .. T1 + window) and ASN1 != ASN2
| summarize ASNs = make_set(ASN2), IPs = make_set(IP2) by UserPrincipalName, T1, IP1
```

**Expected false positives:** users switching between Wi-Fi and mobile data, VPN reconnects, and travel. Enrich with known corporate egress ASNs and device compliance state to reduce noise.

## 9. Incident response playbook

1. **Triage:** confirm the lure (message trace, click logs). Identify every user who clicked, and correlate their sign-ins with the proxy infrastructure IPs.
2. **Contain:** revoke all sessions and refresh tokens for affected users (Entra "Revoke sessions" or `Revoke-MgUserSignInSession`, Okta "Clear user sessions"). Reset passwords and block the phishing domain at email, DNS and proxy.
3. **Remove persistence:** delete attacker-registered MFA methods, malicious inbox rules, forwarding, OAuth app consents and app passwords.
4. **Scope:** review the audit log for mail read, files downloaded, messages sent and SaaS apps accessed during the attacker's session. Look for internal phishing sent from the account.
5. **Eradicate and recover:** purge the lure from all mailboxes, enroll affected users in phishing-resistant MFA, and warn contacts if BEC messages went out.
6. **Lessons learned:** move the affected population up the phishing-resistant rollout, add the kit's infrastructure indicators to blocklists, and tune detections.

## 10. Implementation checklist

- [ ] Passkeys / FIDO2 / WHfB / CBA enabled as authentication methods
- [ ] Administrators required to use phishing-resistant authentication strength
- [ ] All users on a dated plan to phishing-resistant MFA; SMS and voice removed
- [ ] Compliant or hybrid-joined device required for email, files and admin portals
- [ ] Security info registration protected by a strong method or trusted location
- [ ] Token protection enabled for supported apps; CAE enabled
- [ ] URL rewriting, time-of-click detonation and QR code scanning on email
- [ ] Newly registered domains blocked at DNS or web gateway
- [ ] Alert on session use from a new ASN shortly after sign-in
- [ ] Alert on new inbox rules, forwarding and MFA registration after risky sign-in
- [ ] Playbook covers session revocation and persistence cleanup
- [ ] Authorized phishing simulations include credential-harvest scenarios

## 11. References

- CISA — Implementing Phishing-Resistant MFA fact sheet
- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management (verifier impersonation resistance)
- W3C Web Authentication (WebAuthn) Level 2 specification
- Microsoft Learn — Conditional Access authentication strengths; Token protection in Conditional Access; Continuous Access Evaluation
- Okta documentation — Phishing-resistant authentication and FastPass
- MITRE ATT&CK T1557, T1566, T1539
- OWASP Multifactor Authentication Cheat Sheet
