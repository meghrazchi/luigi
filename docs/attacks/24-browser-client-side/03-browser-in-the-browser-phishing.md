# Browser-in-the-browser phishing

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Single sign-on misconfiguration](../09-authentication-session/20-single-sign-on-misconfiguration.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [Wallet drainer phishing](../31-blockchain-web3/04-wallet-drainer-phishing.md)
> **Standards:** MITRE ATT&CK T1566 Phishing / CAPEC-98 Phishing

## 1. Summary

Browser-in-the-browser (BitB) phishing draws a fake pop-up window — title bar, padlock and a trusted-looking URL such as a single sign-on provider — entirely in HTML and CSS inside the attacker's page, so users believe they are entering credentials into a genuine sign-in window. Because the "address bar" is just an image or text, the usual advice to check the URL fails. The control that matters most is phishing-resistant authentication (FIDO2 passkeys or security keys, which are bound to the real origin), backed by password managers that only autofill on the real domain and by user awareness of how real windows behave.

## 2. How the attack works

The victim visits an attacker-controlled page (via email, ad, chat or search result) that offers "Sign in with" a well-known identity provider. Clicking it opens not a real pop-up but a styled `div` that mimics the browser chrome of the user's OS and browser, showing the legitimate provider's URL and padlock.

In depth:
- **Faked window chrome.** Templates replicate Windows and macOS title bars, light/dark themes and browser-specific address bars; the attacker's site detects OS and browser to pick the matching template.
- **Credential capture.** The fake login form posts to the attacker. More advanced kits embed a reverse-proxy (adversary-in-the-middle) session inside the fake window to also capture the session cookie after MFA.
- **Why checks fail.** The displayed URL is page content; hovering links inside it shows whatever the attacker wants; the window cannot leave the parent page's viewport, but most users never try to drag it out.
- **Common lures.** OAuth "Sign in with Google/Microsoft/Apple", gaming and crypto platforms, wallet connect dialogs and document-sharing prompts.

It matters because it defeats the most widely taught phishing check (look at the URL) and targets SSO accounts that unlock many applications at once.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Lure delivered by email, ad or chat"] --> B["Victim visits attacker page"]
    B --> C["Fake SSO pop-up drawn in HTML"]
    C --> D["Victim enters credentials and MFA"]
    D --> E["Credentials or session sent to attacker"]
    E --> F["Account takeover via SSO"]
    P1["Email and web filtering, domain reputation"] -.blocks.-> B
    P2["Password manager autofill only on real origin"] -.blocks.-> D
    P3["FIDO2 passkeys bound to real origin"] -.blocks.-> E
    P4["Conditional access, device compliance, token binding"] -.blocks.-> F
    E --> D1["Impossible travel and new device sign-in alerts"]
    B --> D2["Newly registered domain hits in proxy logs"]
```

## 4. Threat model

- **Preconditions:** users authenticate with passwords or phishable MFA (OTP, push); users rely on visual URL checks; the attacker can get the victim to a web page they control.
- **Assets at risk / impact:** SSO and social-login credentials, MFA codes, session tokens; downstream access to all federated SaaS apps, email and cloud consoles.
- **Affected environments:** all desktop browsers; OAuth/OIDC "sign in with" flows; consumer platforms, crypto wallets and gaming accounts; enterprise IdPs (Microsoft Entra ID, Okta, Google Workspace).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | FIDO2/WebAuthn passkeys or security keys for SSO | Prevent | P1 |
| Identity | Conditional access requiring compliant device | Prevent | P1 |
| Endpoint | Password manager with origin-bound autofill | Prevent | P2 |
| Network | Secure web gateway / DNS filtering of new and lookalike domains | Prevent | P2 |
| Email | Link rewriting and sandbox detonation | Prevent | P2 |
| People | Awareness: real windows can be dragged outside the page, autofill silence is a warning | Prevent | P2 |
| Application | Use full-page redirects for your own SSO, not pop-ups | Prevent | P3 |
| Monitoring | IdP risky sign-in and token anomaly detection | Detect | P1 |
| Response | Session revocation and credential reset playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Measure MFA method mix in the IdP: share of users on phishing-resistant methods versus SMS/OTP/push.
- Check whether conditional access already requires compliant or hybrid-joined devices for sensitive apps.
- Review web gateway categories for newly registered and uncategorized domains.
- Inventory your own apps that use pop-up based login; pop-ups train users to expect them.

### Phase 2 — Implement

1. **Roll out phishing-resistant MFA.** Enable FIDO2 security keys and passkeys in the IdP, then require them through an authentication strength policy for admins first, then all users. WebAuthn binds credentials to the relying party ID, so a fake window on another origin cannot obtain a valid assertion.
2. **Enforce device compliance.** Require compliant or managed devices for SaaS access so stolen passwords alone are insufficient.
3. **Deploy an enterprise password manager** and train users that "autofill did not offer my password" is a red flag.
4. **Filter newly registered domains** at the DNS resolver or secure web gateway (block or isolate domains younger than a threshold, such as 30 days).
5. **Prefer redirects in your own apps.** Use the OAuth authorization code flow with a top-level redirect and PKCE rather than pop-ups.

```javascript
// Start login with a full-page redirect (no pop-up) and PKCE
// base64url() is a small app helper that encodes bytes as unpadded base64url
async function login() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = base64url(new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  sessionStorage.setItem("pkce_verifier", verifier);
  const p = new URLSearchParams({
    response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT_URI,
    scope: "openid profile", code_challenge: challenge, code_challenge_method: "S256",
    state: base64url(crypto.getRandomValues(new Uint8Array(16)))
  });
  window.location.assign(`${AUTHORIZE_URL}?${p}`);
}
```

6. **Awareness content.** Teach that a genuine browser window can be moved outside the parent window and has its own taskbar/dock entry; a fake one cannot. Include BitB examples in phishing simulations.

### Phase 3 — Roll out

- **Pilot:** passkeys for IT and admins; NRD blocking in monitor mode.
- **Broad:** authentication strength policies per department; enforce NRD blocking.
- **Enforce:** disable SMS and voice methods for workforce accounts where policy allows.
- **Compatibility risks:** shared devices and kiosk users, legacy apps not supporting modern auth, recovery flows. **Rollback:** keep a temporary access pass process and break-glass accounts.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Passkey and security key rollout | Identity team | L |
| Conditional access device policies | Identity / endpoint engineering | M |
| Password manager deployment | IT operations | M |
| NRD and lookalike domain filtering | Network security | S |
| Awareness and simulations | Security awareness team | S |

## 7. Verification and testing

- **MFA coverage:** IdP report shows target percentage of users registered and required to use phishing-resistant methods.
- **Origin binding test:** in an authorized lab, confirm a WebAuthn credential registered for the real IdP cannot be used on a test origin (the browser refuses because the RP ID does not match).
- **Device compliance:** sign-in from an unmanaged test device is denied for protected apps.
- **Filtering:** request a known newly registered test domain through the gateway and confirm block or isolation.
- **Simulation:** run an authorized BitB-style simulation and track report rate versus credential submission rate.

## 8. Detection and monitoring

**Log sources:** IdP sign-in logs (Microsoft Entra ID SigninLogs, Okta System Log), secure web gateway and DNS logs, email security logs, user reports.

**Key signals:**
- Successful sign-ins with new device, unusual ASN or impossible travel shortly after a user visited an uncategorized domain.
- Token or session reuse from a different IP than the one that completed MFA.
- Clusters of visits to the same new domain from several users.

```kql
SigninLogs
| where ResultType == 0
| where RiskLevelDuringSignIn in ("medium", "high")
| extend Dev = tostring(DeviceDetail.deviceId)
| where isempty(Dev)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName,
          RiskLevelDuringSignIn, AuthenticationRequirement
```

**Expected false positives:** travel, new personal devices, VPN egress changes and mobile network IP churn.

## 9. Incident response playbook

1. **Triage:** confirm the phishing page (capture URL, screenshots) and identify users who visited or submitted.
2. **Contain:** revoke sessions and refresh tokens, reset passwords, require re-registration of MFA if methods were changed, and block the domain at email, DNS and proxy.
3. **Scope:** review IdP and SaaS logs for attacker sign-ins, consent grants, mailbox rules and data access.
4. **Eradicate:** remove malicious OAuth grants and mail rules; request takedown of the phishing domain.
5. **Recover:** restore normal access, move affected users to phishing-resistant MFA first.
6. **Lessons learned:** add the lure to awareness material and tune NRD and lookalike detection.

## 10. Implementation checklist

- [ ] Phishing-resistant MFA (FIDO2/passkeys) enabled and required for admins
- [ ] Authentication strength policy rolled out to all workforce users
- [ ] Conditional access requires compliant devices for SaaS
- [ ] Enterprise password manager deployed with origin-bound autofill
- [ ] Newly registered and lookalike domains blocked or isolated
- [ ] Own applications use redirect-based OAuth with PKCE
- [ ] BitB examples included in awareness and simulations
- [ ] Alerts on risky sign-ins without device ID
- [ ] Playbook includes token revocation and OAuth grant review

## 11. References

- W3C Web Authentication (WebAuthn) Level 2 specification
- FIDO Alliance passkey guidance
- CISA Implementing Phishing-Resistant MFA fact sheet
- NIST SP 800-63B Digital Identity Guidelines — authenticator assurance and verifier impersonation resistance
- OWASP Authentication Cheat Sheet
- IETF RFC 7636 Proof Key for Code Exchange; OAuth 2.0 for Browser-Based Apps (IETF draft)
- MITRE ATT&CK T1566 Phishing
