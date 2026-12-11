# Adversary-in-the-middle session theft for SaaS

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md), [Malicious mailbox rules and forwarding](../28-saas-collaboration/02-malicious-mailbox-rules-and-forwarding.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** MITRE ATT&CK T1557 Adversary-in-the-Middle, T1539 Steal Web Session Cookie, T1550.004 Use Alternate Authentication Material: Web Session Cookie, T1566.002 Spearphishing Link / CAPEC-94 Adversary in the Middle

## 1. Summary

Adversary-in-the-middle (AiTM) session theft places a reverse proxy between the user and the real identity provider sign-in page, so the user completes a genuine password-plus-MFA sign-in while the proxy captures the resulting session cookie. Replaying that cookie gives the attacker a fully authenticated session to Microsoft 365, Google Workspace or any SSO-connected SaaS app without ever needing the password or second factor again. Because one IdP session unlocks mail, files, chat and every federated app, a single phished click can become tenant-wide business email compromise and data theft. The control that matters most is phishing-resistant authentication (FIDO2 security keys, passkeys, Windows Hello for Business, certificate-based authentication), which is bound to the real origin and cannot be relayed; device-bound session controls and fast token revocation limit what a stolen cookie is worth.

## 2. How the attack works

The user follows a lure to a look-alike domain that transparently proxies the real sign-in page. Every request and response, including the MFA challenge, passes through the attacker's server, which keeps a copy of the session cookie the IdP issues at the end. Push, SMS and TOTP MFA all succeed normally, because the user is genuinely answering them; the factor is proven, but to the wrong party.

In depth:
- **Phishing-as-a-service kits.** Commodity AiTM kits sold as subscriptions provide hosted proxies, Microsoft and Google templates, CAPTCHA and bot filtering to evade scanners, and Telegram-style delivery of captured cookies. This lowered the skill bar dramatically; large campaigns since 2022 have hit thousands of organizations.
- **SaaS-specific blast radius.** The captured cookie is for the IdP, so it yields single sign-on into every connected app (mail, SharePoint/Drive, Slack, Salesforce, HR and finance systems). Attackers typically act within minutes: they read mail threads about payments, create inbox rules to hide replies, register their own MFA method, or consent an OAuth app for durable access.
- **Persistence after the cookie.** Adding an authenticator, registering a device, or granting an OAuth app converts a short-lived session into long-lived access that survives a password reset. This is why containment must revoke sessions and review authentication methods, not only reset the password.
- **Second-stage phishing.** Compromised mailboxes and chat accounts are then used to send internal or supplier-facing phishing that is far more convincing because it comes from a real, trusted account and thread.
- **Related token theft.** Infostealer malware that copies browser cookies, and theft of Entra primary refresh tokens from devices, produce the same end state (replayable session material) through a different route; the defenses overlap heavily.

Real-world context: Microsoft publicly documented a 2022 AiTM campaign against more than 10,000 organizations that pivoted directly into payment-fraud BEC, and multiple kits remain active. Proxy-based phishing is now the default way attackers defeat non-phishing-resistant MFA.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Lure email, chat or QR code"] --> B["Look-alike proxy domain"]
    B --> C["User completes real sign-in and MFA via proxy"]
    C --> D["Proxy captures IdP session cookie"]
    D --> E["Cookie replayed from attacker infrastructure"]
    E --> F["SSO into mail, files, chat and SaaS apps"]
    F --> G["Persistence: new MFA method, inbox rule, OAuth app"]
    G --> H["BEC fraud and data theft"]
    M1["Mail and URL filtering, Safe Links"] -.blocks.-> A
    M2["Phishing-resistant MFA FIDO2 and passkeys"] -.blocks.-> C
    M3["Compliant or managed device required"] -.blocks.-> E
    M4["Token protection and CAE location enforcement"] -.blocks.-> E
    M5["Protected MFA registration and consent policy"] -.blocks.-> G
    E --> D1["ID Protection risky sign-in and anomalous token alerts"]
    G --> D2["Alert on new inbox rule or MFA method after risky sign-in"]
```

## 4. Threat model

- **Preconditions:** users can satisfy sign-in with relayable factors (password plus push, SMS, voice or TOTP); Conditional Access or IdP policy does not require a managed or compliant device for SaaS access; sessions are not bound to the device; the user can be reached by a lure and reaches the proxy domain.
- **Assets at risk / impact:** every SaaS app behind the IdP; mailbox contents and payment workflows (BEC and invoice fraud); files in SharePoint, OneDrive, Google Drive; chat history; admin consoles if a privileged user is phished; downstream partners who receive phishing from the compromised account.
- **Affected environments:** Microsoft Entra ID with Microsoft 365, Google Workspace, Okta, Ping and other IdPs fronting SaaS; any web app whose session is a bearer cookie. Native clients with refresh tokens are affected by the token-theft variant.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Phishing-resistant MFA (FIDO2/passkeys, WHfB, CBA) via authentication strength | Prevent | P1 |
| Identity | Phishing-resistant MFA mandatory for all admin roles first | Prevent | P1 |
| Device | Require compliant or hybrid-joined device for SaaS access | Prevent | P1 |
| Session | Conditional Access token protection for supported clients | Prevent | P2 |
| Session | Continuous Access Evaluation with strict location enforcement | Prevent/Respond | P2 |
| Session | Sign-in frequency for high-risk apps and admin portals | Prevent | P2 |
| Identity | Protect security-info registration (require trusted location or compliant device) | Prevent | P1 |
| Email/Chat | URL rewriting and time-of-click detonation, lookalike domain blocking | Prevent | P2 |
| Detection | Risk-based CA on sign-in and user risk, SIEM correlation | Detect/Respond | P1 |
| Response | Automated session revocation and method review playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export authentication methods registration (Entra admin center, Authentication methods activity report) and measure what share of users and admins have a phishing-resistant method registered.
- List Conditional Access policies and identify which apps can be reached from unmanaged devices with only push or OTP MFA.
- Identify legacy or exempted accounts: break-glass, service accounts, shared mailboxes with sign-in enabled, vendors and contractors.
- For Google Workspace, review 2-Step Verification enforcement and whether security-key-only enforcement or Context-Aware Access is applied; for Okta, review authentication policies for phishing-resistant constraints.
- Confirm Entra ID Protection licensing and that SigninLogs, AADNonInteractiveUserSignInLogs and AuditLogs reach the SIEM.

### Phase 2 — Implement

1. **Roll out phishing-resistant credentials.** Enable FIDO2 security keys and passkeys (including device-bound passkeys in Microsoft Authenticator) in the Authentication methods policy; issue keys to admins first; enable Windows Hello for Business on managed Windows devices.
2. **Require phishing-resistant MFA authentication strength.** Start with directory roles, then expand to all users. Create policies in report-only mode first.

```powershell
# Microsoft Graph PowerShell: CA policy requiring phishing-resistant MFA for admin roles
Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"
$policy = @{
  displayName = "CA01 Admins require phishing-resistant MFA"
  state       = "enabledForReportingButNotEnforced"   # report-only first
  conditions  = @{
    applications = @{ includeApplications = @("All") }
    users = @{
      includeRoles = @("62e90394-69f5-4237-9190-012177145e10") # Global Administrator
      excludeUsers = @("<break-glass-object-id>")              # placeholder
    }
  }
  grantControls = @{
    operator = "OR"
    # Built-in "Phishing-resistant MFA" strength; confirm the ID in your tenant
    authenticationStrength = @{ id = "00000000-0000-0000-0000-000000000004" }
  }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $policy
```

3. **Require a managed device.** Add a Conditional Access policy with the grant control "Require device to be marked as compliant" or "Require Microsoft Entra hybrid joined device" for Office 365 and other SaaS apps; use app protection policies for mobile. A replayed cookie from attacker infrastructure then fails device evaluation.
4. **Bind sessions where supported.** Enable the session control "Require token protection for sign-in sessions" for the clients and resources Microsoft currently supports (check the current support list; coverage is narrower than all browsers and apps). Track browser device-bound session credentials as they mature.
5. **Enable Continuous Access Evaluation** and, for sensitive apps, set CAE to strictly enforce location policies so tokens used from an IP outside named locations are rejected in near real time.
6. **Set sign-in frequency** (for example, every 4–12 hours) and disable persistent browser sessions for admin portals and finance apps.
7. **Protect registration of security info.** Create a CA policy on the user action "Register security information" requiring a compliant device or trusted network, so a phished session cannot silently add a new authenticator.
8. **Risk-based policies.** Require phishing-resistant reauthentication on medium or high sign-in risk, and secure password change plus session revocation on high user risk.
9. **Other IdPs.** In Google Workspace enforce 2-Step Verification with security keys only for admins and high-risk users, and use Context-Aware Access levels for device posture. In Okta, require a phishing-resistant possession factor (FastPass or FIDO2) in authentication policies.
10. **Mail and chat filtering.** Enable Safe Links (or equivalent time-of-click URL protection) for email and Teams, and block newly registered and lookalike domains at the secure web gateway.

### Phase 3 — Roll out

- **Pilot:** IT and security staff and all privileged roles; run every new CA policy in report-only mode for 1–2 weeks and review the "What If" tool and report-only results in sign-in logs.
- **Broad:** expand by department, prioritizing finance, executives, HR and help desk; provide self-service passkey registration with a Temporary Access Pass for bootstrapping.
- **Enforce:** switch policies to On; remove SMS and voice from the allowed methods for users who have a phishing-resistant method.
- **Compatibility risks:** older devices without FIDO2 support, shared kiosks, unmanaged contractor laptops, and native clients not yet supported by token protection. **Rollback:** set the CA policy back to report-only; never exclude a whole group permanently — use time-bound exclusions tracked in a register. Always keep two excluded, monitored break-glass accounts.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| FIDO2/passkey rollout and key logistics | Identity team / end-user computing | L |
| Conditional Access policy set (strength, device, CAE, frequency) | Identity team | M |
| Device compliance baselines in Intune or MDM | Endpoint team | M |
| Registration protection and risk policies | Identity team | S |
| SIEM detections and SOAR revocation playbook | SOC / detection engineering | M |
| User awareness on proxy phishing | Security awareness | S |

## 7. Verification and testing

- **Coverage report:** the Authentication methods registration report shows target users with FIDO2, passkey, WHfB or CBA; track the percentage weekly.
- **Policy evaluation:** use the Conditional Access "What If" tool for a sample user, an unmanaged device and an outside location; expect the policy requiring phishing-resistant strength and compliant device to apply.
- **Sign-in log check:** for pilot users, confirm `AuthenticationDetails` show the passkey or FIDO2 method and that `ConditionalAccessStatus` is success with the intended policies applied.
- **Authorized simulation:** run an authorized, in-scope phishing simulation that uses a credential-harvest or AiTM-style landing page from the approved simulation platform; verify that users with phishing-resistant methods cannot complete sign-in through it and that alerts fire.
- **Registration protection:** from an unmanaged device, attempt to register a new authenticator for a test user and confirm it is blocked.
- **Revocation drill:** revoke sessions for a test user and confirm Exchange Online and SharePoint access ends within minutes (CAE-capable clients) and other apps at token expiry.

## 8. Detection and monitoring

**Log sources:** Entra SigninLogs and AADNonInteractiveUserSignInLogs, AuditLogs (method registration), Entra ID Protection risk detections, OfficeActivity or CloudAppEvents (mailbox and file actions), Google Workspace login and admin audit, Okta System Log, proxy and DNS logs.

**Key signals:**
- ID Protection risk detections such as "Attacker in the Middle", "Anomalous token" and "Unfamiliar sign-in properties".
- The same session or user appearing from two distant IPs or ASNs within minutes, especially a hosting provider immediately after an interactive MFA sign-in.
- A new MFA method, inbox rule, OAuth consent or mail-forwarding change shortly after a risky sign-in.
- Clicks on newly registered domains that host a Microsoft or Google sign-in page.

```kql
// Risky sign-in followed by inbox rule creation within 2 hours
let window = 2h;
let risky = SigninLogs
| where TimeGenerated > ago(1d) and ResultType == 0
| where RiskLevelDuringSignIn in ("medium", "high")
    or RiskEventTypes_V2 has_any ("attackerinTheMiddle", "anomalousToken")
| project SigninTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName),
          IPAddress, RiskEventTypes_V2;
OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend UserPrincipalName = tolower(UserId)
| join kind=inner risky on UserPrincipalName
| where TimeGenerated between (SigninTime .. SigninTime + window)
| project SigninTime, RuleTime = TimeGenerated, UserPrincipalName,
          SigninIP = IPAddress, RuleIP = ClientIP, Operation, RiskEventTypes_V2
```

**Expected false positives:** travel and VPN egress changes, mobile carrier IP churn, users legitimately creating rules after sign-in, and authorized phishing simulations (exclude simulation infrastructure by IP or tag).

## 9. Incident response playbook

1. **Triage:** confirm the risky sign-in, identify the proxy domain from email or URL click logs, and list every user who clicked or signed in through it.
2. **Contain:** revoke all refresh tokens and sessions (Entra "Revoke sessions" or `Revoke-MgUserSignInSession`; Google "Reset sign-in cookies"; Okta clear user sessions), disable the account if activity continues, block the domain at mail, proxy and DNS layers.
3. **Remove persistence:** review and delete attacker-added authentication methods, registered devices, inbox rules, forwarding settings, mailbox delegates and OAuth consents; reset the password.
4. **Scope:** review mail items accessed (MailItemsAccessed where available), files downloaded or shared, messages sent internally and externally, and other SaaS apps reached via SSO during the attacker session window.
5. **Eradicate:** report the domain for takedown, purge the lure from all mailboxes and chats, and notify recipients of any onward phishing sent from the account.
6. **Recover:** re-enable the user with a phishing-resistant method enrolled, confirm with finance whether any payment changes were requested, and meet notification obligations for exposed data.
7. **Lessons learned:** move the affected population to phishing-resistant MFA and device requirements, and tune detections on the observed infrastructure.

## 10. Implementation checklist

- [ ] FIDO2 security keys and passkeys enabled in the Authentication methods policy
- [ ] All privileged roles require the phishing-resistant MFA authentication strength
- [ ] All users on a phishing-resistant method, with SMS and voice removed where possible
- [ ] Compliant or hybrid-joined device required for Microsoft 365 and key SaaS apps
- [ ] Token protection enabled for supported clients and resources
- [ ] Continuous Access Evaluation enabled, strict location enforcement for sensitive apps
- [ ] Sign-in frequency and no persistent browser session for admin and finance apps
- [ ] Security info registration restricted to compliant devices or trusted locations
- [ ] Sign-in risk and user risk Conditional Access policies enforced
- [ ] Equivalent controls in Google Workspace and Okta where used
- [ ] SIEM rule correlating risky sign-in with inbox rule, MFA method or consent changes
- [ ] Session revocation and persistence-removal playbook tested in a drill
- [ ] Break-glass accounts excluded, monitored and documented

## 11. References

- Microsoft Learn: Conditional Access authentication strengths
- Microsoft Learn: Token protection in Microsoft Entra Conditional Access
- Microsoft Learn: Continuous access evaluation
- Microsoft Learn: Microsoft Entra ID Protection risk detections
- Microsoft Security Blog: From cookie theft to BEC — AiTM phishing campaign analysis (2022)
- CISA: Implementing Phishing-Resistant MFA fact sheet
- NIST SP 800-63B Digital Identity Guidelines — Authentication and Lifecycle Management (verifier impersonation resistance)
- MITRE ATT&CK T1557, T1539, T1550.004
- CIS Microsoft 365 Foundations Benchmark — Microsoft Entra identity and Conditional Access sections
