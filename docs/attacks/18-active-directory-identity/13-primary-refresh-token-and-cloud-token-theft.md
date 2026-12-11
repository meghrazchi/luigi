# Primary refresh token and cloud token theft

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Session cookie theft by infostealers](../24-browser-client-side/07-session-cookie-theft-by-infostealers.md), [Adversary-in-the-middle session theft for SaaS](../28-saas-collaboration/05-adversary-in-the-middle-session-theft-for-saas.md), [Golden SAML](../18-active-directory-identity/12-golden-saml.md), [Pass-the-ticket](../18-active-directory-identity/06-pass-the-ticket.md)
> **Standards:** MITRE ATT&CK T1528 / T1550.001 / T1539

## 1. Summary

Cloud identity platforms issue long-lived tokens after a successful sign-in: refresh tokens, session cookies and, on Windows devices joined or registered to Microsoft Entra ID, the Primary Refresh Token (PRT) that provides device-wide SSO. Anyone who steals and replays these tokens inherits the user's authenticated session, including the MFA and device-compliance claims baked into it, without ever seeing a password. The control that matters most is binding tokens to the device that obtained them (TPM-protected PRT keys plus Conditional Access Token Protection), backed by Continuous Access Evaluation and fast session revocation.

## 2. How the attack works

After a user signs in, Entra ID issues an access token (short-lived, typically about an hour), a refresh token (long-lived, used to get new access tokens) and browser session cookies. On Windows 10/11 devices that are Entra joined, hybrid joined or registered, the CloudAP plugin also obtains a PRT, which carries device identity and MFA claims and can mint tokens for any application silently.

In depth:
- **PRT theft from a device.** The PRT is held by LSASS and protected by a session key. On devices with a TPM 2.0, the session key is generated and kept in the TPM, so the PRT cannot be used on another device even if the PRT blob is copied. On devices without a usable TPM, or where an attacker has administrative access and can make the device sign requests on their behalf, derived artifacts (such as a signed PRT cookie for browser SSO) can be obtained and replayed while the device is reachable.
- **Refresh token and cookie theft.** Infostealer malware copies browser cookie stores and token caches (for example the Entra session cookies and application token caches of Office or developer tools), then replays them from attacker infrastructure. Adversary-in-the-middle phishing proxies capture the session cookie at sign-in.
- **Device code and consent abuse.** Phishing that lures users into completing a device code flow hands the attacker a refresh token for a public client. Illicit consent grants yield long-lived OAuth tokens for an attacker-controlled app.
- **Why MFA does not stop it.** The stolen token already contains the MFA claim. Replays look like non-interactive sign-ins from the same user.
- **Persistence.** With a refresh token or PRT-derived access, attackers can register new devices, add MFA methods, create app credentials or mailbox rules to survive password resets.

Real-world context: token theft is now one of the most common ways Microsoft 365 and other SaaS tenants are compromised after MFA rollout, driven by commodity infostealers and AiTM phishing kits.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User signs in with MFA on device"] --> B["Tokens issued: PRT, refresh token, session cookie"]
    B --> C["Malware, AiTM proxy or device code lure captures token"]
    C --> D["Token replayed from attacker host"]
    D --> E["Silent access to mail, files and admin portals"]
    E --> F["Persistence: new MFA method, app credential, mailbox rule"]
    P1["Phishing-resistant MFA and compliant device CA"] -.blocks.-> C
    P2["TPM-bound PRT and Credential Guard"] -.blocks.-> C
    P3["Token Protection conditional access"] -.blocks.-> D
    P4["Block device code flow"] -.blocks.-> C
    P5["Continuous Access Evaluation and revocation"] -.blocks.-> E
    D --> D1["Same session from new IP or ASN"]
    D --> D2["ID Protection anomalous token detection"]
    F --> D3["AuditLogs: security info or credential added"]
```

## 4. Threat model

- **Preconditions:** malware or administrative access on a user's device, a successful AiTM or device code phishing event, or a misconfigured client that stores tokens in readable form; tokens not bound to a device; Conditional Access that trusts any session once issued.
- **Assets at risk / impact:** mailboxes, OneDrive/SharePoint, Teams, Azure management plane and any app using Entra ID SSO; privileged role abuse if an admin's tokens are stolen; long persistence through refresh token lifetime and added authentication methods.
- **Affected environments:** Microsoft Entra ID tenants (Windows PRT, browser sessions, mobile and desktop apps), and equally other IdPs and SaaS platforms that issue bearer refresh tokens and cookies (Google Workspace, Okta, Salesforce).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Device | TPM 2.0 required for Entra join; PRT keys TPM-bound | Prevent | P1 |
| Device | Credential Guard and LSA protection (RunAsPPL) | Prevent | P1 |
| Device | EDR with infostealer and LSASS access protection | Prevent/Detect | P1 |
| Conditional Access | Require compliant or hybrid-joined device for sensitive apps | Prevent | P1 |
| Conditional Access | Token Protection (token binding) for supported apps | Prevent | P1 |
| Conditional Access | Block device code flow except for approved scenarios | Prevent | P1 |
| Authentication | Phishing-resistant authentication strength (FIDO2, Windows Hello for Business, certificate) | Prevent | P1 |
| Session | Continuous Access Evaluation enabled; sign-in frequency for admins | Prevent/Respond | P2 |
| Monitoring | ID Protection risk policies and token replay analytics | Detect | P1 |
| Response | Scripted session revocation, device disable and method review | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory devices by join type and TPM state; identify Entra-joined Windows devices without a hardware TPM or with software key storage.
- Review Conditional Access: which apps require compliant devices, which allow any device, whether device code flow and legacy authentication are blocked, and whether Token Protection or CAE is in use.
- Pull sign-in data for refresh token and PRT-based sign-ins (`IncomingTokenType`) to understand baseline volume per user and IP.
- Identify privileged users who sign in from unmanaged devices.

```cmd
:: On a sample Windows device: check join state and PRT
dsregcmd /status
:: Review: AzureAdJoined, DomainJoined, AzureAdPrt : YES,
:: AzureAdPrtUpdateTime, and the TpmProtected value in the Device State section
```

### Phase 2 — Implement

1. **Bind PRTs to hardware.** Require TPM 2.0 for new Entra-joined devices through Autopilot or procurement standards; replace or remediate devices that fall back to software keys.
2. **Protect LSASS.** Enable Credential Guard and LSA protection through Intune or GPO, and turn on the Attack Surface Reduction rule that blocks credential stealing from LSASS.

```powershell
# LSA protection (audit first, then enforce) - also configurable via Intune
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
  -Name 'RunAsPPL' -PropertyType DWord -Value 1 -Force
# Credential Guard is usually deployed via Intune Settings Catalog or
# the "Turn On Virtualization Based Security" GPO
```

3. **Require managed devices.** Create Conditional Access policies requiring a compliant or hybrid-joined device for Exchange Online, SharePoint Online, Teams and admin portals, starting in report-only mode.
4. **Enable Token Protection.** Add a Conditional Access session control "Require token protection for sign-in sessions" for supported applications and Windows desktop clients; extend coverage as Microsoft expands supported clients and platforms.
5. **Block device code flow.** Use the Conditional Access authentication flows condition to block device code flow for all users except a documented group with a business need.
6. **Phishing-resistant MFA.** Require an authentication strength of phishing-resistant MFA for admin roles and high-value users, which removes AiTM cookie capture at sign-in.
7. **Session controls.** Keep Continuous Access Evaluation enabled (do not disable it in Conditional Access) and set sign-in frequency for privileged roles.
8. **Revocation automation.** Script session revocation for incident response.

```powershell
Connect-MgGraph -Scopes 'User.RevokeSessions.All','Directory.AccessAsUser.All'
$upn = 'user@contoso.com'
Revoke-MgUserSignInSession -UserId $upn
# Disable a compromised device so its PRT can no longer be used
$dev = Get-MgDevice -Filter "displayName eq 'LAPTOP-1234'"
Update-MgDevice -DeviceId $dev.Id -AccountEnabled:$false
```

### Phase 3 — Roll out

- **Pilot:** run device compliance and Token Protection policies in report-only mode for IT and security staff; review the Conditional Access insights workbook for would-be failures.
- **Broad:** enforce for admins first, then high-value business units, then everyone; block device code flow tenant-wide with a small exception group.
- **Enforce:** all users require compliant devices and phishing-resistant MFA for sensitive apps; Token Protection enforced where supported.
- **Compatibility risks:** Token Protection supports only certain applications and platforms; unmanaged contractors and BYOD users will be blocked by device policies; some meeting-room or CLI tools rely on device code flow. **Rollback:** switch individual policies back to report-only or add a temporary exclusion group with an expiry date.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Device TPM and join posture | Endpoint / Intune team | M |
| Credential Guard and LSA protection | Endpoint team | M |
| Conditional Access policies | Identity team | M |
| Phishing-resistant MFA rollout | Identity team | L |
| Detection and hunting queries | SOC / detection engineering | S |
| Revocation automation | SOC / identity team | S |

## 7. Verification and testing

- `dsregcmd /status` on sample devices shows `AzureAdPrt : YES` and the device keys reported as TPM protected.
- Conditional Access What If and sign-in log details show the compliant-device, authentication strength and Token Protection policies applied to test users.
- Attempt a device code sign-in with a test account outside the exception group and confirm it is blocked with a Conditional Access failure in `SigninLogs`.
- Run `Revoke-MgUserSignInSession` for a test user and confirm CAE-capable clients lose access within minutes and others at next token refresh.
- In an authorized, in-scope red team exercise, confirm that replaying a test user's exported browser session from an unmanaged host is blocked or detected.

## 8. Detection and monitoring

**Log sources:** Entra ID `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, Entra ID Protection risk detections (`AADUserRiskEvents`), EDR alerts for LSASS access and infostealer behavior, Defender for Cloud Apps session data.

**Key signals:**
- The same `SessionId` or token used from a new IP, ASN or country shortly after an interactive sign-in elsewhere.
- Non-interactive sign-ins using `IncomingTokenType` of refresh token or PRT from IPs never seen for the user.
- ID Protection detections such as anomalous token, attacker in the middle, or possible attempt to access the PRT (from Defender for Endpoint).
- `AuditLogs` events adding authentication methods, registering devices or adding app credentials right after a suspicious sign-in.

```kql
let window = 1h;
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| where isnotempty(SessionId)
| summarize IPs = make_set(IPAddress, 10), Countries = make_set(Location, 5),
            First = min(TimeGenerated), Last = max(TimeGenerated)
            by SessionId, UserPrincipalName
| where array_length(Countries) > 1 and Last - First < window
| project UserPrincipalName, SessionId, IPs, Countries, First, Last
```

**Expected false positives:** VPN and mobile network changes, split-tunnel egress, travel, and cloud-hosted virtual desktops whose egress IPs differ from the user's location.

## 9. Incident response playbook

1. **Triage:** confirm replay by comparing session IDs, IPs and device details across interactive and non-interactive sign-ins; check EDR on the user's device for infostealer or LSASS access.
2. **Contain:** revoke all sessions and refresh tokens (`Revoke-MgUserSignInSession`), disable the affected device object in Entra ID, isolate the device in EDR, and block attacker IPs with Conditional Access named locations.
3. **Scope:** review `AuditLogs` and workload logs for actions taken with the stolen token: mailbox rules, file downloads, OAuth consents, new MFA methods, device registrations and role changes.
4. **Eradicate:** remove malicious authentication methods, devices, app credentials and mailbox rules; reimage the compromised device; reset the password if it may also have been captured.
5. **Recover:** re-register the user's MFA with a phishing-resistant method, re-enroll a clean device, and confirm normal sign-in patterns resume.
6. **Lessons learned:** extend Token Protection and compliant-device coverage to the abused application, and add the infostealer family to EDR hunting.

## 10. Implementation checklist

- [ ] Device inventory with TPM and join state; non-TPM devices remediated
- [ ] Credential Guard and LSA protection enabled
- [ ] EDR with LSASS protection and infostealer detection deployed
- [ ] Compliant or hybrid-joined device required for sensitive apps
- [ ] Token Protection enabled for supported apps
- [ ] Device code flow blocked except for an approved group
- [ ] Phishing-resistant authentication strength for admins
- [ ] Continuous Access Evaluation left enabled; sign-in frequency set for admins
- [ ] Session replay hunting query and ID Protection policies active
- [ ] Revocation and device disable script tested
- [ ] IR playbook covers persistence review in AuditLogs

## 11. References

- Microsoft Learn — Understand Primary Refresh Token (PRT)
- Microsoft Learn — Troubleshoot devices by using the dsregcmd command
- Microsoft Learn — Token protection in Microsoft Entra Conditional Access
- Microsoft Learn — Continuous access evaluation
- Microsoft Learn — Block authentication flows with Conditional Access (device code flow)
- Microsoft Learn — Token theft playbook (incident response playbooks)
- MITRE ATT&CK T1528 Steal Application Access Token, T1550.001 Application Access Token, T1539 Steal Web Session Cookie
