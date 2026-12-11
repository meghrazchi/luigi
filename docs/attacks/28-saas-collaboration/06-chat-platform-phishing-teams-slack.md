# Chat platform phishing (Teams, Slack)

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md), [Adversary-in-the-middle session theft for SaaS](../28-saas-collaboration/05-adversary-in-the-middle-session-theft-for-saas.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [SaaS tenant misconfiguration](../28-saas-collaboration/08-saas-tenant-misconfiguration.md)
> **Standards:** MITRE ATT&CK T1566.003 Spearphishing via Service, T1534 Internal Spearphishing

## 1. Summary

Chat platform phishing delivers lures through Microsoft Teams, Slack and similar tools instead of email, using external federation, guest access, shared channels or a compromised internal account. Users trust chat far more than email, chat lacks most of the mature filtering that email has, and attackers use it to impersonate IT support, push malicious links or files, harvest MFA codes, or talk victims into launching remote-support tools. The control that matters most is restricting who outside the organization can start a chat (an allowlist of trusted partner domains or organizations instead of open federation), backed by time-of-click link protection, clear external-sender labeling and a help desk that never initiates contact over unverified chat.

## 2. How the attack works

By default many tenants allow any external Teams organization (and in some configurations unmanaged consumer accounts) to message users, and Slack users can receive Slack Connect invitations from other workspaces. An attacker creates a tenant or workspace whose display name looks official ("IT Help Desk", "Microsoft Security"), or takes over a real account, and starts a one-to-one chat with targets.

In depth:
- **Help desk impersonation.** A common pattern is email bombing a target with thousands of sign-up messages, then contacting them on Teams as "IT support" offering to fix it. The victim is guided to start a built-in remote assistance tool (for example Quick Assist) or to install a remote management tool, giving the attacker hands-on access that has led to ransomware deployment.
- **MFA code and credential harvesting.** Nation-state actors have used compromised Microsoft 365 tenants with security-themed names to message targets and ask them to approve or enter an MFA code shown in the authenticator app.
- **Malware delivery.** External chats have been used to send links or files that download loaders (for example DarkGate campaigns in 2023), bypassing email gateways entirely.
- **Account takeover pivot.** After an AiTM or token-theft compromise, the attacker uses the victim's real chat account for internal spearphishing; messages from a known colleague in an existing channel are rarely questioned.
- **Slack-specific routes.** Purchased session cookies or compromised accounts let attackers join a workspace and message IT staff directly; in one well-known 2021 breach an intruder used Slack to persuade support staff to issue an MFA token. Slack Connect DMs and shared channels extend the same trust to external organizations.

Why it matters: chat collapses the time between lure and action, carries implied internal legitimacy, and often sits outside the security team's email-centric phishing program and reporting workflow.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker tenant or workspace with official-looking name"] --> B["External chat or Slack Connect invite"]
    B --> C["User accepts chat"]
    C --> D["Pretext: IT support, security alert, shared file"]
    D --> E1["User clicks link or opens file"]
    D --> E2["User launches remote assistance tool"]
    D --> E3["User shares MFA code"]
    E1 --> F["Credential or session theft, malware"]
    E2 --> F
    E3 --> F
    F --> G["Internal spearphishing from trusted account"]
    C1["External access allowlist, consumer accounts off"] -.blocks.-> B
    C2["Admin approval for Slack Connect"] -.blocks.-> B
    C3["External sender labels and message request screen"] -.blocks.-> C
    C4["Safe Links and file scanning in chat"] -.blocks.-> E1
    C5["Remote tool allowlisting and Quick Assist control"] -.blocks.-> E2
    C6["Phishing-resistant MFA"] -.blocks.-> E3
    B --> D1["Alert on external chat from new domain to many users"]
    E2 --> D2["Alert on remote tool launch after external chat"]
```

## 4. Threat model

- **Preconditions:** external access or federation is open to any domain, unmanaged consumer accounts are allowed, or Slack Connect invitations are accepted without approval; users have not been told how real IT support contacts them; remote assistance tools are available to standard users; MFA can be relayed or approved remotely.
- **Assets at risk / impact:** user credentials and sessions, endpoints (via remote tools and malware), downstream ransomware, internal chat history and files, and trust in internal communication channels.
- **Affected environments:** Microsoft Teams (external access, guest access, shared channels), Slack (Slack Connect channels and DMs, guest accounts), Google Chat, Zoom Chat and other collaboration tools that allow cross-organization messaging.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Tenant | Teams external access restricted to allowlisted domains | Prevent | P1 |
| Tenant | Block chats with unmanaged Teams consumer accounts | Prevent | P1 |
| Tenant | Slack Connect: admin approval for invitations, restrict external DMs | Prevent | P1 |
| Tenant | Guest access scoped and reviewed, guest invitations limited to specific roles | Prevent | P2 |
| Content | Safe Links for Teams, attachment scanning in chat, ZAP for Teams where licensed | Prevent | P2 |
| Endpoint | Restrict Quick Assist and unapproved remote management tools | Prevent | P1 |
| Identity | Phishing-resistant MFA, number matching at minimum | Prevent | P1 |
| User | External labels, user reporting of suspicious chats to the SOC | Detect | P2 |
| Process | Help desk verification procedure and published contact channels | Prevent | P1 |
| Monitoring | Alerts on external chats, display-name impersonation, remote tool launch | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- In the Teams admin center, review **External access** (organizations allowed, unmanaged Teams accounts) and **Guest access**; record the current federation mode.
- Pull current settings with PowerShell: `Get-CsTenantFederationConfiguration` and `Get-CsExternalAccessPolicy`.
- In Slack (Enterprise Grid or Business+), review Slack Connect settings: who can send and accept invitations, whether admin approval is required, whether Slack Connect DMs are allowed, and the list of connected organizations.
- Inventory remote assistance and RMM tools in use and which are actually approved; check whether Quick Assist is present on managed endpoints.
- Review how the help desk contacts users today and whether that is published to staff.

### Phase 2 — Implement

1. **Switch Teams federation to an allowlist.** Allow only domains of partners you actively collaborate with, and block unmanaged consumer accounts both outbound and inbound.

```powershell
# Teams PowerShell (MicrosoftTeams module)
Connect-MicrosoftTeams
Get-CsTenantFederationConfiguration | Format-List AllowFederatedUsers, AllowedDomains, BlockedDomains, AllowTeamsConsumer, AllowTeamsConsumerInbound

# Allow federation only with named partner domains (placeholders)
$d1 = New-CsEdgeDomainPattern -Domain "partner-one.example"
$d2 = New-CsEdgeDomainPattern -Domain "partner-two.example"
$allow = New-CsEdgeAllowList -AllowedDomain $d1, $d2
Set-CsTenantFederationConfiguration -AllowFederatedUsers $true -AllowedDomains $allow

# Block chats with unmanaged Teams consumer accounts
Set-CsTenantFederationConfiguration -AllowTeamsConsumer $false -AllowTeamsConsumerInbound $false
```

2. **Scope by user where needed.** Use external access policies (`Set-CsExternalAccessPolicy`, `Grant-CsExternalAccessPolicy`) to restrict federation further for high-risk groups such as help desk, finance and executives, if your collaboration needs allow it.
3. **Guest access hygiene.** Limit who can invite guests (Entra external collaboration settings), require guests to satisfy MFA, and run periodic access reviews on guests in Teams.
4. **Slack Connect controls.** As an org owner or admin: require admin approval before Slack Connect channel invitations are accepted, restrict who can send or accept invitations, limit or disable Slack Connect DMs, allowlist trusted external organizations, and restrict file uploads from external organizations where the plan supports it. Enable session duration limits and SSO enforcement for the workspace.
5. **Link and file protection.** Enable Safe Links for Microsoft Teams in Defender for Office 365 and Safe Attachments for SharePoint, OneDrive and Teams; enable zero-hour auto purge for Teams messages where licensed. For Slack, integrate a CASB or DLP tool that scans links and files in messages.
6. **User reporting.** Enable the Teams setting that lets users report security concerns, route reported messages to the Defender submissions mailbox or SOC queue, and document the Slack equivalent (a report form or dedicated channel).
7. **Control remote assistance.** Remove or block Quick Assist where it is not the approved support tool (via Intune app control, AppLocker or WDAC), and block unapproved RMM tools; approved support tools should require the help desk to initiate from a ticket.
8. **Help desk procedure.** Publish that IT never initiates contact via external chat, never asks for MFA codes, and always references a ticket number; give users a known number or portal to verify contact.
9. **Phishing-resistant MFA and number matching** so that a code shared over chat is useless (see the AiTM session theft plan).

### Phase 3 — Roll out

- **Pilot:** collect the list of external domains actually used in the last 90 days from Teams audit data and confirm with business owners before switching to an allowlist.
- **Broad:** apply the allowlist tenant-wide, with a request process (form plus security review) for new partner domains; enable Slack Connect admin approval.
- **Enforce:** block consumer accounts, remove Quick Assist where not approved, and run awareness training that uses chat-based examples.
- **Compatibility risks:** blocked collaboration with customers or vendors who use open federation, broken shared channels, and support teams who relied on Quick Assist. **Rollback:** add a domain to the allowlist (minutes) rather than reopening federation; keep a documented exception register with expiry dates.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Teams federation allowlist and consumer block | Collaboration / M365 admin | S |
| Partner domain inventory and request process | Collaboration admin with business owners | M |
| Slack Connect and guest settings | Slack org admin | S |
| Safe Links, ZAP and user reporting | Email security / SOC | S |
| Remote tool control | Endpoint team | M |
| Help desk verification procedure and training | IT service desk / security awareness | S |

## 7. Verification and testing

- **Configuration:** `Get-CsTenantFederationConfiguration` shows `AllowedDomains` as an allowlist and `AllowTeamsConsumer` and `AllowTeamsConsumerInbound` as `False`; screenshot or export Slack Connect settings for the audit record.
- **Functional test:** from an authorized test tenant not on the allowlist, attempt to start a chat with a test user and confirm it is blocked; repeat from an allowlisted partner domain and confirm it works.
- **Slack test:** send a Slack Connect invitation from a test workspace and confirm it requires admin approval.
- **Link protection:** post a vendor-provided safe test URL in a Teams chat and confirm Safe Links rewrites and evaluates it at click time.
- **Remote tool control:** confirm Quick Assist or unapproved RMM tools are blocked on a pilot endpoint.
- **Authorized simulation:** run an authorized, in-scope chat phishing simulation (where your simulation platform supports Teams) and measure report rates.

## 8. Detection and monitoring

**Log sources:** Microsoft 365 unified audit log (Teams chat creation and membership events) via CloudAppEvents or OfficeActivity, Defender for Office 365 alerts, Slack audit logs API (Enterprise Grid), endpoint telemetry (DeviceProcessEvents), help desk tickets.

**Key signals:**
- A new external tenant or domain starting one-to-one chats with many users in a short time.
- External display names containing "help desk", "IT support", "security" or "Microsoft".
- A remote assistance tool started on an endpoint shortly after the user joined an external chat.
- Email-bombing volume spikes to a user followed by an external chat.

```kql
// External Teams chat followed by Quick Assist launch on the user's device within 60 min
// RawEventData field names vary by event; validate in your tenant before use
let ext = CloudAppEvents
| where Timestamp > ago(1d) and Application == "Microsoft Teams"
| where ActionType == "ChatCreated"
| extend Info = parse_json(RawEventData)
| where tostring(Info.ParticipantInfo.HasForeignTenantUsers) =~ "true"
| project ChatTime = Timestamp, AccountObjectId, AccountDisplayName;
DeviceProcessEvents
| where Timestamp > ago(1d) and FileName =~ "quickassist.exe"
| extend AccountObjectId = InitiatingProcessAccountObjectId
| join kind=inner ext on AccountObjectId
| where Timestamp between (ChatTime .. ChatTime + 60m)
| project ChatTime, LaunchTime = Timestamp, AccountDisplayName, DeviceName
```

**Expected false positives:** legitimate partner chats followed by genuine help desk sessions, internal staff who use Quick Assist for approved support, and multinational organizations with multiple tenants.

## 9. Incident response playbook

1. **Triage:** identify the external tenant, domain or Slack organization, the display name used and all users who received messages; determine whether any user clicked, ran a tool or shared a code.
2. **Contain:** add the domain to the Teams blocked list (or remove it from the allowlist), disconnect the Slack Connect organization, isolate any endpoint where a remote tool was launched, and revoke sessions for affected users.
3. **Eradicate:** remove installed remote tools and malware, delete or purge malicious messages where the platform allows, reset credentials, and remove any attacker-added MFA methods.
4. **Scope:** review endpoint telemetry for hands-on-keyboard activity, check for lateral movement and data access, and search for the same sender across other users.
5. **Recover:** restore endpoints from known-good state if needed, re-enable users with phishing-resistant MFA, and notify staff with a short description of the lure.
6. **Lessons learned:** tighten federation further, add the display-name pattern to detections, and reinforce the help desk contact procedure.

## 10. Implementation checklist

- [ ] Teams external access switched from open federation to a partner allowlist
- [ ] Unmanaged Teams consumer accounts blocked inbound and outbound
- [ ] External access policies restrict high-risk groups further where feasible
- [ ] Guest invitations limited to specific roles, guests reviewed periodically
- [ ] Slack Connect invitations require admin approval, external DMs restricted
- [ ] Safe Links for Teams and attachment scanning enabled
- [ ] Users can report suspicious chats, reports reach the SOC
- [ ] Quick Assist and unapproved RMM tools blocked or controlled
- [ ] Help desk contact and verification procedure published to all staff
- [ ] Phishing-resistant MFA and number matching enforced
- [ ] Detection for external chat followed by remote tool launch deployed
- [ ] Partner domain request and exception process documented with expiry

## 11. References

- Microsoft Learn: Manage external meetings and chat with people and organizations using Microsoft identities (Teams external access)
- Microsoft Learn: Set-CsTenantFederationConfiguration and Set-CsExternalAccessPolicy cmdlet references
- Microsoft Learn: Safe Links in Microsoft Defender for Office 365 (Teams protection)
- Microsoft Security Blog: Midnight Blizzard conducts targeted social engineering over Microsoft Teams (2023)
- Microsoft Security Blog: Threat actors misuse Quick Assist in social engineering attacks (2024)
- Slack Help Center: Manage Slack Connect settings and approvals for your organization
- CISA SCuBA Microsoft Teams Secure Configuration Baseline
- CIS Microsoft 365 Foundations Benchmark — Microsoft Teams section
- MITRE ATT&CK T1566.003, T1534
