# SaaS tenant misconfiguration

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Security misconfiguration](../17-other/08-security-misconfiguration.md), [Public sharing link exposure](../28-saas-collaboration/03-public-sharing-link-exposure.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Malicious mailbox rules and forwarding](../28-saas-collaboration/02-malicious-mailbox-rules-and-forwarding.md), [Chat platform phishing (Teams, Slack)](../28-saas-collaboration/06-chat-platform-phishing-teams-slack.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** CWE-1188 Initialization of a Resource with Insecure Default / MITRE ATT&CK T1562.008 Disable or Modify Cloud Logs, T1556.009 Conditional Access Policies, T1078.004 Cloud Accounts

## 1. Summary

SaaS tenant misconfiguration is any insecure setting in a Microsoft 365, Google Workspace, Salesforce, Slack or similar tenant: MFA not enforced, legacy authentication allowed, anonymous sharing open, unrestricted app consent, too many global admins, or audit logging off. In the shared-responsibility model the vendor secures the platform but the customer owns these settings, and defaults often favor convenience. The control that matters most is a defined secure baseline (CIS Benchmark or CISA SCuBA) that is assessed automatically and continuously, with drift alerts and change control on the settings that matter.

## 2. How the attack works

Attackers rarely need a SaaS vulnerability; they use the tenant exactly as configured. A tenant with weak settings turns ordinary credential compromise into a full breach and leaves defenders without logs to investigate.

In depth:
- **Weak authentication.** No MFA on some accounts, legacy protocols (basic authentication, SMTP AUTH) that bypass Conditional Access, or MFA exclusions that grew over time. The 2024 wave of data theft from customer Snowflake tenants succeeded largely against accounts without MFA using credentials from infostealers.
- **Over-broad sharing defaults.** "Anyone" links as the default, external sharing to any domain, public Salesforce Experience Cloud or ServiceNow knowledge pages exposing records to unauthenticated guest users. Researchers have repeatedly found sensitive records exposed this way without any hacking.
- **Open app and integration settings.** Users can consent to any OAuth app, register applications, or install chat apps; external federation in Teams or Slack is open to everyone.
- **Privilege sprawl.** Many permanent global or super admins, admins without phishing-resistant MFA, and service accounts with admin roles.
- **Mail flow weaknesses.** Automatic external forwarding allowed, missing SPF/DKIM/DMARC enforcement, permissive transport rules.
- **Logging gaps.** Unified audit log or mailbox auditing disabled, short retention, or logs not exported, so incidents cannot be scoped.
- **Drift.** Settings are hardened once and then loosened by troubleshooting, new feature defaults, or a compromised admin who weakens Conditional Access or disables logging.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Insecure default or drifted tenant setting"] --> B["Attacker obtains a credential or finds a public page"]
    B --> C["Legacy auth or MFA gap allows sign-in"]
    B --> D["Anonymous sharing or guest page exposes data"]
    C --> E["Over-broad consent, admin roles or forwarding used"]
    E --> F["Persistence and data theft"]
    F --> G["Missing audit logs hide scope"]
    S1["Baseline from CIS or CISA SCuBA"] -.blocks.-> A
    S2["MFA everywhere, legacy auth blocked"] -.blocks.-> C
    S3["Sharing limited to authenticated and expiring links"] -.blocks.-> D
    S4["Consent restricted, few PIM-managed admins, forwarding off"] -.blocks.-> E
    S5["Audit logging on and exported to SIEM"] -.blocks.-> G
    A --> M1["Continuous SSPM or ScubaGear assessment"]
    E --> M2["Alert on changes to CA policies and audit settings"]
```

## 4. Threat model

- **Preconditions:** the tenant has settings that deviate from a secure baseline, no continuous assessment exists, and admin changes are not reviewed or alerted on.
- **Assets at risk / impact:** all data in the tenant (mail, files, CRM records, chat), identity of every user, the organization's ability to investigate incidents, and compliance with regulations that require access control and logging.
- **Affected environments:** Microsoft 365 and Entra ID, Google Workspace, Salesforce, ServiceNow, Slack, Zoom, Atlassian Cloud, Workday, Snowflake and other SaaS with tenant-level administration.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Adopt CIS Benchmark or CISA SCuBA baseline per SaaS platform | Prevent | P1 |
| Assessment | Automated baseline scans (ScubaGear, ScubaGoggles, SSPM, Secure Score) | Detect | P1 |
| Identity | MFA for all users, phishing-resistant for admins, legacy auth blocked | Prevent | P1 |
| Identity | Few permanent admins, just-in-time elevation with PIM | Prevent | P1 |
| Apps | User consent and app registration restricted | Prevent | P1 |
| Sharing | External sharing limited, anonymous links off or expiring | Prevent | P1 |
| Mail | Automatic external forwarding off, SMTP AUTH off, DMARC enforced | Prevent | P2 |
| Logging | Unified audit log and mailbox auditing on, exported to SIEM | Detect | P1 |
| Change control | Configuration as code and drift detection (for example Microsoft365DSC) | Detect | P2 |
| Monitoring | Alerts on changes to CA policies, audit settings, admin roles | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every SaaS tenant (production, test, acquired companies) and its admin accounts.
- Run CISA ScubaGear against Microsoft 365 and ScubaGoggles against Google Workspace; for other platforms use an SSPM product or the vendor's health check (for example Salesforce Health Check).
- Review Microsoft Secure Score recommendations and Google Workspace security health page.
- Count permanent privileged role holders and list accounts without MFA or with MFA exclusions.

```powershell
# CISA ScubaGear assessment of Microsoft 365 (read-only, produces an HTML/JSON report)
Install-Module -Name ScubaGear -Scope CurrentUser
Initialize-SCuBA          # installs dependencies such as OPA and required modules
Invoke-SCuBA -ProductNames aad, defender, exo, sharepoint, teams, powerplatform `
             -OutPath "C:\ScubaResults"
```

```powershell
# Spot checks for common high-impact settings
Connect-ExchangeOnline
Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled
Get-OrganizationConfig  | Format-List AuditDisabled
Get-TransportConfig     | Format-List SmtpClientAuthenticationDisabled
Get-HostedOutboundSpamFilterPolicy | Format-List Name, AutoForwardingMode
Connect-SPOService -Url "https://<tenant>-admin.sharepoint.com"   # placeholder tenant
Get-SPOTenant | Format-List SharingCapability, DefaultSharingLinkType, RequireAnonymousLinksExpireInDays
```

### Phase 2 — Implement

1. **Adopt a baseline** per platform: CIS Microsoft 365 Foundations Benchmark or CISA SCuBA M365 baselines; CIS Google Workspace Foundations Benchmark or SCuBA Google Workspace baselines; vendor hardening guides for Salesforce, Slack and others. Document accepted deviations with an owner and expiry.
2. **Identity.** Enforce MFA for all users through Conditional Access (or Security Defaults for small tenants), block legacy authentication with a Conditional Access policy on "Exchange ActiveSync clients" and "Other clients", require phishing-resistant MFA for admins, and use Privileged Identity Management for just-in-time roles. Keep two to four Global Administrators plus monitored break-glass accounts.
3. **Apps.** Restrict user consent and app registration.

```powershell
Connect-MgGraph -Scopes "Policy.ReadWrite.Authorization"
Update-MgPolicyAuthorizationPolicy -DefaultUserRolePermissions @{
  AllowedToCreateApps          = $false
  AllowedToCreateSecurityGroups = $false
}
# Restrict user consent: set PermissionGrantPoliciesAssigned to a low-impact policy
# (or none) via the Entra admin center "Consent and permissions" page
```

4. **Sharing.** Limit SharePoint and OneDrive external sharing and default links.

```powershell
Set-SPOTenant -SharingCapability ExternalUserSharingOnly `
              -DefaultSharingLinkType Internal `
              -RequireAnonymousLinksExpireInDays 30
```

5. **Mail.** Disable SMTP AUTH and automatic external forwarding; turn on auditing.

```powershell
Set-TransportConfig -SmtpClientAuthenticationDisabled $true
Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
Set-OrganizationConfig -AuditDisabled $false
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true
```

6. **Google Workspace.** Enforce 2-Step Verification, disable less secure app access where still applicable, restrict Drive external sharing and link defaults, restrict third-party app access, and enable alert center rules.
7. **Other SaaS.** Salesforce: review guest user profile permissions and sharing for Experience Cloud sites, enforce MFA. ServiceNow: review public knowledge base and widget access controls. Slack: enforce SSO, session duration, Slack Connect approval.
8. **Logging.** Export audit logs to the SIEM (Microsoft Sentinel connectors, Google Workspace log export) with retention that meets investigation needs.
9. **Configuration as code.** Capture desired state with Microsoft365DSC or a comparable tool, store it in version control, and run scheduled drift comparisons; require change tickets for tenant settings.

### Phase 3 — Roll out

- **Pilot:** apply identity changes (legacy auth block, MFA) in report-only mode and review sign-ins that would be blocked; notify owners of service accounts and devices that use SMTP AUTH.
- **Broad:** apply sharing and consent restrictions with communication to users about the new request process; fix the highest-severity ScubaGear failures first.
- **Enforce:** turn policies on, schedule weekly baseline scans, and treat new failures as tickets with SLAs.
- **Compatibility risks:** multifunction printers and line-of-business apps using SMTP AUTH or basic auth, partner collaboration relying on anonymous links, and apps that need user consent. **Rollback:** per-mailbox SMTP AUTH exceptions (`Set-CASMailbox -SmtpClientAuthenticationDisabled $false`), scoped sharing exceptions per site, and admin consent for specific apps instead of reopening tenant-wide settings.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Baseline selection and deviation register | Security architecture | S |
| ScubaGear/ScubaGoggles/SSPM scanning | Security engineering | S |
| Identity hardening (MFA, legacy auth, PIM) | Identity team | M |
| Sharing, mail and app settings | M365 / Workspace admins | M |
| Non-Microsoft SaaS hardening | Application owners with security | L |
| Log export and detection rules | SOC / detection engineering | M |
| Configuration as code and drift detection | Platform engineering | M |

## 7. Verification and testing

- **Baseline score:** ScubaGear and ScubaGoggles reports show all "Shall" requirements passing or documented as accepted deviations; Secure Score trends upward.
- **Spot checks:** rerun the Exchange and SharePoint commands in Phase 1 and confirm the expected values (`UnifiedAuditLogIngestionEnabled : True`, `SmtpClientAuthenticationDisabled : True`, `AutoForwardingMode : Off`).
- **Legacy auth:** sign-in logs show no successful sign-ins with legacy client apps after enforcement.
- **Sharing:** a test user cannot create an "Anyone" link (or it carries the expected expiry).
- **Consent:** a test user cannot register an app or consent to an unverified app.
- **Drift:** change a non-critical setting in a test tenant and confirm the drift job reports it.
- **Authorized external review:** commission an authorized, in-scope SaaS configuration review for platforms without automated tooling.

## 8. Detection and monitoring

**Log sources:** Entra AuditLogs and SigninLogs, Microsoft 365 unified audit log (CloudAppEvents or OfficeActivity), Google Workspace admin audit log, Salesforce Setup Audit Trail, Slack audit logs, SSPM drift alerts.

**Key signals:**
- Changes to Conditional Access policies, authentication methods policy, or authorization policy.
- Audit logging disabled or mailbox auditing bypass configured.
- New Global Administrator or privileged role assignments outside PIM.
- Sharing settings loosened, external forwarding enabled, federation opened.

```kql
// High-impact tenant configuration changes in Entra ID and Exchange Online
let entra = AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName in ("Update conditional access policy", "Delete conditional access policy",
    "Update authorization policy", "Add member to role", "Set domain authentication")
| project TimeGenerated, Source = "Entra", OperationName,
          Actor = tostring(InitiatedBy.user.userPrincipalName), Result;
let exo = OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("Set-AdminAuditLogConfig", "Set-OrganizationConfig",
    "Set-HostedOutboundSpamFilterPolicy", "Set-TransportConfig", "Set-MailboxAuditBypassAssociation")
| project TimeGenerated, Source = "Exchange", OperationName = Operation,
          Actor = UserId, Result = tostring(ResultStatus);
union entra, exo
| order by TimeGenerated desc
```

**Expected false positives:** planned changes by the identity and messaging teams (correlate with change tickets), PIM-activated admins performing routine work, and automated configuration-as-code pipelines (allowlist their service principals).

## 9. Incident response playbook

1. **Triage:** determine whether a dangerous setting was a long-standing gap or a recent change; if recent, identify the actor, their sign-in and whether the account is compromised.
2. **Contain:** revert the setting immediately (from the configuration-as-code baseline where available); if an admin account is suspected, revoke its sessions and remove role assignments.
3. **Scope:** use audit logs to establish what the gap exposed: sign-ins via legacy auth, anonymous link access, forwarded mail, consented apps, guest page access in other SaaS.
4. **Eradicate:** remove attacker-created artifacts (apps, rules, admin assignments, guests), and close the root cause (for example remove the MFA exclusion).
5. **Recover:** confirm the tenant passes the baseline scan, rotate any secrets exposed, and handle notification duties for exposed data.
6. **Lessons learned:** add an alert for that setting, add it to the drift-detected set, and tighten change control for the admin role that made it.

## 10. Implementation checklist

- [ ] All SaaS tenants inventoried with owners and admin lists
- [ ] Baseline adopted per platform (CIS Benchmark or CISA SCuBA) with deviation register
- [ ] ScubaGear, ScubaGoggles or SSPM scans scheduled weekly
- [ ] MFA enforced for all users, phishing-resistant MFA for admins
- [ ] Legacy authentication and SMTP AUTH blocked
- [ ] Permanent Global Administrators limited, PIM used for elevation
- [ ] User consent and app registration restricted
- [ ] External sharing restricted, anonymous links off or expiring
- [ ] Automatic external forwarding disabled
- [ ] Unified audit log and mailbox auditing on, logs exported to SIEM
- [ ] Non-Microsoft SaaS (Salesforce, ServiceNow, Slack) guest and sharing settings reviewed
- [ ] Configuration as code with drift detection in place
- [ ] Alerts on changes to CA policies, audit settings and admin roles

## 11. References

- CIS Microsoft 365 Foundations Benchmark
- CIS Google Workspace Foundations Benchmark
- CISA Secure Cloud Business Applications (SCuBA) Microsoft 365 and Google Workspace baselines, ScubaGear and ScubaGoggles
- CISA BOD 25-01 Implementing Secure Practices for Cloud Services
- Microsoft Learn: Microsoft Secure Score and Microsoft 365 security baselines
- Microsoft365DSC documentation
- Salesforce Security Guide — Health Check and guest user security
- NIST SP 800-53 Rev. 5 — CM-2 Baseline Configuration, CM-6 Configuration Settings, AU-2 Event Logging
- MITRE ATT&CK T1562.008, T1556.009, T1078.004
