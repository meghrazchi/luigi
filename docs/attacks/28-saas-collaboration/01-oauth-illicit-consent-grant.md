# OAuth illicit consent grant

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [Malicious mailbox rules and forwarding](../28-saas-collaboration/02-malicious-mailbox-rules-and-forwarding.md), [Phishing](../12-social-engineering/01-phishing.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** MITRE ATT&CK T1528 Steal Application Access Token, T1550.001 Application Access Token, T1566.002 Spearphishing Link

## 1. Summary

An illicit consent grant tricks a user into approving a malicious or over-privileged OAuth application, which then receives delegated tokens to read mail, files or contacts through the platform's own APIs. No password is stolen and MFA is not bypassed, so resetting the password does not evict the attacker: the app keeps its refresh token until the grant is revoked. The control that matters most is restricting user consent to verified publishers and low-risk permissions, with an admin consent workflow for everything else.

## 2. How the attack works

Modern SaaS identity platforms (Microsoft Entra ID, Google Workspace, Salesforce, Slack and others) let users authorize third-party apps through OAuth 2.0. The user sees a consent screen listing requested scopes and clicks "Accept"; the platform then issues an access token and usually a long-lived refresh token to the app.

In depth:
- **The lure.** The attacker registers a multi-tenant app with a convincing name and logo ("Secure Document Viewer", "Mail Archive") and sends a link to the platform's genuine authorization endpoint. Because the URL and sign-in page are real, URL-inspection training and many email filters do not flag it.
- **Scopes that matter.** Delegated scopes such as `Mail.Read`, `Mail.Send`, `Files.Read.All`, `Contacts.Read` and `offline_access` (Microsoft Graph) or Gmail and Drive scopes (Google) give the app the user's data access for as long as the grant exists.
- **Persistence independent of credentials.** The grant survives password resets and MFA re-registration. Revoking the user's sessions does not necessarily remove the app's consent; the grant itself must be deleted.
- **Admin consent variant.** If a privileged user consents to application permissions (not delegated), the app gets tenant-wide access, for example to every mailbox.
- **Post-compromise use.** Attackers already in a tenant register or consent to apps as a backdoor, which survives account cleanup. Nation-state campaigns have used rogue OAuth apps for exactly this persistence.

It matters because default tenant settings historically let any user consent to any app requesting "low" permissions, and consent events are rarely reviewed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker registers convincing multi-tenant app"] --> B["Phishing link to real consent page"]
    B --> C["User approves requested scopes"]
    C --> D["Platform issues access and refresh tokens"]
    D --> E["App reads mail and files via API"]
    E --> F["Data exfiltration and persistence"]
    V["Publisher verification and app reputation"] -.blocks.-> A
    P["User consent limited to verified low-risk scopes"] -.blocks.-> C
    W["Admin consent workflow"] -.blocks.-> C
    R["Periodic grant review and app governance"] -.blocks.-> E
    CA["Conditional Access for workload and session"] -.blocks.-> F
    C --> D1["Consent to application audit alert"]
    E --> D2["Unusual API volume by new app alert"]
```

## 4. Threat model

- **Preconditions:** users are allowed to consent to third-party apps (at least for some scopes); a user is persuaded to click the link; the requested scopes are not blocked by policy.
- **Assets at risk / impact:** mailbox contents, files in OneDrive/SharePoint/Google Drive, contacts and calendars; ability to send mail as the user (follow-on BEC); tenant-wide data if an admin consents to application permissions; long-lived persistence that survives credential resets.
- **Affected environments:** Microsoft 365 / Entra ID, Google Workspace, Salesforce connected apps, Slack and Zoom marketplaces, GitHub OAuth apps, any IdP that issues delegated OAuth tokens to third parties.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Restrict user consent to verified publishers and low-impact permissions, or disable it | Prevent | P1 |
| Identity | Admin consent workflow with named reviewers | Prevent | P1 |
| Identity | Google Workspace API controls: block or limit unconfigured third-party apps | Prevent | P1 |
| Governance | Quarterly review of all OAuth grants and service principals | Detect | P2 |
| Governance | App governance / OAuth app policies in a CASB or SSPM | Detect | P2 |
| Monitoring | Alert on consent events, especially high-privilege scopes | Detect | P1 |
| Awareness | Teach users that consent screens are a risk decision | Prevent | P3 |
| Response | Runbook to revoke grants, disable service principal, purge tokens | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the current user consent setting (Entra: Enterprise applications > Consent and permissions; Google Admin: Security > Access and data control > API controls).
- Inventory every delegated grant and service principal; flag apps with mail, file or directory scopes, unverified publishers, few users, or recent creation.
- Identify which admins can grant tenant-wide consent and whether the admin consent workflow is enabled.

```powershell
Connect-MgGraph -Scopes "Directory.Read.All"
Get-MgOauth2PermissionGrant -All |
  Select-Object ClientId, ConsentType, PrincipalId, Scope |
  Export-Csv .\oauth-grants.csv -NoTypeInformation
Get-MgServicePrincipal -All |
  Select-Object Id, DisplayName, AppOwnerOrganizationId, VerifiedPublisher |
  Export-Csv .\service-principals.csv -NoTypeInformation
```

### Phase 2 — Implement

1. **Restrict user consent (Entra).** Allow consent only for verified publishers and permissions classified as low impact, using the built-in policy `microsoft-user-default-low`, or set no user consent at all.

```powershell
Connect-MgGraph -Scopes "Policy.ReadWrite.Authorization"
Update-MgPolicyAuthorizationPolicy -DefaultUserRolePermissions @{
  PermissionGrantPoliciesAssigned = @(
    "ManagePermissionGrantsForSelf.microsoft-user-default-low"
  )
}
# Use @() instead to disable user consent entirely
```

2. **Classify low-impact permissions** (Enterprise applications > Consent and permissions > Permission classifications) — typically only `openid`, `profile`, `email`, `offline_access`, `User.Read`.
3. **Enable the admin consent workflow** so users can request an app instead of being blocked silently; assign reviewers from security and IT, and set request expiry.
4. **Google Workspace.** In API controls, set unconfigured third-party apps to "Don't allow users to access any third-party apps" or allow only basic sign-in scopes, and mark approved apps as Trusted. Restrict high-risk Gmail and Drive scopes.
5. **Other platforms.** Salesforce: set connected apps to "Admin approved users are pre-authorized"; Slack: require app approval; GitHub: enable OAuth app access restrictions for the organization.
6. **Tighten admin consent.** Limit roles that can grant tenant-wide consent (Global Administrator, Privileged Role Administrator, Cloud Application Administrator, Application Administrator) and protect them with PIM and phishing-resistant MFA.
7. **App governance.** Enable OAuth app policies (Microsoft Defender for Cloud Apps app governance, or an SSPM) to flag rare apps with high-privilege scopes and auto-disable on high-risk signals.

### Phase 3 — Roll out

- **Pilot:** apply the restricted consent policy and admin workflow to IT staff first; measure request volume for a week.
- **Broad:** apply tenant-wide; pre-approve the apps that already have broad legitimate use from the Phase 1 inventory so users are not blocked.
- **Enforce:** move to "no user consent" if request volume is manageable; review grants quarterly.
- **Compatibility risks:** developer tools, scheduling apps and browser add-ins stop working for users until approved. **Rollback:** reassign the previous permission grant policy; already-approved grants are unaffected.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Grant inventory and risk triage | Identity / IAM team | M |
| Consent policy and permission classification | Identity / IAM team | S |
| Admin consent workflow and reviewer rota | IT service management | S |
| App governance policies | Security operations | M |
| Detection rules | SOC / detection engineering | S |
| User guidance on consent screens | Security awareness | S |

## 7. Verification and testing

- Read back the authorization policy and confirm the assigned grant policy is the low-impact one or empty.

```powershell
(Get-MgPolicyAuthorizationPolicy).DefaultUserRolePermissions.PermissionGrantPoliciesAssigned
```

- As a test user, attempt consent to an internal test app requesting `Mail.Read` from an unverified publisher; expect the "Need admin approval" prompt and a request in the workflow queue.
- In Google Workspace, confirm with a test account that an unlisted app requesting Drive scopes is blocked.
- Confirm a test consent event produces an alert in the SIEM within the expected latency.
- Re-run the Phase 1 export and confirm no new high-privilege grants appeared outside the approval process.

## 8. Detection and monitoring

**Log sources:** Entra `AuditLogs` (category ApplicationManagement), Microsoft 365 unified audit log, Google Workspace token and admin audit logs, Defender for Cloud Apps app governance alerts.

**Key signals:**
- "Consent to application" events, especially with `ConsentType` AllPrincipals or scopes including `Mail.*`, `Files.*.All`, `Directory.*`.
- New service principals from unverified publishers with few users.
- An app reading or sending mail at unusual volume shortly after consent.

```kusto
AuditLogs
| where OperationName == "Consent to application"
| extend App = tostring(TargetResources[0].displayName),
         User = tostring(InitiatedBy.user.userPrincipalName)
| mv-expand Prop = TargetResources[0].modifiedProperties
| where tostring(Prop.displayName) == "ConsentAction.Permissions"
| where tostring(Prop.newValue) has_any ("Mail.", "Files.", "Directory.", "full_access")
| project TimeGenerated, User, App, Permissions = tostring(Prop.newValue)
```

**Expected false positives:** legitimate productivity apps adopted by a team, admin-approved line-of-business apps, developer testing in non-production tenants.

## 9. Incident response playbook

1. **Triage:** identify the app (client ID, publisher, creation date), scopes, consenting users and consent type; check app activity in audit and Graph activity logs.
2. **Contain:** disable the service principal (`accountEnabled = false`) and delete its OAuth2 permission grants; in Google Workspace, block the app ID and revoke tokens for affected users.
3. **Scope:** review mailbox and file access by the app ID, mail sent by it, and any mailbox rules or forwarding created during the window.
4. **Eradicate:** remove the service principal, report the malicious app to the platform vendor, and block it tenant-wide.
5. **Recover:** revoke user sessions, remove any follow-on persistence, notify affected users and data owners; assess breach-notification obligations.
6. **Lessons learned:** tighten consent policy, add the lure pattern to email filters and awareness material, review why the alert did or did not fire.

## 10. Implementation checklist

- [ ] Current consent settings and all OAuth grants inventoried
- [ ] User consent limited to verified publishers and low-impact permissions, or disabled
- [ ] Low-impact permission classification defined
- [ ] Admin consent workflow enabled with named reviewers
- [ ] Google Workspace API controls block unconfigured high-risk apps
- [ ] Salesforce, Slack and GitHub app approval enforced
- [ ] Tenant-wide consent roles protected with PIM and phishing-resistant MFA
- [ ] App governance / SSPM OAuth policies active
- [ ] SIEM alert on consent events with high-privilege scopes
- [ ] Quarterly grant review scheduled
- [ ] Runbook to disable app, delete grants and revoke tokens tested

## 11. References

- Microsoft Learn — Configure how users consent to applications
- Microsoft Learn — Configure the admin consent workflow
- Microsoft Learn — Detect and remediate illicit consent grants
- Google Workspace Admin Help — Control which third-party and internal apps access Google Workspace data
- MITRE ATT&CK T1528 Steal Application Access Token
- IETF RFC 6749 The OAuth 2.0 Authorization Framework and RFC 9700 OAuth 2.0 Security Best Current Practice
- CISA SCuBA Microsoft 365 secure configuration baselines
