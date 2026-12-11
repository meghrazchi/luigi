# Insider threat

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Logic bomb](../11-malware-endpoint/09-logic-bomb.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Rogue access point](../13-wireless/06-rogue-access-point.md)
> **Standards:** CWE-269 (Improper Privilege Management) / MITRE ATT&CK T1078 (Valid Accounts), T1052 (Exfiltration Over Physical Medium), T1485 (Data Destruction) / NIST SP 800-53 PS and AC families

## 1. Summary

An insider threat is a trusted user — employee, contractor or partner — who misuses legitimate access to steal, sabotage or leak, whether maliciously or through negligence. Because insiders already hold credentials and knowledge, perimeter defenses do not apply, and damage ranges from data theft before departure to deliberate sabotage. The control that matters most is least privilege with separation of duties enforced by technical controls (PAM, two-person approval) and fast, HR-driven deprovisioning, backed by behavioral monitoring.

## 2. How the attack works

A trusted user misuses legitimate access. Malicious insiders may bulk-download customer data or source code before resigning, sell access, plant logic bombs or destroy backups after a dispute, or abuse admin rights to grant themselves extra permissions. Negligent insiders leak data through personal cloud storage, misdirected email or lost removable media. Because insiders already have access, they bypass perimeter defenses, and their activity often looks like normal work until volume, timing or scope departs from their baseline. Departing users whose accounts are not disabled promptly retain access after they leave.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Trusted user with legitimate access"] --> A2["Accumulates excess privileges over time"]
    A2 --> A3["Bulk access or download of sensitive data"]
    A3 --> A4["Exfiltration via USB, personal cloud or email"]
    A2 --> A5["Unilateral production or finance change"]
    A5 --> A6["Sabotage or fraud"]
    A1 --> A7["Departs but account stays active"]
    C1["Quarterly access reviews and JML automation"] -.blocks.-> A2
    C2["DLP and removable-media control"] -.blocks.-> A4
    C3["PAM vault with JIT and session recording"] -.blocks.-> A5
    C4["Two-person approval and separation of duties"] -.blocks.-> A6
    C5["HR-driven SCIM deprovisioning and token revocation"] -.blocks.-> A7
    D1["Detect: UEBA anomalies, FileDownloaded spikes, 6416"] -.monitors.-> A3
    D2["Detect: off-hours privileged sessions, departing-user watchlist"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** user holds access beyond job need; no two-person control on critical actions; weak monitoring; slow offboarding.
- **Assets at risk / impact:** customer data, intellectual property, financial assets (fraud), production availability (sabotage), regulatory exposure and reputation.
- **Affected environments:** all — SaaS (M365, Google Workspace, Salesforce), source repositories, cloud consoles, on-premises file shares, finance and HR systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | HR-driven joiner/mover/leaver via SCIM; immediate disable and session/token revocation | Prevent | P1 |
| Privilege | PAM vault with JIT checkout and session recording (CyberArk, BeyondTrust, Entra PIM) | Prevent | P1 |
| Process | Two-person approval for production changes; separation of duties in finance/admin | Prevent | P1 |
| Governance | Quarterly access reviews (Entra ID Access Reviews, SailPoint) | Prevent | P1 |
| Data | DLP and removable-media control via GPO/Intune | Prevent | P2 |
| Monitoring | UEBA (Sentinel UEBA, Splunk UBA), audit logging, departing-user watchlist | Detect | P1 |
| Response | Joint HR/Legal/Security insider-risk process | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify crown-jewel data and systems and who can access them; flag users with access outside their role.
- Measure offboarding: compare HR termination timestamps to account-disable timestamps across IdP and key SaaS.
- Identify single-person control points (production deploys, payment approval, privilege grants).
- Check audit logging coverage: object access, M365 unified audit log, repository audit logs, removable-media events.
- Establish privacy, legal and works-council requirements for monitoring before deployment.

### Phase 2 — Implement

1. **PAM and JIT.** Put privileged access behind a PAM vault with session recording and JIT checkout (CyberArk, BeyondTrust, Entra PIM); remove standing admin roles.
2. **Two-person approval for production changes** (branch protection with required reviewers, change-approval workflows).

```json
{
  "required_pull_request_reviews": {
    "required_approving_review_count": 2,
    "require_code_owner_reviews": true,
    "dismiss_stale_reviews": true,
    "require_last_push_approval": true
  },
  "enforce_admins": true,
  "required_status_checks": { "strict": true, "contexts": ["ci"] },
  "restrictions": null
}
```

3. **Separation of duties** in finance and admin roles: no single user can create and approve a payment or grant themselves access. Configure SoD rules in the ERP and IGA tool.
4. **Automated JML.** HR-driven SCIM provisioning so termination disables accounts and revokes sessions/tokens immediately.

```powershell
# Leaver step (Microsoft Graph PowerShell): disable and revoke sessions
Connect-MgGraph -Scopes "User.ReadWrite.All"
Update-MgUser -UserId $upn -AccountEnabled:$false
Revoke-MgUserSignInSession -UserId $upn
```

5. **Access reviews** quarterly for privileged roles and sensitive apps (Entra ID Access Reviews, SailPoint).
6. **DLP and removable media.** Deploy DLP for sensitive labels and block or audit removable storage via GPO/Intune (Removable Storage Access policies; enable "Audit PNP Activity" for event 6416).
7. **UEBA.** Enable Microsoft Sentinel UEBA or Splunk UBA; feed HR signals (resignation notice, performance actions) into a departing-user watchlist under an approved privacy process.

### Phase 3 — Roll out

- **Pilot:** PAM and access reviews for one privileged group; DLP in audit mode.
- **Broad:** expand PAM to all admins; enable DLP blocking for highest-sensitivity labels.
- **Enforce:** JML SLA measured monthly; SoD conflicts blocked at provisioning.
- **Compatibility risks:** two-person approval slows emergency fixes (define break-glass with after-the-fact review); DLP false positives frustrate users. Rollback: DLP policies back to audit mode per rule.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| PAM and JIT rollout | IAM team | L |
| JML automation from HR system | IAM + HR systems | M |
| Access reviews | IGA / application owners | M |
| SoD rules in finance systems | Finance systems / internal audit | M |
| DLP and removable-media control | Data protection / endpoint team | M |
| UEBA and insider-risk process | SOC + HR + Legal | M |

## 7. Verification and testing

- Access-review completion reports are on file for each cycle.
- An audit comparing HR termination timestamps with account-disable timestamps shows deprovisioning within SLA.
- Test leaver: process a test termination and verify disable and token revocation in IdP and key SaaS within the SLA.
- Attempt to merge to a protected branch with one approval (test repo) and confirm it is blocked; attempt a self-approved payment in a test ERP tenant and confirm SoD block.
- Insert a test USB device on a pilot machine and confirm event 6416 and DLP block/audit.

```kusto
// KQL: leavers whose accounts were disabled later than 4 hours after HR termination
HRTerminations_CL
| join kind=inner (AuditLogs
    | where OperationName == "Disable account"
    | extend UPN = tostring(TargetResources[0].userPrincipalName)
    | project DisabledAt = TimeGenerated, UPN) on $left.UPN_s == $right.UPN
| extend LagHours = datetime_diff('hour', DisabledAt, TerminationTime_t)
| where LagHours > 4
```

## 8. Detection and monitoring

- **Log sources:** Windows Security log (object access 4663, PnP 6416), M365 unified audit log, repository audit logs, PAM session logs, DLP, UEBA, HR feed.
- **Key signals:** mass file access or downloads (4663, M365 `FileDownloaded` / `FileSyncDownloadedFull` spikes), removable-device events (6416), off-hours privileged sessions, activity by accounts flagged as departing, self-granted permissions.

```kusto
// KQL: SharePoint/OneDrive download spike for users on departing watchlist
let departing = _GetWatchlist('DepartingUsers') | project UPN = tostring(SearchKey);
OfficeActivity
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")
| where UserId in (departing)
| summarize Files = count() by UserId, bin(TimeGenerated, 1h)
| where Files > 200
```

- **Expected false positives:** OneDrive sync of a new device, legitimate project handover, backups or migrations run under user accounts.

## 9. Incident response playbook

1. **Triage:** validate the signal with the user's manager context and baseline; involve HR and Legal early; preserve evidence under legal hold.
2. **Contain:** depending on severity, restrict access, revoke sessions and tokens, block removable media and external sharing for the user; for sabotage, freeze privileged accounts.
3. **Eradicate:** remove planted artifacts (scheduled jobs, backdoor accounts, logic bombs); review changes made by the user.
4. **Recover:** restore data/services from backups; request return or deletion of exfiltrated data through Legal.
5. **Lessons learned:** close the access or process gap exploited; tune UEBA thresholds; update JML and SoD rules.

## 10. Implementation checklist

- [ ] Crown-jewel data and access holders identified
- [ ] Monitoring approved by Legal/privacy and communicated in policy
- [ ] PAM vault with JIT and session recording for all admins
- [ ] Two-person approval on production branches and changes
- [ ] SoD rules enforced in finance and IGA systems
- [ ] HR-driven SCIM JML with immediate disable and token revocation
- [ ] Quarterly access reviews completed and evidenced
- [ ] DLP and removable-media control deployed
- [ ] Object-access and PnP auditing enabled (4663, 6416)
- [ ] UEBA enabled with departing-user watchlist
- [ ] Insider-risk response process agreed with HR and Legal

## 11. References

- CISA Insider Threat Mitigation Guide
- CERT Common Sense Guide to Mitigating Insider Threats (Carnegie Mellon SEI)
- NIST SP 800-53 Rev. 5: AC-5 (Separation of Duties), AC-6 (Least Privilege), PS-4 (Personnel Termination), AU-6
- NIST Cybersecurity Framework 2.0
- Microsoft Purview Insider Risk Management and Entra ID Access Reviews documentation
