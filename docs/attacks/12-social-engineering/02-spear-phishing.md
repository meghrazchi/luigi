# Spear phishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Whaling](../12-social-engineering/03-whaling.md), [Pretexting](../12-social-engineering/06-pretexting.md), [Macro / document malware](../11-malware-endpoint/12-macro-document-malware.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md)
> **Standards:** MITRE ATT&CK T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link), T1589 (Gather Victim Identity Information) · CAPEC-163 (Spear Phishing)

## 1. Summary
Spear phishing sends targeted, personalized messages to specific individuals, using researched details (role, projects, contacts) that dramatically raise click rates compared with generic phishing. It is a common entry point for targeted intrusions. The control that matters most is **stronger protection for high-risk roles — impersonation protection, phishing-resistant MFA on compliant devices — combined with a written out-of-band verification rule** for unusual requests.

## 2. How the attack works
Targeted, personalized messages to specific individuals increase believability.

The attacker researches the target — role, current projects, colleagues, suppliers — from public org charts, job postings, social media, and leaked data, so the message references real details. It may impersonate a known colleague or partner, or arrive from a compromised partner mailbox. This dramatically raises click rates versus generic phishing and makes it a common entry point for targeted intrusions.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["OSINT on target: role, projects, contacts"] --> A2["Craft message impersonating known person"]
    A2 --> A3["Deliver to target"]
    A3 --> A4["Target clicks, opens, or acts on request"]
    A4 --> A5["Credential theft or malware foothold"]
    C1["Reduce OSINT exposure"] -.limits.-> A1
    C2["Impersonation protection for users and partner domains"] -.blocks.-> A3
    C3["Out-of-band verification rule"] -.blocks.-> A4
    C4["Stricter CA: compliant device, phishing-resistant MFA"] -.blocks.-> A5
    D1["Detect: impersonation and first-contact alerts"] -.detects.-> A3
    D2["Detect: priority-account sign-in from unmanaged device"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** discoverable staff details; no impersonation protection; high-risk roles using standard controls; no verification habit.
- **Assets at risk / impact:** privileged and finance accounts, sensitive projects, intellectual property.
- **Affected environments:** corporate email, collaboration tools (Teams, Slack), LinkedIn and other social channels.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Email | Anti-phish impersonation protection (`TargetedUsersToProtect`, partner domains), mailbox intelligence | Prevent/Detect | P1 |
| Email | Priority account tagging | Detect | P2 |
| Identity | CA for high-risk roles: compliant device, phishing-resistant MFA, shorter sign-in frequency | Prevent | P1 |
| Process | Out-of-band verification via directory number only | Prevent | P1 |
| Exposure | OSINT review of org charts, job postings, profiles | Prevent | P3 |
| People | Role-specific simulations | Prevent | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Identify high-risk roles (finance, HR, IT admins, executives, assistants) and their groups.
- Review anti-phishing policy coverage and partner domains.
- Perform an authorized OSINT review of what the organization exposes publicly (job postings naming internal systems, detailed org charts).

### Phase 2 — Implement
1. **Impersonation protection.** Configure anti-phishing protection for named high-value users and partner domains, plus mailbox intelligence; tag priority accounts.
```powershell
Set-AntiPhishPolicy -Identity "Office365 AntiPhish Default" `
  -EnableTargetedUserProtection $true `
  -TargetedUsersToProtect "Jane Doe;jane.doe@example.com","Raj Patel;raj.patel@example.com" `
  -EnableTargetedDomainsProtection $true -TargetedDomainsToProtect "partner.example" `
  -EnableMailboxIntelligenceProtection $true -MailboxIntelligenceProtectionAction Quarantine `
  -TargetedUserProtectionAction Quarantine -EnableFirstContactSafetyTips $true
```
2. **Stricter Conditional Access for high-risk roles:** compliant device required, phishing-resistant MFA, and shorter sign-in frequency (e.g., 8–12 hours).
3. **Out-of-band verification rule:** callback only to the number in the corporate directory, never one from the message; publish it in policy and in role onboarding.
4. **Reduce OSINT exposure:** review public org charts, job postings, and staff social profiles for internal system names. Run role-specific simulations (e.g., fake supplier invoice to AP, fake candidate CV to HR).

### Phase 3 — Roll out
- **Pilot:** impersonation protection with `MoveToJmf` action for two weeks to measure false positives.
- **Broad:** switch to Quarantine; apply CA to all high-risk groups in report-only, then enforce.
- **Enforce:** quarterly refresh of the protected-user list as executives change. Rollback: action back to junk folder. Risk: legitimate external people sharing a name with a protected user.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Anti-phish impersonation policy | Messaging team | S |
| High-risk CA policies | Identity team | M |
| Verification rule and comms | Security policy / awareness | S |
| OSINT review | Threat intelligence | M |
| Role-specific simulations | Security awareness | M |

## 7. Verification and testing
- `Get-AntiPhishPolicy | fl Name, EnableTargetedUserProtection, TargetedUsersToProtect, EnableMailboxIntelligenceProtection` confirms priority accounts are covered.
- Review CA policy assignments for high-risk groups; use "What If" for a sample finance user from an unmanaged device (must be blocked).
- Send an authorized test message using a protected user's display name from an external test mailbox: it must be quarantined or flagged.
- Track role-specific simulation report rates over time.

## 8. Detection and monitoring
**Log sources:** mail-gateway/Defender detections, IdP sign-in logs, URL click logs.
```kql
SigninLogs
| where UserPrincipalName in (_GetWatchlist('PriorityAccounts') | project SearchKey)
| where ResultType == 0
| extend Managed = tostring(DeviceDetail.isManaged), Compliant = tostring(DeviceDetail.isCompliant)
| where Managed != "true" or Compliant != "true"
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, DeviceDetail
```
**Key signals:** impersonation and "first contact" detections for protected users, sign-ins by priority accounts from unmanaged devices or new locations, clicks on rewritten URLs by targeted users, reports from targeted users.
**False positives:** new executive assistants, travel; maintain the watchlist.

## 9. Incident response playbook
1. **Triage:** determine who was targeted, what pretext was used, and whether anyone interacted.
2. **Contain:** purge the message; block sender infrastructure; revoke sessions and reset credentials for anyone who submitted them.
3. **Eradicate:** remove mailbox rules/consents; clean endpoints if a payload ran; notify the impersonated partner if their account appears compromised.
4. **Recover:** confirm no data or payment actions were taken on the basis of the message.
5. **Lessons learned:** add the pretext to role-specific training; reduce the OSINT that enabled it.

## 10. Implementation checklist
- [ ] High-risk roles identified and grouped
- [ ] Impersonation protection covers executives and key partners
- [ ] Mailbox intelligence enabled
- [ ] Priority accounts tagged
- [ ] CA for high-risk roles: compliant device + phishing-resistant MFA
- [ ] Out-of-band verification rule published
- [ ] OSINT exposure review completed and remediated
- [ ] Role-specific simulations scheduled
- [ ] Priority-account unmanaged sign-in alert live

## 11. References
- Microsoft Defender for Office 365: Anti-phishing policies (impersonation protection)
- CISA: Phishing Guidance: Stopping the Attack Cycle at Phase One
- NIST SP 800-50 Rev. 1, Building a Cybersecurity and Privacy Learning Program
- SANS Security Awareness: role-based training guidance
- MITRE ATT&CK T1566 Phishing
