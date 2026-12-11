# Shadow admin and orphaned accounts

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [ACL/DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Insider threat](../17-other/03-insider-threat.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md)
> **Standards:** CWE-269 (Improper Privilege Management), CWE-266 (Incorrect Privilege Assignment) / MITRE ATT&CK T1078 (Valid Accounts), T1078.002 (Domain Accounts), T1078.004 (Cloud Accounts), T1098 (Account Manipulation) / NIST SP 800-53 AC-2 Account Management

## 1. Summary

Shadow admins are identities that hold administrative power without being in the obvious admin groups — through delegated permissions, ACLs, nested groups or cloud policies that allow them to grant themselves more rights. Orphaned accounts are identities whose owner has left or whose purpose has ended, but which remain enabled with working credentials. Both are invisible to reviews that only look at "Domain Admins" or the HR roster, and both are prized by attackers because using them looks like legitimate activity. The control that matters most is a complete identity inventory with an accountable owner for every account and automated, effective-permission-aware access reviews tied to joiner-mover-leaver processes.

## 2. How the attack works

Attackers who obtain any credential look for the shortest path to control. Shadow admins and orphaned accounts shorten that path.

In depth:
- **Shadow admins via delegation and ACLs.** In Active Directory, rights such as `GenericAll`, `WriteDacl`, `WriteOwner` or the right to reset passwords on privileged users or groups are effectively admin rights. Rights on the domain object that include directory replication, or control of Group Policy objects linked to domain controllers, are equivalent to domain admin.
- **Nested groups.** A helpdesk group nested three levels inside a privileged group grants privilege that nobody intended or remembers.
- **Cloud privilege-escalation permissions.** IAM permissions that let an identity attach policies to itself, create new policy versions, pass a privileged role to a compute resource, or update a role trust policy make it an admin in practice even if it is not named as one. Equivalent patterns exist in Entra ID roles and app permissions and in Kubernetes RBAC (`escalate`, `bind`, `impersonate` verbs).
- **Orphaned accounts.** Leavers whose accounts were not disabled, contractors past their end date, test accounts, service accounts for decommissioned applications, local accounts on servers and appliances, SaaS accounts outside SSO, and access keys that were never rotated or removed.
- **Why it works.** Orphaned accounts have no one to notice suspicious logins; stale service accounts often have non-expiring passwords and broad rights; shadow admin activity looks like ordinary delegated administration.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker obtains a low-privilege or stale credential"] --> B["Logs in to orphaned account"]
    B --> C["Discovers indirect privilege path"]
    C --> D["Uses delegated right to grant admin"]
    D --> E["Persistence and domain or tenant control"]
    J["Leaver process auto-disables accounts"] -.blocks.-> B
    S["Inactive account sweep"] -.blocks.-> B
    M["MFA and conditional access for all users"] -.blocks.-> B
    R["Effective-permission reviews and ACL cleanup"] -.blocks.-> C
    T["Tiered admin model and PAM with JIT"] -.blocks.-> D
    B --> D1["Alert on dormant account sign-in"]
    D --> D2["Alert on privileged group and ACL changes"]
```

## 4. Threat model

- **Preconditions:** accounts remain enabled after their purpose ends; privileges are granted indirectly and never reviewed as effective permissions; the attacker gains any credential that reaches such an account or a path to it.
- **Assets at risk / impact:** domain or tenant-wide compromise, data access under a legitimate-looking identity, durable persistence, and failed compliance audits (SOX, PCI DSS, ISO/IEC 27001 access control).
- **Affected environments:** Active Directory, Entra ID and other IdPs, AWS/Azure/GCP IAM, Kubernetes RBAC, databases, SaaS applications, network devices and local server accounts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | HR-driven joiner-mover-leaver automation via IdP/IGA | Prevent | P1 |
| Inventory | Every account has an owner, purpose and expiry | Prevent | P1 |
| Hygiene | Automated disable of inactive accounts and unused keys | Prevent | P1 |
| Privilege | Effective-permission analysis (ACLs, nesting, IAM escalation paths) | Detect | P1 |
| Privilege | Tiered admin model; remove standing privileged rights | Prevent | P1 |
| Privilege | PAM / just-in-time elevation (for example Entra PIM) | Prevent | P1 |
| Review | Periodic access reviews certified by owners | Prevent | P2 |
| Service accounts | gMSA or workload identity; no interactive logon | Prevent | P2 |
| Authentication | MFA and conditional access for all human accounts | Prevent | P1 |
| Monitoring | Alerts on dormant sign-ins and privilege changes | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all accounts from every identity store (AD, IdP, cloud IAM, SaaS, local accounts) and match them to HR records and a service-account register.
- Find inactive accounts in AD and cloud.

```powershell
# Enabled AD users with no logon in 90 days
Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly |
  Where-Object Enabled |
  Select-Object SamAccountName, LastLogonDate, DistinguishedName

# Accounts currently or previously protected as privileged
Get-ADUser -Filter 'adminCount -eq 1' -Properties adminCount, LastLogonDate |
  Select-Object SamAccountName, Enabled, LastLogonDate
```

- Analyze effective privilege: recursive membership of privileged groups, ACLs on privileged objects and the AdminSDHolder object, GPO edit rights, and delegated OU permissions. Attack-path analysis tools used by defenders (for example BloodHound Community Edition or PingCastle) help visualize indirect paths.
- In AWS, generate the IAM credential report and use IAM Access Analyzer; in Azure, review role assignments including inherited scopes; in Kubernetes, list who holds `escalate`, `bind` and `impersonate`.

```bash
aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d \
  | cut -d, -f1,4,5,9,11,14 | column -t -s,
# user, password_enabled, password_last_used, access_key_1_active,
# access_key_1_last_used_date, access_key_2_active
```

### Phase 2 — Implement

1. **Automate leavers.** Connect HR to the IdP or IGA platform so termination disables the account, revokes sessions and tokens, and removes group memberships within hours; contractors get an end date on creation.
2. **Inactive account policy.** Disable human accounts inactive for a defined period (for example 45–90 days) and delete after a further hold period; flag service accounts with no recent use for owner review.
3. **Owner and purpose registry.** Require an owner, purpose and review date for every service, shared and test account; accounts without an owner are disabled after notice.
4. **Remove shadow admin paths.** Clean up dangerous ACLs on privileged objects, flatten group nesting, restrict GPO edit rights for Tier 0 GPOs, and remove unnecessary delegation.
5. **Cloud least privilege.** Remove escalation-capable permissions from non-admin identities and guard them with permission boundaries or SCPs.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyPrivEscOutsideAdminRole",
    "Effect": "Deny",
    "Action": ["iam:AttachUserPolicy", "iam:PutUserPolicy",
               "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
               "iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy"],
    "Resource": "*",
    "Condition": {"ArnNotLike": {"aws:PrincipalArn":
      "arn:aws:iam::*:role/<org-admin-role>"}}
  }]
}
```

6. **Just-in-time privilege.** Move standing admin role assignments to PIM/PAM eligible assignments with approval, MFA and time limits; keep two monitored break-glass accounts.
7. **Service accounts.** Use group Managed Service Accounts in AD and workload identities (IAM roles, managed identities) in cloud; deny interactive logon via user rights assignment ("Deny log on locally", "Deny log on through Remote Desktop Services").
8. **Access reviews.** Run quarterly reviews of privileged roles and semi-annual reviews of all access, using effective permissions, not just direct group membership (Entra ID Access Reviews or an IGA tool).

### Phase 3 — Roll out

- **Pilot:** start with privileged accounts and one business unit; disable rather than delete so mistakes are reversible.
- **Broad:** extend inactive-account automation and ownership requirements to all identity stores, including SaaS via SSO and SCIM.
- **Enforce:** accounts without owners auto-disabled; privileged access only via JIT; review completion tracked as a KPI.
- **Compatibility risks:** disabling an unknown service account can break batch jobs or integrations; ACL cleanup can break delegated helpdesk workflows. **Rollback:** disable first, keep a hold period, notify owners, and record previous ACLs and group memberships so they can be restored.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| HR to IdP leaver automation | IAM team / HR systems | M |
| Account inventory and ownership | IAM team | M |
| AD ACL and nesting cleanup | Directory services | L |
| Cloud escalation-permission removal | Cloud security | M |
| PIM / PAM rollout | IAM team | M |
| Access review campaigns | Business owners and managers | M (recurring) |

## 7. Verification and testing

- **Leaver test:** for a test identity marked terminated in HR, confirm within the SLA that it is disabled in the IdP, AD, cloud and connected SaaS, and that existing sessions no longer work.
- **Inactive sweep:** re-run the Phase 1 queries; the count of enabled accounts past the inactivity threshold should be zero or covered by documented exceptions.
- **Privilege paths:** re-run attack-path analysis after cleanup and confirm the number of non-Tier-0 principals with a path to Tier 0 has dropped to the agreed target.
- **Cloud policy simulation:** use the IAM policy simulator to confirm non-admin roles are denied the escalation actions.
- **Review evidence:** access review records show completion and revocations for each cycle.

## 8. Detection and monitoring

**Log sources:** Windows Security log on domain controllers, Entra ID sign-in and audit logs, CloudTrail, Kubernetes audit log, SaaS admin logs, PAM logs.

**Key signals:**
- Sign-in by an account dormant beyond the threshold, or by an account whose HR status is terminated.
- Changes to privileged groups: events 4728, 4732, 4756 (member added to security-enabled global, local and universal groups).
- Directory object changes on privileged objects or AdminSDHolder: event 5136 (requires directory service changes auditing).
- Password resets on privileged accounts (event 4724) and accounts re-enabled (event 4722).
- Cloud: `AttachUserPolicy`, `CreatePolicyVersion`, `UpdateAssumeRolePolicy`, new access keys on old users.

```kql
// Sentinel: sign-ins by accounts with no successful sign-in in prior 90 days
let lookback = 90d;
let recent = 1d;
let active = SigninLogs
  | where TimeGenerated between (ago(lookback) .. ago(recent))
  | where ResultType == "0"
  | distinct UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(recent) and ResultType == "0"
| where UserPrincipalName !in (active)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location
```

**Expected false positives:** returning employees from long leave, seasonal staff, quarterly or annual batch service accounts, and new hires (exclude accounts created within the window).

## 9. Incident response playbook

1. **Triage:** confirm whether the account owner is active and expected the sign-in or change; check HR status and the owner registry.
2. **Contain:** disable the account, revoke sessions and refresh tokens, rotate credentials and access keys; for privileged changes, remove the added memberships or ACEs.
3. **Scope:** review all actions taken by the account and any accounts it modified; look for persistence such as new accounts, credentials added to apps, or ACL changes.
4. **Eradicate:** remove persistence, clean the privilege path that was used, and rotate secrets the account could read.
5. **Recover:** restore legitimate access for business-critical service accounts under new, owned and least-privilege identities.
6. **Lessons learned:** fix the leaver or review gap that left the account enabled; add the path pattern to effective-permission checks.

## 10. Implementation checklist

- [ ] HR-driven leaver automation disables accounts and revokes sessions
- [ ] Contractor and test accounts created with expiry dates
- [ ] Every account has a registered owner and purpose
- [ ] Inactive human accounts auto-disabled after the defined threshold
- [ ] Unused cloud access keys deactivated and removed
- [ ] Privileged group nesting flattened and ACLs on Tier 0 objects cleaned
- [ ] Escalation-capable cloud permissions restricted by SCP or boundary
- [ ] Standing admin roles replaced with JIT eligible assignments
- [ ] Service accounts moved to gMSA or workload identities
- [ ] Quarterly privileged and semi-annual full access reviews completed
- [ ] Alerts on dormant sign-ins and events 4728, 4732, 4756, 5136
- [ ] Break-glass accounts documented and monitored

## 11. References

- NIST SP 800-53 Rev. 5 — AC-2 Account Management, AC-6 Least Privilege
- CIS Critical Security Controls v8 — Control 5 Account Management, Control 6 Access Control Management
- Microsoft "Securing privileged access" and enterprise access model documentation
- Microsoft "Best Practices for Securing Active Directory"
- Microsoft Entra ID Governance — Access Reviews and Privileged Identity Management documentation
- AWS IAM User Guide — credential reports and IAM Access Analyzer
- CISA and NSA identity and access management guidance
