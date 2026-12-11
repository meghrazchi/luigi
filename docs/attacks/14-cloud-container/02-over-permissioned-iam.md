# Over-permissioned IAM

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-269 / CWE-250 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1098 (Account Manipulation) / OWASP Top 10 A01:2021 Broken Access Control

## 1. Summary
Cloud identities (users, roles, service accounts, managed identities) routinely hold far more permission than their task needs. When any one of them is compromised — a leaked key, an SSRF-stolen instance credential, a hijacked CI token — the excess permission and any privilege-escalation path turn a minor foothold into full account takeover. The single most important control is enforcing least privilege with hard ceilings (SCPs / permission boundaries / org policies) and removing standing admin in favour of just-in-time elevation.

## 2. How the attack works
Excessive roles and privileges let a compromised identity reach far more than its task requires.

Wildcard permissions (`"Action": "*"`, `"Resource": "*"`), unused admin roles, and privilege-escalation paths turn a minor compromise into account takeover. Escalation paths are permissions that let an identity grant itself more: creating access keys for other users, creating a new default version of a policy attached to itself, attaching policies, passing a powerful role to a compute service it can launch (`iam:PassRole`), editing a role's trust policy, or chaining `sts:AssumeRole` trust relationships. Equivalent patterns exist in Azure (role-assignment write, Owner/User Access Administrator) and GCP (`iam.serviceAccounts.actAs`, `getAccessToken`, `setIamPolicy`). Attackers enumerate what the stolen identity can do and follow the cheapest path upward.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Identity compromised - key, token, SSRF"] --> A2["Enumerate effective permissions"]
    A2 --> A3["Abuse escalation path - PassRole, CreatePolicyVersion, AssumeRole"]
    A3 --> A4["Admin-level access"]
    A4 --> A5["Data theft, persistence, resource abuse"]
    C1["Least-privilege policies from usage data"] -.blocks.-> A2
    C2["SCP / permission boundary denies IAM write"] -.blocks.-> A3
    C3["JIT elevation with approval and MFA"] -.blocks.-> A4
    C4["Escalation path graphing and removal"] -.blocks.-> A3
    D1["CloudTrail IAM-change alerts"] -.detects.-> A3
    D2["GuardDuty anomalous behavior findings"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** attacker controls any credential for an identity; that identity holds wildcard, unused, or escalation-capable permissions; no organization-level ceiling denies the dangerous actions.
- **Assets at risk / impact:** entire cloud accounts/subscriptions/projects, data stores, KMS keys, logging configuration (attackers may disable it), billing (cryptomining).
- **Affected environments:** AWS IAM and IAM Identity Center, Microsoft Entra ID and Azure RBAC, GCP IAM, Kubernetes RBAC, SaaS admin roles.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy design | Usage-based least-privilege policies; remove unused roles/keys | Prevent | P1 |
| Organization | SCPs / management-group policy / org policy ceilings on IAM writes | Prevent | P1 |
| Identity | Permission boundaries on developer-created roles | Prevent | P2 |
| Access model | JIT elevation (Entra PIM, IAM Identity Center, GCP PAM) | Prevent | P1 |
| Analysis | Escalation path graphing (PMapper, Cloudsplaining) | Detect | P2 |
| CI | Policy-as-code bans wildcards on write actions | Prevent | P2 |
| Monitoring | Alerts on IAM writes and GuardDuty privilege escalation findings | Detect | P1 |
| Governance | Periodic access reviews | Respond | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Pull the IAM credential report and service last-accessed data to find unused users, keys, roles and services.
- Enable IAM Access Analyzer unused-access analyzers; review GCP IAM Recommender and Entra ID access reviews.
- List all principals with `AdministratorAccess`, `Owner`, `roles/owner`, `roles/editor`, or any `*` action.
- Graph escalation paths with PMapper or Cloudsplaining and rank them by reachable privilege.

```bash
aws iam generate-credential-report && aws iam get-credential-report \
  --query Content --output text | base64 -d > cred-report.csv
JOB=$(aws iam generate-service-last-accessed-details \
  --arn arn:aws:iam::111122223333:role/AppRole --query JobId --output text)
aws iam get-service-last-accessed-details --job-id "$JOB"
```

### Phase 2 — Implement
1. Generate least-privilege policies from real usage: IAM Access Analyzer policy generation and "unused access" findings, service last-accessed data, GCP IAM Recommender, Entra ID access reviews. Replace managed broad policies with scoped ones.
2. Cap what any role can ever get with permission boundaries and SCPs / Azure management-group policies / GCP org policies. Example SCP denying IAM escalation actions except for the IAM admin role:
```json
{ "Effect": "Deny",
  "Action": ["iam:CreateAccessKey","iam:CreatePolicyVersion","iam:AttachUserPolicy","iam:PutRolePolicy"],
  "Resource": "*",
  "Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/IamAdmin"}} }
```
3. Require a permission boundary on any role created by delegated admins (condition `iam:PermissionsBoundary` on `iam:CreateRole`).
4. Ban `"Action": "*"` and `"Resource": "*"` on write actions in policy-as-code (Checkov, cfn-nag, tfsec) as a merge gate.
5. Scope `iam:PassRole` to specific role ARNs and add the `iam:PassedToService` condition.
```json
{ "Effect": "Allow", "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::111122223333:role/app-lambda-*",
  "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}} }
```
6. Replace standing admin with JIT elevation: Entra PIM eligible roles with approval and MFA, AWS IAM Identity Center with temporary permission sets, GCP Privileged Access Manager.
7. Map escalation paths (e.g. `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:CreateAccessKey`, `sts:AssumeRole` trust chains) with PMapper or Cloudsplaining and remove them.
8. Tighten role trust policies: restrict principals precisely, use `sts:ExternalId` for third parties, and avoid account-root trust where a specific role suffices.
9. GCP: avoid primitive roles; enforce `iam.automaticIamGrantsForDefaultServiceAccounts` org constraint and disable service-account key creation (`iam.disableServiceAccountKeyCreation`).

### Phase 3 — Roll out
- **Pilot:** apply generated policies to one workload in monitor mode — keep old policy attached while reviewing Access Denied events in CloudTrail for two weeks.
- **Broad:** migrate human admins to JIT; detach unused roles and keys after a disable-then-delete grace period.
- **Enforce:** attach SCPs at OU level and make policy-as-code checks blocking.
- **Compatibility risks:** automation breaking on newly denied actions, break-glass lockout. **Rollback:** keep a monitored break-glass role excluded from SCPs; re-attach prior policy versions (IAM keeps up to five versions).

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Unused access cleanup | Cloud IAM engineer | M |
| SCPs and permission boundaries | Cloud platform team | M |
| JIT/PIM rollout | Identity team | M |
| Escalation path analysis | Security architect | S |
| Policy-as-code gates | DevOps | S |
| Access reviews | Application owners | S (recurring) |

## 7. Verification and testing
- `aws accessanalyzer list-findings --analyzer-arn <arn>` returns no active unused-access or external-access findings.
- The IAM credential report shows no unused users/keys older than your policy limit and no root access keys.
- `aws iam simulate-principal-policy --policy-source-arn <role> --action-names iam:CreateAccessKey` returns `explicitDeny` for non-admin roles.
- PMapper/Cloudsplaining re-run shows no paths from workload roles to admin.
- CI test: a policy with `"Action": "*"` fails the Checkov/cfn-nag gate.
- Entra PIM: no permanent active assignments for Global Administrator other than break-glass.

## 8. Detection and monitoring
- **Log sources:** AWS CloudTrail, GuardDuty, IAM Access Analyzer; Azure Activity log and Entra audit logs; GCP Admin Activity audit logs.
- **Signals:** CloudTrail `CreateAccessKey`, `CreatePolicyVersion`, `AttachRolePolicy`, `PutUserPolicy`, `UpdateAssumeRolePolicy`; GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior`; Azure role-assignment writes (`Microsoft.Authorization/roleAssignments/write`); GCP `SetIamPolicy`.

```kql
// Microsoft Sentinel - AWS IAM escalation-relevant actions by unexpected principals
AWSCloudTrail
| where EventSource == "iam.amazonaws.com"
| where EventName in ("CreateAccessKey","CreatePolicyVersion","AttachRolePolicy",
                      "PutUserPolicy","PutRolePolicy","UpdateAssumeRolePolicy")
| where UserIdentityArn !has "role/IamAdmin"
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, RequestParameters
```
- **Expected false positives:** IaC deployment roles, onboarding automation; allowlist by role ARN and correlate with pipeline runs.

## 9. Incident response playbook
1. **Triage:** identify the principal, the actions performed, and whether escalation succeeded (new keys, policy versions, role trust changes).
2. **Contain:** deactivate access keys, attach an explicit deny-all inline policy or revoke sessions (`AWSRevokeOlderSessions` via "Revoke active sessions"), disable the user/service principal.
3. **Eradicate:** remove attacker-created users, keys, policy versions, roles and trust-policy changes; check for persistence in other regions and accounts.
4. **Recover:** restore least-privilege policies from IaC; rotate credentials of any role the attacker could assume; verify logging was not disabled.
5. **Lessons learned:** close the escalation path that was used, add an SCP deny for it, and add a detection for the specific technique.

## 10. Implementation checklist
- [ ] IAM credential report and last-accessed data reviewed
- [ ] Unused users, keys and roles disabled then deleted
- [ ] Access Analyzer unused-access and external-access analyzers enabled
- [ ] Least-privilege policies generated for top workloads
- [ ] SCP denying IAM escalation actions attached at OU level
- [ ] Permission boundaries required for delegated role creation
- [ ] `iam:PassRole` scoped with `iam:PassedToService`
- [ ] Standing admin replaced with PIM / Identity Center / PAM
- [ ] Escalation paths graphed and removed
- [ ] Policy-as-code wildcard ban blocking in CI
- [ ] Alerts on IAM writes and GuardDuty escalation findings
- [ ] Quarterly access reviews scheduled

## 11. References
- AWS IAM User Guide — "Security best practices in IAM" and "IAM Access Analyzer"
- AWS Organizations — "Service control policies (SCPs)"
- Microsoft Entra Privileged Identity Management documentation
- Google Cloud — "Use IAM securely" and "Role recommendations"
- CIS AWS / Azure / GCP Foundations Benchmarks — IAM sections
- NIST SP 800-53 AC-6 (Least Privilege)
- MITRE ATT&CK T1078.004, T1098
