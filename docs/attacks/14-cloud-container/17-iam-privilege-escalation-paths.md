# IAM privilege escalation paths

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Cloud organization guardrail gaps (SCP and org policy)](../14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md), [ACL / DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md)
> **Standards:** CWE-269 / MITRE ATT&CK T1098.001 (Additional Cloud Credentials), T1098.003 (Additional Cloud Roles), T1078.004 (Valid Accounts: Cloud Accounts) / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

An IAM privilege escalation path is a permission, or a chain of permissions, that lets a low-privileged cloud identity obtain the rights of a more powerful one: by editing its own policies, minting credentials for another principal, or making a cloud service run code as a privileged role. [Over-permissioned IAM](02-over-permissioned-iam.md) covers the general least-privilege programme; this plan focuses on the specific escalation primitives, how to find them as a graph, and how to cut each edge. The control that matters most is treating IAM-write, credential-minting and "run code as another identity" permissions as tier-0: deny them by default at the organization level and grant them only through just-in-time elevation to a small set of admin roles.

## 2. How the attack works

Cloud IAM is a graph: principals hold permissions, some permissions act on other principals, and compute services run code with an attached identity. An escalation path exists whenever an edge leads from a weak principal to a stronger one. Attackers who land on any identity enumerate its effective permissions and search this graph for the cheapest edge upward; tooling for this is public, so a single overlooked permission is usually found.

The primitives fall into a small number of families that recur across providers:
- **Self-modification of policy.** The identity can change what it is allowed to do: AWS `iam:CreatePolicyVersion` with `--set-as-default`, `iam:SetDefaultPolicyVersion`, `iam:PutUserPolicy`, `iam:AttachRolePolicy`, `iam:AddUserToGroup`; Azure `Microsoft.Authorization/roleAssignments/write` (held by Owner, User Access Administrator and Role Based Access Control Administrator); GCP `resourcemanager.projects.setIamPolicy` or `iam.roles.update` on a custom role it already holds.
- **Credential minting for another principal.** AWS `iam:CreateAccessKey`, `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on a more privileged user; Entra ID Application Administrator or Cloud Application Administrator adding a secret to a service principal that holds high Graph or Azure permissions; GCP `iam.serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken`, `signBlob`, `signJwt` and `implicitDelegation` (all included in Service Account Token Creator).
- **Pass a role to compute.** AWS `iam:PassRole` combined with a launch permission (`ec2:RunInstances`, `lambda:CreateFunction`, `cloudformation:CreateStack`, `glue:CreateDevEndpoint`, `ecs:RunTask`, and many more) lets the identity run its own code as the passed role. GCP's equivalent is `iam.serviceAccounts.actAs` (Service Account User) plus a create permission on Compute Engine, Cloud Functions, Cloud Run or Cloud Build.
- **Hijack existing compute.** Modifying code or configuration of something that already runs as a privileged identity: `lambda:UpdateFunctionCode`, `ssm:SendCommand` to an instance with a strong role, Azure Virtual Machine Contributor using Run Command or extensions on a VM with a managed identity, Azure Automation runbook edits, GCP `compute.instances.setMetadata` to change startup scripts.
- **Trust modification.** AWS `iam:UpdateAssumeRolePolicy` to add oneself to a privileged role's trust; adding federated credentials to an Entra app or user-assigned managed identity; adding a workload identity pool binding in GCP.
- **Resource-policy and data-plane shortcuts.** Azure Key Vault in the legacy access-policy model, where `Microsoft.KeyVault/vaults/write` (included in Contributor) lets a user grant themselves secret access; storage holding IaC state or deployment credentials.
- **Directory-to-cloud bridges.** In Azure, a Global Administrator can toggle "Access management for Azure resources" (`Microsoft.Authorization/elevateAccess/action`) and gain User Access Administrator at root scope over every subscription.

Most real paths are two to four hops, mixing these families. They matter because perimeter-style controls (MFA, network) do not apply once an attacker holds any valid identity, and because the escalation API calls look like routine administration.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Foothold on low-privilege identity"] --> A2["Enumerate effective permissions"]
    A2 --> A3["Find escalation edge in IAM graph"]
    A3 --> A4["Modify own policy"]
    A3 --> A5["Mint credential for stronger principal"]
    A3 --> A6["Run code as stronger role via compute"]
    A4 --> A7["Admin over account, subscription or project"]
    A5 --> A7
    A6 --> A7
    C1["Graph-based path analysis removes edges"] -.blocks.-> A3
    C2["Org deny on IAM-write and credential APIs"] -.blocks.-> A4
    C3["Deny key and secret creation on others"] -.blocks.-> A5
    C4["PassRole and actAs scoped to named roles"] -.blocks.-> A6
    C5["JIT elevation with approval"] -.blocks.-> A7
    D1["Alert on IAM write by non-admin principal"] -.detects.-> A4
    D2["Alert on new key or secret on privileged principal"] -.detects.-> A5
```

## 4. Threat model

- **Preconditions:** the attacker controls any identity (human, workload, CI) that holds at least one escalation primitive, either directly or via a group, resource policy or inherited scope; no organization-level deny or permission boundary removes it.
- **Assets at risk / impact:** full control of an account, subscription, project, or (via directory bridges) the whole tenant or organization; ability to disable logging, create persistence and reach every data store.
- **Affected environments:** AWS IAM and IAM Identity Center; Azure RBAC and Microsoft Entra ID roles; GCP IAM at organization, folder and project levels; hybrid cases where the same identity spans directory and cloud roles.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | SCP / Azure Policy / GCP IAM deny policy blocking escalation primitives outside admin roles | Prevent | P1 |
| IAM design | `iam:PassRole` and `iam.serviceAccounts.actAs` granted only on named roles | Prevent | P1 |
| IAM design | Permission boundaries required on every role created by delegated admins | Prevent | P1 |
| Azure | Role assignment conditions on delegated `roleAssignments/write`; Key Vault on Azure RBAC model | Prevent | P1 |
| Entra ID | Restrict Application Administrator roles; app owners cannot add credentials to privileged apps | Prevent | P2 |
| Access model | JIT elevation for IAM-admin roles (Identity Center, PIM, GCP PAM) | Prevent | P1 |
| Analysis | Recurring escalation-graph analysis (PMapper, Cloudsplaining, Azure and GCP equivalents) | Detect | P1 |
| CI | Policy-as-code flags escalation primitives in new policies | Prevent | P2 |
| Monitoring | Alerts on escalation API calls by unexpected principals | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build the escalation graph per account: run PMapper (`pmapper graph create`, then its privilege-escalation query) and Cloudsplaining on account authorization details; list every principal that can reach an admin node.
- AWS: export `aws iam get-account-authorization-details` and search for the primitives listed above, including inline policies and group memberships.
- Azure: list everyone holding Owner, User Access Administrator, Role Based Access Control Administrator, or custom roles with `Microsoft.Authorization/*/write`; list Entra Application Administrator and Cloud Application Administrator members; list Key Vaults still on the access-policy model.
- GCP: use Policy Analyzer to answer "who can `iam.serviceAccounts.actAs` / `getAccessToken` / `setIamPolicy`" at organization scope; list project-level grants of Service Account User and Service Account Token Creator.
- Rank paths by start-point exposure: workload roles, CI identities and internet-facing compute first.

```bash
# AWS: who can call escalation primitives? (simulate per principal)
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::111122223333:role/app-role \
  --action-names iam:PassRole iam:CreatePolicyVersion iam:UpdateAssumeRolePolicy \
                 iam:CreateAccessKey lambda:UpdateFunctionCode \
  --query 'EvaluationResults[].[EvalActionName,EvalDecision]' --output table
```

### Phase 2 — Implement

1. **Deny escalation primitives at the top.** Attach an SCP to workload OUs that denies IAM-write and credential-minting actions unless the caller is an admin role. Keep it separate from the broader SCPs in [Over-permissioned IAM](02-over-permissioned-iam.md) so it can be reviewed on its own.

```json
{
  "Sid": "DenyIamEscalationOutsideAdmins",
  "Effect": "Deny",
  "Action": [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
    "iam:AddUserToGroup", "iam:CreateAccessKey", "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile", "iam:UpdateAssumeRolePolicy"
  ],
  "Resource": "*",
  "Condition": { "ArnNotLike": { "aws:PrincipalArn": [
    "arn:aws:iam::*:role/platform-iam-admin",
    "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_IamAdmin_*"
  ] } }
}
```

2. **Scope PassRole and actAs.** Never grant `iam:PassRole` on `*`; name the role ARNs and add `iam:PassedToService`. In GCP, grant Service Account User on the individual service account resource, not the project.

```bash
gcloud iam service-accounts add-iam-policy-binding \
  deploy-fn@prod-proj.iam.gserviceaccount.com \
  --member="serviceAccount:ci-deployer@build-proj.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountUser"
# and remove any project-level roles/iam.serviceAccountUser grants
```

3. **Require permission boundaries for delegated role creation.** Allow `iam:CreateRole` and `iam:PutRolePolicy` only when `iam:PermissionsBoundary` equals the approved boundary ARN, and deny `iam:DeleteRolePermissionsBoundary`.
4. **GCP IAM deny policies.** Attach a deny policy at the organization or folder level for `iam.googleapis.com/serviceAccountKeys.create` and role-update permissions, exempting an admin group. Also enforce `iam.disableServiceAccountKeyCreation` and `iam.automaticIamGrantsForDefaultServiceAccounts`.
5. **Azure: constrain delegated role assignment.** Replace Owner and User Access Administrator for delegates with Role Based Access Control Administrator plus a condition that limits which roles they may assign (for example only Reader and specific data roles) and which principal types.
6. **Azure: close data-plane shortcuts.** Migrate Key Vaults to the Azure RBAC permission model (`enableRbacAuthorization=true`) so Contributor no longer implies secret access; restrict VM Run Command and extension permissions on VMs that carry privileged managed identities.

```bash
az keyvault update --name kv-prod-app --resource-group rg-prod \
  --enable-rbac-authorization true
```

7. **Entra ID: protect privileged applications.** Keep Application Administrator and Cloud Application Administrator under PIM, remove users as owners of apps with high-privilege Graph permissions, and use app management policies to restrict credential types on sensitive apps.
8. **Separate the directory-to-cloud bridge.** Alert on and review every use of Azure "elevate access"; keep Global Administrator holders few and eligible-only.
9. **Policy-as-code.** Add a CI rule that fails any new policy granting `iam:PassRole` on `*`, IAM write actions, or `lambda:UpdateFunctionCode` on roles more privileged than the requester.

### Phase 3 — Roll out

- **Pilot:** apply the SCP to a sandbox OU and one workload OU; review `AccessDenied` events in CloudTrail for two weeks to find legitimate automation that needs an exception.
- **Broad:** attach to all workload OUs; migrate Key Vaults and delegated Azure role assignments; apply GCP deny policies at folder level.
- **Enforce:** make policy-as-code checks blocking; rerun graph analysis monthly and treat any new path to admin as a defect with an SLA.
- **Compatibility risks:** IaC pipelines that create roles, account-vending automation, and third-party tools that self-update policies. **Rollback:** detach the SCP or remove the exemption list change via IaC; keep a monitored break-glass role excluded.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Escalation graph analysis and ranking | Cloud security architect | M |
| SCP / deny policy authoring and testing | Cloud platform team | M |
| PassRole / actAs rescoping | Cloud IAM engineer with app teams | L |
| Azure delegated assignment conditions and Key Vault migration | Azure platform team | M |
| Entra app role hardening | Identity team | S |
| Detections for escalation APIs | Detection engineering | S |

## 7. Verification and testing

- `aws iam simulate-principal-policy` for representative workload roles returns a deny for every primitive in the SCP list; because simulator coverage of organization policies can differ from live evaluation, confirm with a live authorized test in a sandbox account.
- PMapper or Cloudsplaining rerun shows zero paths from workload or CI roles to admin.
- GCP Policy Analyzer shows no principal outside the admin group with `iam.serviceAccounts.getAccessToken` on production service accounts.
- Azure: `az role assignment list --all` shows no Owner or User Access Administrator outside PIM-eligible admins; `az keyvault list` shows `enableRbacAuthorization: true` everywhere.
- CI test: a fixture policy containing `iam:PassRole` on `*` fails the policy-as-code gate.
- Authorized purple-team exercise in a non-production account: attempt each primitive from a low-privilege role and confirm both the deny and the alert.

## 8. Detection and monitoring

- **Log sources:** AWS CloudTrail management events and GuardDuty; Azure Activity log and Entra audit logs; GCP Admin Activity audit logs.
- **Signals:** escalation API calls by principals not in the admin set; a principal modifying a policy attached to itself; new access keys, login profiles or service principal secrets on privileged principals; `UpdateAssumeRolePolicy` on admin roles; Azure `Microsoft.Authorization/elevateAccess/action`; GCP `SetIamPolicy` that adds owner or token-creator roles; GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior`.

```kql
// Sentinel: AWS principal modifying IAM attached to itself or minting creds
AWSCloudTrail
| where EventSource == "iam.amazonaws.com" and isempty(ErrorCode)
| where EventName in ("CreatePolicyVersion","SetDefaultPolicyVersion","AttachRolePolicy",
    "PutRolePolicy","AttachUserPolicy","PutUserPolicy","AddUserToGroup",
    "CreateAccessKey","CreateLoginProfile","UpdateLoginProfile","UpdateAssumeRolePolicy")
| where UserIdentityArn !has "platform-iam-admin" and UserIdentityArn !has "AWSReservedSSO_IamAdmin"
| extend Target = tostring(parse_json(RequestParameters).roleName),
         TargetUser = tostring(parse_json(RequestParameters).userName)
| project TimeGenerated, EventName, UserIdentityArn, Target, TargetUser, SourceIpAddress
```

- **Expected false positives:** IaC pipelines and account-vending automation (allowlist by role ARN and correlate with pipeline run IDs); onboarding scripts during new-account setup.

## 9. Incident response playbook

1. **Triage:** reconstruct the chain: starting principal, each escalation call, and the highest privilege reached; check whether the attacker acted as the escalated identity.
2. **Contain:** revoke sessions for every role in the chain (deny on `aws:TokenIssueTime` before now), deactivate newly created keys and login profiles, remove added secrets from Entra apps, disable keys on GCP service accounts.
3. **Eradicate:** revert policy versions and trust policies from IaC; remove group memberships, role assignments and IAM bindings the attacker added; search all regions and linked accounts for further persistence.
4. **Recover:** rotate credentials and secrets reachable from the escalated identity; confirm logging and guardrails were not altered; redeploy compute whose code or metadata was modified.
5. **Lessons learned:** add the exact primitive to the deny policy, add a test to the graph-analysis baseline, and update detections.

## 10. Implementation checklist

- [ ] Escalation graph built for every account, subscription and project
- [ ] SCP denying IAM-write and credential-minting primitives on workload OUs
- [ ] `iam:PassRole` restricted to named roles with `iam:PassedToService`
- [ ] GCP Service Account User / Token Creator granted only on individual service accounts
- [ ] GCP IAM deny policy and key-creation org constraints enforced
- [ ] Permission boundary required for delegated role creation
- [ ] Azure delegated role assignment uses conditions; no standing Owner/UAA
- [ ] Key Vaults on Azure RBAC permission model
- [ ] Entra application admin roles eligible-only via PIM
- [ ] Alerts on escalation API calls and Azure elevate access
- [ ] Policy-as-code blocks escalation primitives in CI
- [ ] Monthly graph re-analysis with SLA for new paths

## 11. References

- AWS IAM User Guide — Permissions boundaries for IAM entities; Granting a user permissions to pass a role
- AWS Organizations — Service control policies
- Microsoft Learn — Delegate Azure role assignment management to others with conditions
- Microsoft Learn — Elevate access to manage all Azure subscriptions and management groups
- Microsoft Learn — Azure Key Vault: Azure RBAC vs access policies
- Google Cloud — IAM deny policies; Service account impersonation; Policy Analyzer
- CIS Amazon Web Services, Microsoft Azure and Google Cloud Platform Foundations Benchmarks — IAM sections
- MITRE ATT&CK T1098.001, T1098.003; CWE-269
