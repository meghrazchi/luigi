# Cloud organization guardrail gaps (SCP and org policy)

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Disabling cloud security services and unused-region abuse](../14-cloud-container/34-disabling-cloud-security-services-and-unused-region-abuse.md), [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md)
> **Standards:** CWE-693 / MITRE ATT&CK T1578 / MITRE ATT&CK T1484.002 / MITRE ATT&CK T1562

## 1. Summary

Organization-level guardrails — AWS Service Control Policies (SCPs) and resource control policies, Azure Policy and management-group structure, and Google Cloud Organization Policy constraints — are the preventive backstop that stops even an account admin from doing dangerous things (disabling logging, leaving approved regions, making data public, deleting detection services). When these guardrails are missing, misconfigured, or applied at the wrong scope, a compromise of a single account's admin role has no ceiling above it. Equally dangerous is the inverse attack: modifying the organization policy itself to weaken protection for every account (ATT&CK T1484.002 domain/tenant policy modification, T1578 modify cloud compute infrastructure). The control that matters most is a complete, tested set of preventive guardrails attached at the org/management-group root, with the ability to change those guardrails restricted to a small, monitored set of principals.

## 2. How the attack works

IAM policies grant permissions; org guardrails take permissions away regardless of what IAM allows. If the guardrails are incomplete, IAM is the only thing standing between an attacker and account-wide damage — and IAM in a compromised account can be rewritten by the attacker. If the guardrails exist but their management is not itself protected, the attacker simply edits or detaches them.

In depth:
- **Missing preventive guardrails.** No SCP denying logging/detection changes, no region restriction, no deny on making resources public, no protection for security roles — so an account admin (or an attacker who becomes one) can do all of these freely.
- **Wrong scope or structure.** SCPs attached to a leaf account but not inherited by the root, Azure Policy assigned at a subscription instead of the management-group root, or a flat account/project structure with no OUs/management groups/folders to target policy at.
- **Policy modification (T1484.002).** Detaching an SCP, editing an organization policy constraint to `allowAll`, changing an Azure Policy assignment to Audit-only, or removing a `DeployIfNotExists` remediation — weakening protection for every child account at once.
- **Allow-list drift and broad exceptions.** Break-glass exemptions or `NotAction` carve-outs that grow until the guardrail is effectively off; condition keys (for example a missing `aws:PrincipalArn` anchor) that make a deny bypassable.
- **Inheritance and merge surprises.** Google Cloud policy inheritance with `inheritFromParent=false` resetting a child, or Azure "exclusion" scopes silently exempting a subscription.

Why it matters: guardrails are the control that limits blast radius for almost every other cloud attack in this category; their absence or weakening quietly removes that ceiling. Root causes are guardrails never fully designed, applied at inconsistent scope, no change control or monitoring on the policies themselves, and no continuous test that they still deny what they should.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains account admin or org-management rights"] --> B["Finds missing or weak guardrails"]
    B --> C["Or detaches and edits org policy to allowAll"]
    C --> D["Disables logging, goes public, leaves region"]
    D --> E["Account-wide damage with no ceiling"]
    F["Complete preventive guardrails at org root"] -.blocks.-> B
    G["Restrict and monitor who can change policies"] -.blocks.-> C
    H["Policy-as-code change control and review"] -.blocks.-> C
    I["Continuous guardrail testing and drift detection"] -.blocks.-> B
    C --> D1["Alert on DetachPolicy or UpdatePolicy"]
    B --> D2["Posture scan flags missing guardrail"]
```

## 4. Threat model

- **Preconditions:** the organization lacks a complete set of preventive guardrails, or the ability to modify guardrails is held broadly, or guardrails are attached at a scope that leaves accounts uncovered; no monitoring on policy changes.
- **Assets at risk / impact:** the entire organization's blast-radius ceiling — logging integrity, data confidentiality, region containment, detection coverage, and resistance to persistence — all of which depend on these guardrails.
- **Affected environments:** AWS Organizations (SCPs, resource control policies, declarative policies), Azure management groups and Azure Policy, Google Cloud resource hierarchy and Organization Policy constraints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Structure | OU / management-group / folder hierarchy to target policy | Prevent | P1 |
| Guardrail | Core preventive guardrails attached at the org/root scope | Prevent | P1 |
| Guardrail | Protect logging, detection and security roles from change | Prevent | P1 |
| Guardrail | Region and public-access restrictions org-wide | Prevent | P1 |
| Governance | Restrict who can create, edit, detach org policies | Prevent | P1 |
| Change control | Policies managed as code with review and CI validation | Prevent | P2 |
| Exceptions | Narrow, documented, time-boxed break-glass carve-outs | Prevent | P2 |
| Posture | Continuous scan for missing/weakened guardrails and drift | Detect | P1 |
| Monitoring | Alert on policy create/update/detach events | Detect | P1 |
| Response | Reattach/restore policy and assume-compromise runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: map the OU structure and list SCPs and where they attach (`aws organizations list-policies --filter SERVICE_CONTROL_POLICY`, `list-targets-for-policy`); confirm a deny-based guardrail set is attached at the root and all workload OUs, not just leaf accounts.
- Identify who holds `organizations:*`, SCP write, or management-group/org-policy admin.
- Azure: review the management-group hierarchy and which initiatives are assigned at the root vs subscriptions, and any exclusion scopes.
- Google Cloud: list organization policy constraints and where `inheritFromParent=false` or `allowAll` resets protection.
- Gap-check against a control catalog: logging protection, detection protection, region restriction, public-access denies, root-user protection, security-role protection.

### Phase 2 — Implement

1. **Build the hierarchy.** Organize accounts into OUs (workloads, sandbox, security, infrastructure) / management groups / folders so guardrails can be targeted and inherited consistently.
2. **Attach core preventive guardrails at the root.** A baseline SCP set that denies the highest-impact actions regardless of IAM, including protecting its own enablers.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectOrgAndGuardrailManagement",
      "Effect": "Deny",
      "Action": [
        "organizations:LeaveOrganization", "organizations:DetachPolicy",
        "organizations:DisablePolicyType", "organizations:DeletePolicy",
        "account:CloseAccount"
      ],
      "Resource": "*",
      "Condition": { "ArnNotLike": {
        "aws:PrincipalArn": "arn:aws:iam::*:role/OrgAdminBreakGlass" } }
    },
    {
      "Sid": "DenyPublicAndRootDamage",
      "Effect": "Deny",
      "Action": ["ec2:DisableImageBlockPublicAccess",
        "s3:PutAccountPublicAccessBlock"],
      "Resource": "*",
      "Condition": { "ArnNotLike": {
        "aws:PrincipalArn": "arn:aws:iam::*:role/OrgAdminBreakGlass" } }
    }]
}
```

2b. Combine with the logging/detection protection SCP (see [cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md) and [disabling cloud security services](../14-cloud-container/34-disabling-cloud-security-services-and-unused-region-abuse.md)) and the region restriction (see [cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md)).

3. **Azure.** Assign built-in and custom initiatives at the management-group root with `Deny` and `DeployIfNotExists` effects (allowed locations, require diagnostic settings, deny public network access), minimize exclusion scopes, and apply resource locks on policy assignments.

```bash
az policy assignment create --name "allowed-locations" \
  --scope "/providers/Microsoft.Management/managementGroups/root" \
  --policy "e56962a6-4747-49cd-b67b-bf8b01975c4c" \
  --params '{"listOfAllowedLocations":{"value":["westeurope","northeurope"]}}'
```

4. **Google Cloud.** Set organization policy constraints at the org node with enforcement that children cannot loosen where not intended, for example restrict resource locations, require OS Login, and block public IAM members.

```bash
gcloud resource-manager org-policies enable-enforce \
  iam.allowedPolicyMemberDomains --organization=123456789012
gcloud resource-manager org-policies set-policy policy.yaml \
  --organization=123456789012   # pins constraints/gcp.resourceLocations
```

5. **Restrict guardrail management.** Limit `organizations:*`/SCP write, management-group/policy admin, and org-policy admin to a small set of principals in the security/org account, protected by the SCP above and MFA.
6. **Manage policies as code.** Keep SCPs, Azure initiatives and org policies in version control with peer review and a CI step that validates syntax and runs a policy test suite before deployment.
7. **Narrow exceptions.** Replace broad `NotAction`/exclusion carve-outs with specific, documented, time-boxed break-glass roles, and anchor denies with principal conditions.

### Phase 3 — Roll out

- **Pilot:** attach the guardrail set to a sandbox OU/management group and run workloads for 1–2 weeks, watching for unexpected denies.
- **Broad:** attach at the root and workload OUs; migrate subscription-level assignments up to the management-group root; remove redundant leaf attachments.
- **Enforce:** account/project vending applies the hierarchy and guardrails automatically; posture tooling alarms on any account outside the structure or any weakened policy.
- **Compatibility risks:** root-level denies can block legitimate but unusual operations; tightening exclusions can surface hidden dependencies. **Rollback:** detach from a single OU and keep the prior policy version in source control for a fast revert; test every change in the sandbox OU first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| OU / management-group / folder design | Cloud platform / security | M |
| Core guardrail policy authoring | Cloud security | M |
| Guardrail-management access restriction | IAM / org admins | S |
| Policy-as-code pipeline and tests | DevOps / cloud security | M |
| Posture and drift detection | Detection engineering | S |
| Account/project vending integration | Cloud platform team | M |

## 7. Verification and testing

- **Coverage:** confirm the guardrail set is attached at the root and inherited by every workload OU/management group/folder (list targets for each policy).
- **Deny tests:** from a member-account admin role in a sandbox, attempt a protected action (stop logging, make a resource public, leave approved region, detach a policy) and confirm explicit deny.
- **Management restriction:** confirm a non-org-admin principal cannot detach or edit a policy.
- **Drift:** posture tool (AWS Config conformance pack, Azure Policy compliance, GCP org-policy audit) reports no account missing a required guardrail.
- **Policy-as-code:** a test PR that weakens a guardrail to `allowAll` fails the CI policy test.
- **Negative regression:** periodically re-run the deny test suite to catch silent drift.

## 8. Detection and monitoring

**Log sources:** CloudTrail (`organizations.amazonaws.com` events via the management account), Azure Activity Log for policy assignment changes, Google Cloud Admin Activity audit logs for `SetOrgPolicy`, and posture-tool compliance streams.

**Key signals:**
- AWS `DetachPolicy`, `DeletePolicy`, `UpdatePolicy`, `DisablePolicyType`, `LeaveOrganization`.
- Azure `Microsoft.Authorization/policyAssignments/delete` or changes setting an assignment to `Audit`/`Disabled`, and removal of resource locks.
- Google Cloud `google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy` / `DeletePolicy`, or constraints changed to `allowAll` / `inheritFromParent=false`.
- Posture tool reporting a previously-covered account now non-compliant.

```yaml
title: Organization Guardrail Modified or Detached
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: organizations.amazonaws.com
    eventName:
      - DetachPolicy
      - DeletePolicy
      - UpdatePolicy
      - DisablePolicyType
      - LeaveOrganization
  condition: selection
level: high
```

**Expected false positives:** planned guardrail changes through the policy-as-code pipeline with change tickets, new OU onboarding, and approved exception additions.

## 9. Incident response playbook

1. **Triage:** identify the principal and session that changed or detached the policy, and whether a change ticket matches; treat an unexplained change as compromise.
2. **Contain:** reattach or restore the policy from source control immediately, disable the principal's credentials, and revoke sessions.
3. **Scope:** during the weakened window, review all member accounts for actions the guardrail would normally have blocked (public resources, disabled logging, out-of-region activity, new trust relationships).
4. **Eradicate:** remediate any damage done during the gap and remove attacker persistence; tighten who can manage policies.
5. **Recover:** verify full guardrail coverage and that management access is minimal and MFA-protected.
6. **Lessons learned:** add the missing guardrail or the policy-change alert, and move manual policy edits into the reviewed pipeline.

## 10. Implementation checklist

- [ ] OU / management-group / folder hierarchy in place for targeting policy
- [ ] Core preventive guardrails attached at the org/root scope and inherited
- [ ] Guardrails protect logging, detection services and security roles
- [ ] Region and public-access restrictions enforced org-wide
- [ ] Ability to create/edit/detach policies restricted to few MFA principals
- [ ] Policies managed as code with review and CI validation tests
- [ ] Break-glass exceptions narrow, documented and time-boxed
- [ ] Continuous posture scan for missing or weakened guardrails
- [ ] Alerts on policy create/update/detach events
- [ ] Account/project vending applies hierarchy and guardrails automatically
- [ ] IR runbook to restore policy and sweep the weakened window

## 11. References

- AWS Organizations User Guide — Service control policies and resource control policies
- AWS — Best practices for a multi-account environment (Organizations, OUs) and the AWS Security Reference Architecture
- Microsoft Learn — Azure management groups and Azure Policy (assignment scope, effects, exclusions)
- Google Cloud — Organization Policy Service and resource hierarchy
- MITRE ATT&CK T1484.002 Domain or Tenant Policy Modification and T1578 Modify Cloud Compute Infrastructure
- CIS Benchmarks for AWS, Azure and Google Cloud — Governance and policy sections
- NIST SP 800-53 Rev. 5 — AC-3 Access Enforcement and CM-6 Configuration Settings
