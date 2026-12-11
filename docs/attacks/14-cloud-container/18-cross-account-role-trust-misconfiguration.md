# Cross-account role trust misconfiguration

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [IAM privilege escalation paths](../14-cloud-container/17-iam-privilege-escalation-paths.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md), [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md), [Cloud organization guardrail gaps (SCP and org policy)](../14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md)
> **Standards:** CWE-284 / CWE-863 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1199 (Trusted Relationship) / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Organizations run dozens or hundreds of accounts, subscriptions and projects, linked by roles that one environment can assume in another. When those trusts are broader than intended, such as trusting an entire account, an entire organization, or any principal with a weak condition, a compromise of the least-protected environment becomes a path into the most sensitive one. This plan covers trusts between environments you own and partners you deliberately connect; third-party vendor confused-deputy issues are in [Cross-tenant confused deputy](09-cross-tenant-confused-deputy.md) and CI token trusts in [CI/CD OIDC trust misconfiguration](13-ci-cd-oidc-trust-misconfiguration.md). The control that matters most is that every cross-boundary trust names a specific principal and flows only from higher-trust to lower-trust environments, enforced by an organization-wide guardrail and continuously checked by an external-access analyzer.

## 2. How the attack works

A role trust policy (AWS), a role assignment to a foreign principal (Azure), or an IAM binding for a principal from another project (GCP) defines who may act in an environment. The common failure is trusting a container of identities rather than a specific identity.

In depth:
- **Trusting an account root.** In AWS, a trust policy with `"Principal": {"AWS": "arn:aws:iam::<account>:root"}` delegates the decision to the other account: any principal there that has `sts:AssumeRole` permission on the role can assume it. If the trusted account is a development or sandbox account with loose IAM, its weakest user becomes a path into the trusting account.
- **Wildcard principals with weak conditions.** `"Principal": "*"` guarded only by `aws:PrincipalOrgID` admits every identity in the organization, including sandbox and acquired accounts. A wildcard guarded by a condition that is absent from some requests can be worse.
- **Trust flowing the wrong way.** Production roles trusting development, shared-services roles trusting every workload account, or security-tooling accounts trusted by everything but themselves weakly protected. Role chaining (role A assumes role B, which assumes role C) turns these into multi-hop paths that are hard to see from any single account.
- **Stale trusts.** Roles left over from migrations, decommissioned accounts that later return under different ownership, partner accounts no longer under contract, and role assignments to guest users who have left the partner organization.
- **Azure variants.** Azure Lighthouse delegations that grant Owner or Contributor to a managing tenant's broad group; B2B guest accounts holding subscription roles; multi-tenant apps from a sister tenant with tenant-wide permissions; cross-tenant synchronization that provisions users with group-based roles.
- **GCP variants.** Service accounts from a shared or development project granted roles in production; Service Account User or Token Creator on production service accounts granted to principals in other projects; bindings to whole domains or groups that include external members.

It matters because each environment's owners see only their own side of the trust: the trusting team assumes the trusted environment is well-protected, and the trusted team does not know it has a path into production. Breach investigations frequently show attackers pivoting from a forgotten development account into production through exactly such a trust.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker compromises low-trust account or subscription"] --> A2["Discovers roles that trust this environment"]
    A2 --> A3["Assumes cross-account role"]
    A3 --> A4["Chains further roles into production"]
    A4 --> A5["Data access or control in high-trust environment"]
    C1["Trust names specific role ARN not account root"] -.blocks.-> A3
    C2["Trust direction rules: high to low only"] -.blocks.-> A3
    C3["RCP or SCP restricts STS to approved principals"] -.blocks.-> A3
    C4["Role chaining limited and session tagged with SourceIdentity"] -.blocks.-> A4
    C5["Least-privilege cross-account roles"] -.blocks.-> A5
    D1["Access Analyzer external access findings"] -.detects.-> A2
    D2["AssumeRole from unexpected source account alert"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** a role, role assignment or binding in a high-value environment trusts a principal set that includes identities in a lower-trust environment; the attacker controls any identity in that set, or can create one.
- **Assets at risk / impact:** production data and infrastructure, shared-services accounts (networking, logging, security tooling, identity), and every environment those trust in turn.
- **Affected environments:** AWS Organizations with cross-account IAM roles and resource policies; Azure tenants with Lighthouse, B2B guests and cross-tenant synchronization; GCP organizations with cross-project service accounts and bindings; hybrid multi-cloud federations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Trust policy | Trust specific role ARNs, never account root or `*` without strong conditions | Prevent | P1 |
| Architecture | Documented trust-direction model by environment tier | Prevent | P1 |
| Organization | Resource control policy (RCP) / SCP limiting `sts:AssumeRole` to org and approved partners | Prevent | P1 |
| Session | Require `sts:SourceIdentity`; cap `MaxSessionDuration`; tag sessions | Prevent | P2 |
| Azure | Lighthouse delegations to PIM-eligible groups with least-privilege roles | Prevent | P1 |
| GCP | `iam.allowedPolicyMemberDomains`; cross-project service account use only on named accounts | Prevent | P1 |
| Posture | IAM Access Analyzer with organization zone of trust; Entra access reviews for guests | Detect | P1 |
| Monitoring | Alerts on cross-account assumption from unexpected sources | Detect | P2 |
| Governance | Quarterly trust inventory review | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enable IAM Access Analyzer at the organization level with the organization as zone of trust for external access, plus a per-account analyzer with the account as zone of trust to see intra-org cross-account trusts.
- Export every role trust policy across accounts and classify each principal: specific role ARN, account root, organization wildcard, service, federated.
- Build a trust graph across accounts (PMapper supports multi-account graphs) and tag each account with its tier (production, non-production, sandbox, shared-services, security).
- Flag any edge from a lower tier into a higher tier and any chain longer than two hops.
- Azure: list Lighthouse registration assignments on every subscription, guest users with Azure role assignments, and cross-tenant access settings. GCP: use Policy Analyzer to find bindings whose members belong to other projects or external domains.

```bash
# List roles whose trust contains an account root principal
for r in $(aws iam list-roles --query 'Roles[].RoleName' --output text); do
  aws iam get-role --role-name "$r" --query 'Role.AssumeRolePolicyDocument' \
    --output json | grep -Eq '"arn:aws:iam::[0-9]{12}:root"' && echo "ROOT-TRUST: $r"
done
```

### Phase 2 — Implement

1. **Trust a named role and require a source identity.** Replace account-root trusts with the specific role ARN; require `sts:SourceIdentity` so the original human or workload identity survives role chaining.

```json
{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::444455556666:role/shared-deploy" },
  "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
  "Condition": {
    "StringLike": { "sts:SourceIdentity": "*@example.com" },
    "StringEquals": { "aws:PrincipalOrgID": "o-exampleorgid" }
  }
}
```

2. **Write down trust direction.** Production may be administered from a dedicated, hardened tooling account; production must not trust development, sandbox or general workload accounts. Encode the allowed tier pairs in a policy-as-code rule.
3. **Organization guardrail.** Use an RCP on STS (or an SCP on callers) to deny role assumption by principals outside the organization except listed partner accounts, and an SCP that blocks sandbox OUs from calling `sts:AssumeRole` on production roles.

```json
{
  "Sid": "DenyAssumeFromOutsideOrg",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "sts:AssumeRole",
  "Resource": "*",
  "Condition": {
    "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-exampleorgid" },
    "StringNotEquals": { "aws:PrincipalAccount": ["777788889999"] },
    "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
  }
}
```

4. **Limit sessions.** Set `MaxSessionDuration` to one hour on cross-account roles; role chaining is already capped at one hour by AWS, and short sessions shrink the window after a compromise.
5. **Azure Lighthouse.** Delegate to a managing-tenant group, not individuals; use eligible authorizations (PIM) with approval for anything above Reader; never delegate Owner. Remove delegations when the contract ends.
6. **Azure guests.** Run Entra access reviews on guest users with Azure role assignments; set cross-tenant access settings to allow inbound B2B only from approved partner tenants.
7. **GCP.** Enforce `iam.allowedPolicyMemberDomains` with your customer IDs; grant cross-project access by binding a specific service account on a specific resource, and avoid project-level Service Account User grants to foreign principals.

```bash
gcloud resource-manager org-policies allow \
  iam.allowedPolicyMemberDomains C0abc1234 --organization=123456789012
```

8. **Policy-as-code.** Fail Terraform plans where `assume_role_policy` contains `:root` or a bare `*` principal, unless an approved exception tag is present.

### Phase 3 — Roll out

- **Pilot:** fix the highest-risk edges first (lower tier into production, account-root trusts in production) in one business unit.
- **Broad:** roll the RCP/SCP across OUs in audit mode first by reviewing CloudTrail denies in a test OU; migrate all account-root trusts to named roles.
- **Enforce:** make policy-as-code blocking; make Access Analyzer findings for external access a ticketed SLA.
- **Compatibility risks:** automation that assumes roles from many accounts, AWS services acting through service-linked roles, partner tools. **Rollback:** detach the RCP/SCP or add an exception account; trust policy changes revert from IaC history.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Multi-account trust inventory and tiering | Cloud security architect | M |
| Trust policy rewrite to named principals | Cloud platform team | M |
| RCP / SCP authoring and staged rollout | Cloud platform team | M |
| Lighthouse and guest access cleanup | Azure / identity team | S |
| GCP domain restriction and binding cleanup | GCP platform team | S |
| Detection rules and quarterly review | SOC / cloud governance | S |

## 7. Verification and testing

- The inventory script returns no `:root` trusts in production accounts except documented exceptions.
- Access Analyzer shows zero active external-access findings for roles, apart from archived, justified partner trusts.
- Authorized negative test: from a sandbox account role, attempt `sts:AssumeRole` on a production role and confirm `AccessDenied` (blocked by trust or RCP).
- `aws iam get-role` on each cross-account role shows `MaxSessionDuration` of 3600 and a `sts:SourceIdentity` condition.
- Azure: `az managedservices assignment list` per subscription returns only approved managing tenants; access review completion report for guests is 100%.
- GCP: attempting to bind a member from an unapproved domain fails with an org-policy violation.

## 8. Detection and monitoring

- **Log sources:** CloudTrail `AssumeRole` events in both caller and target accounts (organization trail), Access Analyzer findings, Azure Activity log and Entra audit/sign-in logs for guests and Lighthouse, GCP Admin Activity and Data Access logs for impersonation.
- **Signals:** cross-account assumption where the source account tier is lower than the target; first-time pair of source principal and target role; long role chains in a short window; new Lighthouse registration; new binding with a foreign member.

```kql
// Sentinel: cross-account AssumeRole into production from unexpected accounts
// Placeholder watchlists: ProdAccounts, ApprovedSourceAccounts
AWSCloudTrail
| where EventName == "AssumeRole" and isempty(ErrorCode)
| where RecipientAccountId in (_GetWatchlist('ProdAccounts') | project SearchKey)
| where UserIdentityAccountId != RecipientAccountId
| where UserIdentityAccountId !in (_GetWatchlist('ApprovedSourceAccounts') | project SearchKey)
| extend RoleArn = tostring(parse_json(RequestParameters).roleArn)
| project TimeGenerated, UserIdentityAccountId, UserIdentityArn, RoleArn, SourceIpAddress
```

- **Expected false positives:** new accounts from account vending not yet in the watchlist; AWS service-initiated assumptions; break-glass exercises.

## 9. Incident response playbook

1. **Triage:** identify the source principal and account, the role chain, and actions taken in the target environment.
2. **Contain:** revoke active sessions on the target role (deny on `aws:TokenIssueTime`), remove or narrow the trust statement, and contain the source account per its own playbook.
3. **Eradicate:** remove persistence in the target (new roles, trusts, keys); for Azure, remove the Lighthouse assignment or guest role assignment; for GCP, remove the foreign binding.
4. **Recover:** rebuild trusts as named-principal, least-privilege roles; rotate secrets readable by the role.
5. **Lessons learned:** add the edge type to policy-as-code and the tier model; review other roles trusting the same source.

## 10. Implementation checklist

- [ ] Organization and per-account Access Analyzer analyzers enabled
- [ ] All accounts, subscriptions and projects tagged with a trust tier
- [ ] No account-root or bare-wildcard trusts on production roles
- [ ] Trust direction model documented and enforced in policy-as-code
- [ ] RCP/SCP limits role assumption to org and approved partners
- [ ] `sts:SourceIdentity` required on human-reachable cross-account roles
- [ ] Cross-account roles capped at one-hour sessions
- [ ] Lighthouse delegations use groups, PIM and no Owner
- [ ] Guest users with Azure roles under access review
- [ ] GCP `iam.allowedPolicyMemberDomains` enforced
- [ ] Alerts on unexpected cross-account assumptions
- [ ] Quarterly trust inventory review scheduled

## 11. References

- AWS IAM User Guide — IAM tutorial: Delegate access across AWS accounts using IAM roles; Monitor and control actions taken with assumed roles (source identity)
- AWS Organizations — Resource control policies (RCPs); Service control policies
- AWS IAM Access Analyzer — Zone of trust and external access findings
- AWS Prescriptive Guidance — Data perimeters on AWS
- Microsoft Learn — Azure Lighthouse security best practices; Cross-tenant access settings for B2B collaboration
- Google Cloud — Restricting identities by domain; Best practices for using service accounts across projects
- MITRE ATT&CK T1199, T1078.004
