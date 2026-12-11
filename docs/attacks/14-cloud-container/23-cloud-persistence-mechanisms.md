# Cloud persistence mechanisms

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md), [IAM privilege escalation paths](../14-cloud-container/17-iam-privilege-escalation-paths.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Cloud application and service principal credential abuse](../14-cloud-container/35-cloud-application-and-service-principal-credential-abuse.md), [Backdoor](../11-malware-endpoint/10-backdoor.md)
> **Standards:** MITRE ATT&CK T1098 (Account Manipulation) / T1098.001 (Additional Cloud Credentials) / T1098.003 (Additional Cloud Roles) / T1136.003 (Create Account: Cloud Account) / T1078.004 (Valid Accounts: Cloud Accounts)

## 1. Summary

Cloud persistence is what an attacker does after the first compromise so that losing the original foothold (a rotated key, a reset password) does not end their access: extra access keys, new users, backdoored role trust policies, secrets added to app registrations, and scheduled or event-driven code that re-creates access. These changes use ordinary control-plane APIs and blend in with administration, so they often survive a "rotate the leaked key" response. The control that matters most is treating every identity- and trust-changing API call as a high-signal event: deny it by guardrail outside a small set of pipeline and break-glass principals, and alert on it in real time from a log store the attacker cannot reach.

## 2. How the attack works

Once an attacker holds a privileged cloud identity, they invest a few API calls in footholds that are independent of the original credential. Unlike host persistence there is no binary to find; the backdoor is configuration.

In depth:
- **Additional credentials on existing identities.** A second access key on an IAM user, a console password added to a user that never had one, a new client secret or certificate on an Entra ID app registration or service principal, a user-managed key on a GCP service account, or a federated identity credential that trusts an external token issuer. The legitimate owner keeps working, so nothing breaks.
- **New identities.** IAM users or roles with plausible names, guest or member accounts in Entra ID, new service accounts, or extra principals in IAM Identity Center and permission sets.
- **Trust backdoors.** Editing a role's trust policy to allow an external account, adding an external OIDC/SAML identity provider, adding a federated domain or a malicious app consent in the tenant, or granting a GCP IAM binding to an outside principal. See [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md) and [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md).
- **Event-driven and scheduled re-creation.** A function triggered by an EventBridge rule, Cloud Scheduler job, Azure Automation runbook or Logic App that re-adds a key or binding whenever defenders remove it, or exfiltrates new credentials as they are created.
- **Compute-level hooks.** Modified instance user data, startup scripts, VM extensions, SSM documents and associations, launch templates or golden images that reinstall access whenever instances (re)start, or container images with an implant pushed to a trusted registry.
- **Resource-policy grants.** A bucket, KMS key, secret, queue or Lambda resource policy that allows an attacker-owned account, which bypasses identity-side clean-up entirely.

It matters because incident responders commonly rotate the obviously compromised credential and stop there. Public reporting on cloud intrusions (for example by groups targeting SaaS and cloud tenants for extortion) repeatedly describes attackers returning through a second key, an added app secret or an external trust they planted on day one. Root causes are broad IAM write permissions, no review of trust policies and resource policies, and no baseline of "who can authenticate as what".

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial privileged access"] --> B["Add credentials to existing identity"]
    A --> C["Create new user, role or service principal"]
    A --> D["Modify trust or resource policy to external principal"]
    A --> E["Deploy scheduled or event-driven re-creation code"]
    B --> F["Access survives original credential rotation"]
    C --> F
    D --> F
    E --> F
    G1["SCP or org policy denying IAM writes outside pipeline"] -.blocks.-> B
    G1 -.blocks.-> C
    G2["Org policy restricting external members and key creation"] -.blocks.-> D
    G3["Least privilege on function and automation deploy rights"] -.blocks.-> E
    B --> D1["Alert on CreateAccessKey and secret additions"]
    D --> D2["Access Analyzer external access findings"]
    E --> D3["New EventBridge rule or scheduler job alert"]
```

## 4. Threat model

- **Preconditions:** the attacker controls an identity with IAM write, app-registration write, trust-policy write, or compute/automation deployment rights; there is no preventive guardrail on those calls and no timely review of the resulting changes.
- **Assets at risk / impact:** every resource reachable by the persisted identity; integrity of the identity plane itself; incident response effectiveness, because eviction fails and the attacker returns; regulatory exposure for prolonged undetected access.
- **Affected environments:** AWS (IAM, IAM Identity Center, STS, Lambda, EventBridge, SSM, EC2 user data), Azure and Entra ID (app registrations, service principals, federated credentials, Automation accounts, Logic Apps, VM extensions), Google Cloud (IAM, service account keys, Workload Identity Federation pools, Cloud Functions, Cloud Scheduler, startup scripts).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | SCP / Azure Policy / org policy denying IAM user, key and trust changes outside the IaC pipeline and break-glass roles | Prevent | P1 |
| Identity | No IAM users or long-lived keys; GCP `iam.disableServiceAccountKeyCreation` enforced | Prevent | P1 |
| Identity | GCP `iam.allowedPolicyMemberDomains`; Entra restrictions on who can register apps and add credentials | Prevent | P1 |
| Identity | Privileged roles just-in-time (PIM, IAM Identity Center with short sessions) | Prevent | P2 |
| Config | Drift detection: IaC is source of truth; out-of-band IAM changes flagged | Detect | P1 |
| Analysis | IAM Access Analyzer external and unused access findings; Entra app credential reports | Detect | P1 |
| Monitoring | Real-time alerts on credential, user, trust, provider and scheduler creation | Detect | P1 |
| Logging | Org-level audit logs in a separate account (see logging tampering) | Detect | P1 |
| Response | Eviction playbook that sweeps every persistence class, not just the leaked key | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an identity baseline per account, subscription and project: IAM users and their keys (`aws iam generate-credential-report`), roles and their trust policies, identity providers, Entra app registrations and service principals with credentials, GCP service accounts with user-managed keys.
- List every principal that can call IAM write APIs, add app credentials, or deploy functions, automation runbooks and scheduler jobs.
- Run IAM Access Analyzer (external access) in every region and account; review all findings that grant access outside the organization.
- Inventory scheduled and event-driven automation: EventBridge rules and their targets, Cloud Scheduler jobs, Automation runbooks and schedules, Logic Apps, SSM associations.
- Compare live IAM against IaC state to find resources nobody can explain.

### Phase 2 — Implement

1. **Guardrail identity writes (AWS).** Attach an SCP that denies identity-creating and trust-changing actions to everyone except the deployment and break-glass roles.

```json
{ "Version": "2012-10-17",
  "Statement": [{ "Sid": "DenyIdentityBackdoors", "Effect": "Deny",
    "Action": ["iam:CreateUser","iam:CreateAccessKey","iam:CreateLoginProfile",
               "iam:UpdateAssumeRolePolicy","iam:CreateOpenIDConnectProvider",
               "iam:CreateSAMLProvider","iam:UpdateLoginProfile"],
    "Resource": "*",
    "Condition": {"ArnNotLike": {"aws:PrincipalArn": [
      "arn:aws:iam::*:role/OrgDeploymentRole",
      "arn:aws:iam::*:role/BreakGlass"]}} }] }
```

2. **GCP org constraints.** Block user-managed key creation and outside members.

```bash
gcloud resource-manager org-policies enable-enforce \
  constraints/iam.disableServiceAccountKeyCreation --organization=ORG_ID
gcloud resource-manager org-policies enable-enforce \
  constraints/iam.disableServiceAccountKeyUpload --organization=ORG_ID
# allowedPolicyMemberDomains takes customer IDs - set via a policy file
gcloud org-policies set-policy allowed-domains.yaml
```

3. **Entra ID.** Set "Users can register applications" to No, restrict app credential management to a dedicated role assigned through PIM, enable app management policies that block password credentials or limit their lifetime, and require admin consent for apps.
4. **Constrain trust policies.** Require `aws:PrincipalOrgID` (or explicit account lists managed in IaC) in role trust and resource policies; see [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md).
5. **Limit automation deployment.** Only pipeline roles may create EventBridge rules with Lambda targets, Automation runbooks, Logic Apps or Scheduler jobs in production; workload roles must not hold `iam:PassRole` on privileged roles.
6. **Drift detection.** Run scheduled `terraform plan` (or AWS Config / Azure Policy / Cloud Asset Inventory feeds) and alert when IAM, trust or scheduler resources exist that IaC did not create.

```bash
terraform plan -detailed-exitcode -lock=false -out=drift.plan
# exit code 2 = drift; pipeline posts the diff to the security channel
```

7. **Continuous external-access analysis.** Enable IAM Access Analyzer with the organization as the zone of trust and route findings to the SOC; in Azure review service principals with credentials via Microsoft Graph; in GCP use Policy Analyzer and Security Command Center IAM findings.

### Phase 3 — Roll out

- **Pilot:** apply the SCP and org constraints to a sandbox OU/folder; check that pipelines, vendor integrations and break-glass procedures still work.
- **Broad:** extend to non-production, then production; migrate any remaining IAM-user integrations to roles or workload identity federation first.
- **Enforce:** attach guardrails at the organization root; make drift alerts page the on-call for production identity changes.
- **Compatibility risks:** third-party tools that create their own users or keys, legacy CI using access keys, teams that hand-edit trust policies. **Rollback:** guardrails are scoped by principal ARN, so add a time-boxed exception for one role rather than detaching the policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Identity and trust baseline | Cloud security engineer | M |
| SCP / org policy / Entra settings | Cloud platform / identity team | M |
| Drift detection pipeline | DevOps / platform | M |
| Detection rules and Access Analyzer routing | Detection engineering | S |
| Eviction playbook and exercise | Incident response | S |

## 7. Verification and testing

- From a non-pipeline test role, `iam:CreateAccessKey` and `iam:UpdateAssumeRolePolicy` return `AccessDenied` with an explicit SCP deny in the error message.
- `gcloud resource-manager org-policies describe constraints/iam.disableServiceAccountKeyCreation --organization=ORG_ID` shows enforcement; creating a key in a test project fails.
- Entra: a standard test user cannot register an application or add a secret to an existing one.
- The credential report shows no IAM users with active keys outside documented exceptions.
- Drift test: create an untracked role in a sandbox and confirm the drift alert fires within the target time.
- Purple-team exercise (authorized, in scope): add a benign extra credential in a test account and measure time to detect and to evict.

## 8. Detection and monitoring

- **Log sources:** CloudTrail organization trail, Entra ID audit logs, Azure Activity log, GCP Admin Activity audit logs, IAM Access Analyzer, Security Command Center, GuardDuty.
- **Key signals:** `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateAssumeRolePolicy`, `CreateOpenIDConnectProvider`, `PutRolePolicy`, `AttachUserPolicy`, `PutRule`/`PutTargets` with Lambda targets; Entra "Add service principal credentials", "Update application – Certificates and secrets management", "Add federated identity credential"; GCP `google.iam.admin.v1.CreateServiceAccountKey`, `SetIamPolicy` adding external members, `CreateWorkloadIdentityPoolProvider`.

```yaml
title: Cloud identity persistence change outside pipeline
logsource: { product: aws, service: cloudtrail }
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName:
      - CreateUser
      - CreateAccessKey
      - CreateLoginProfile
      - UpdateAssumeRolePolicy
      - CreateOpenIDConnectProvider
      - CreateSAMLProvider
  pipeline:
    userIdentity.arn|contains: 'role/OrgDeploymentRole'
  condition: selection and not pipeline
falsepositives:
  - Approved break-glass use with a change ticket
level: high
```

- **Expected false positives:** break-glass sessions, onboarding of new vendor integrations, identity team maintenance; correlate with change tickets and require a named approver.

## 9. Incident response playbook

1. **Triage:** establish the first compromised identity and the time window; pull every identity, trust, resource-policy and automation change made by that identity or its sessions.
2. **Contain:** apply a deny-all session policy or revoke sessions (IAM role "Revoke active sessions", Entra "Revoke sessions", disable the GCP service account); block the attacker's external account IDs and IdPs at the guardrail layer.
3. **Eradicate:** sweep all persistence classes, not just the known key: extra keys and passwords, new users and roles, trust policies, identity providers, app secrets and federated credentials, resource policies, EventBridge rules, scheduler jobs, runbooks, user data, startup scripts, SSM associations and images.
4. **Recover:** redeploy IAM from IaC as the source of truth; rotate secrets the attacker could read; re-enable anything they disabled, using [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md) recovery steps.
5. **Lessons learned:** add the guardrail that would have blocked each persistence change; time the eviction and set a target for the next exercise.

## 10. Implementation checklist

- [ ] Identity, trust and resource-policy baseline per account, subscription and project
- [ ] SCP denies user, key, login profile, trust and IdP changes outside pipeline and break-glass
- [ ] GCP key-creation and key-upload constraints and allowed member domains enforced
- [ ] Entra app registration and credential management restricted and PIM-gated
- [ ] Trust and resource policies require organization ID or IaC-managed account lists
- [ ] Automation and scheduler deployment limited to pipeline roles
- [ ] IaC drift detection alerts on unmanaged IAM and scheduler resources
- [ ] IAM Access Analyzer and equivalents route external-access findings to SOC
- [ ] Real-time alerts on credential, identity and trust changes tested
- [ ] Eviction playbook covers every persistence class and is exercised yearly

## 11. References

- MITRE ATT&CK Cloud Matrix — Persistence tactic (T1098, T1136.003)
- AWS Security Incident Response Guide
- AWS Organizations — Service control policies (SCP) examples
- AWS IAM Access Analyzer documentation
- Microsoft Entra ID — Application management policies and "Restrict who can create applications"
- Google Cloud — Organization Policy constraints for IAM; Best practices for managing service account keys
- CIS AWS, Azure and Google Cloud Foundations Benchmarks — IAM sections
- NIST SP 800-53 Rev. 5 — AC-2 Account Management, CM-3 Configuration Change Control
