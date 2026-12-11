# CI/CD OIDC trust misconfiguration

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md)
> **Standards:** CWE-863 / MITRE ATT&CK T1078.004 / OWASP Top 10 CI/CD Security Risks CICD-SEC-2 Inadequate Identity and Access Management

## 1. Summary

CI/CD platforms such as GitHub Actions, GitLab CI and Azure Pipelines can exchange a short-lived OpenID Connect (OIDC) token for cloud credentials, removing the need for long-lived keys. The cloud side decides who may assume a role by matching claims in that token; if the trust policy checks only the issuer and audience, or uses wide wildcards on the subject, any repository or branch on the same CI platform can obtain the role. The control that matters most is an exact, narrowly scoped subject condition (organization, repository and protected branch or environment) on every federated trust, combined with least-privilege role permissions.

## 2. How the attack works

With workload identity federation, the CI job requests a signed JWT from the platform's OIDC issuer (for example `https://token.actions.githubusercontent.com`). The cloud provider validates the signature against the issuer's published keys, then evaluates the role's trust conditions against claims such as `aud`, `sub`, `repository`, `repository_owner`, `ref` and `environment`. If the conditions pass, it returns temporary credentials.

In depth:
- **Missing subject condition.** The issuer is shared by every customer of the CI platform. A trust policy that only checks `aud` (for example `sts.amazonaws.com`) lets a workflow in *any* account on that platform assume the role, because anyone can create a repository and request a token with the same audience.
- **Over-broad wildcards.** Patterns such as `repo:my-org/*` or `repo:*:ref:refs/heads/main` admit forks, personal repositories with similar names, or every repo in a large organization, including low-trust ones.
- **Untrusted triggers.** A subject scoped to the right repository but not to a branch or environment can be satisfied by a pull-request workflow, a feature branch or a compromised contributor's push, so code that never went through review can reach production credentials.
- **Claim confusion.** Custom subject templates, reusable workflows and mutable claims (names that can be re-registered after deletion) can make a condition match a different principal than intended.
- **Over-privileged target role.** Even a well-scoped trust becomes dangerous when the role holds administrator rights, because any pipeline compromise becomes a cloud compromise.

Researchers have repeatedly found production roles in public accounts trusting the GitHub issuer without a subject condition. The impact is direct cloud access with no stolen secret involved, which makes this hard to notice through classic secret-scanning.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Outside or low-trust workflow runs"] --> B["Job requests OIDC token from CI issuer"]
    B --> C["Cloud STS evaluates role trust conditions"]
    C --> D["Temporary cloud credentials issued"]
    D --> E["Actions with role permissions"]
    E --> F["Data access, deployment tampering or persistence"]
    S["Exact sub condition on org, repo, branch or environment"] -.blocks.-> C
    P["Protected branches and required reviewers on environments"] -.blocks.-> A
    O["Org-level guardrail policy and IaC lint"] -.blocks.-> C
    L["Least-privilege role and permission boundary"] -.blocks.-> F
    C --> D1["AssumeRoleWithWebIdentity log with unexpected sub"]
    E --> D2["Role used outside expected pipeline window"]
```

## 4. Threat model

- **Preconditions:** a cloud role, service account or managed identity federated with a CI OIDC issuer; trust conditions that do not pin the subject to trusted repositories and refs; the attacker can run a workflow that satisfies the remaining conditions (any account on the platform, a fork, an unprotected branch).
- **Assets at risk / impact:** everything the role can reach — deployment targets, artifact registries, secrets stores, production data; supply-chain integrity of what the pipeline deploys; possible persistence through new principals.
- **Affected environments:** AWS IAM OIDC identity providers, Azure Entra ID federated identity credentials, Google Cloud Workload Identity Federation, HashiCorp Vault JWT auth, Kubernetes clusters trusting CI tokens; GitHub Actions, GitLab CI, Bitbucket Pipelines, CircleCI, Azure DevOps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Cloud IAM | Exact `sub` condition pinning org, repo and branch or environment | Prevent | P1 |
| Cloud IAM | `aud` condition set to the provider's expected audience | Prevent | P1 |
| Cloud IAM | Least-privilege role per pipeline and per environment | Prevent | P1 |
| CI platform | Protected branches and environments with required reviewers | Prevent | P1 |
| CI platform | Pull-request workflows cannot reach deployment environments | Prevent | P2 |
| IaC / policy | Lint or policy-as-code rejecting federated trusts without `sub` | Prevent | P1 |
| Organization | Permission boundaries or SCPs capping federated roles | Prevent | P2 |
| Monitoring | Alerts on federated assumptions with unexpected subjects | Detect | P2 |
| Response | Playbook to revoke sessions and tighten trust quickly | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory OIDC providers: AWS `aws iam list-open-id-connect-providers`; Azure federated identity credentials on app registrations and user-assigned managed identities; GCP workload identity pools and providers; Vault JWT auth roles.
- For each trusting role, extract conditions and flag: no `sub` condition, `StringLike` with `*` in the repository or ref segment, conditions on `aud` only.
- Map each role to the pipeline that uses it, the environment it deploys and its attached permissions.
- Check CI settings: branch protection, environment protection rules, who can create workflows, and whether forks can run workflows with secrets or `id-token: write`.

```bash
for r in $(aws iam list-roles --query 'Roles[].RoleName' --output text); do
  aws iam get-role --role-name "$r" --query 'Role.AssumeRolePolicyDocument' \
    --output json | grep -q 'token.actions.githubusercontent.com' && echo "$r"
done
```

### Phase 2 — Implement

1. **Pin the subject exactly.** In AWS, use `StringEquals` on both condition keys; prefer the environment form of the subject so environment protection rules apply.

```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:example-org/payments-api:environment:production"
    }
  }
}
```

2. **GCP: restrict the provider with an attribute condition** so tokens from other owners are rejected before any IAM binding is evaluated, then bind the service account to a specific repository principal set.

```bash
gcloud iam workload-identity-pools providers create-oidc github \
  --location=global --workload-identity-pool=ci-pool \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
  --attribute-condition="assertion.repository_owner == 'example-org' && assertion.ref == 'refs/heads/main'"
```

3. **Azure: one federated credential per exact subject.** Federated identity credentials match the subject string exactly; create one per repository and environment and avoid broad patterns.

```bash
az identity federated-credential create --name gh-payments-prod \
  --identity-name deploy-payments-prod --resource-group rg-ci \
  --issuer https://token.actions.githubusercontent.com \
  --subject "repo:example-org/payments-api:environment:production" \
  --audiences api://AzureADTokenExchange
```

4. **Least-privilege per environment.** Separate roles for plan/read-only, staging deploy and production deploy; attach a permission boundary that denies IAM administration and key deletion.
5. **Protect the CI side.** Require reviewers on the `production` environment, restrict it to protected branches, set workflow default `permissions:` to read-only and grant `id-token: write` only to deploy jobs.

```yaml
permissions:
  contents: read
jobs:
  deploy:
    environment: production
    permissions:
      id-token: write
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/deploy-payments-prod
          aws-region: eu-west-1
```

6. **Policy-as-code guardrail.** Fail IaC changes that create federated trusts without an exact subject (for example a Checkov custom policy or an OPA/Conftest rule on Terraform plan JSON).

```rego
package oidc
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_iam_role"
  doc := json.unmarshal(rc.change.after.assume_role_policy)
  st := doc.Statement[_]
  st.Action == "sts:AssumeRoleWithWebIdentity"
  not st.Condition.StringEquals["token.actions.githubusercontent.com:sub"]
  msg := sprintf("%s: OIDC trust lacks exact sub condition", [rc.address])
}
```

7. **Keep session duration short** (`MaxSessionDuration` of one hour for CI roles) and tag sessions with the run ID where supported for traceability.

### Phase 3 — Roll out

- **Pilot:** fix roles with no `sub` condition first (they are exposed to the whole platform); then roles reachable from pull-request workflows.
- **Broad:** migrate every pipeline to environment-scoped subjects; enable the policy-as-code check in warn mode, then blocking.
- **Enforce:** add an organization guardrail (SCP or org policy) and a quarterly trust review.
- **Compatibility risks:** reusable workflows, matrix jobs and tag-based releases produce different subjects; tightening may break them. **Rollback:** keep the previous trust document versioned in IaC and revert per role; never roll back to a missing `sub` condition, only to a slightly broader but still org-scoped one.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory federated trusts | Cloud security | S |
| Rewrite trust policies in IaC | Platform / DevOps | M |
| Split roles per environment | Platform / DevOps | M |
| CI environment protection | Repository admins | S |
| Policy-as-code guardrail | Cloud security / DevOps | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Static check:** the policy-as-code rule fails a test plan containing a trust without `sub`; the inventory script returns no role with only `aud` conditions.
- **Negative test (authorized):** from a test repository in a separate organization, or a feature branch, run a workflow that tries to assume the role and confirm `AccessDenied` on `AssumeRoleWithWebIdentity`.
- **Positive test:** the production workflow on the protected branch succeeds only after the environment reviewer approves.
- **Access analysis:** IAM Access Analyzer external access findings list no federated role open to unexpected principals.

```bash
aws iam get-role --role-name deploy-payments-prod \
  --query 'Role.AssumeRolePolicyDocument.Statement[].Condition' --output json
```

## 8. Detection and monitoring

**Log sources:** AWS CloudTrail (`AssumeRoleWithWebIdentity`), Entra ID workload identity sign-in logs, GCP Cloud Audit Logs for STS token exchange, CI audit logs (workflow runs, environment approvals).

**Key signals:**
- Federated assumption where the subject or repository is not in the approved list.
- Role used outside a known pipeline run window or from unexpected source IPs.
- New or modified OIDC providers or trust policies (`CreateOpenIDConnectProvider`, `UpdateAssumeRolePolicy`).

```kql
// Placeholder table name for CloudTrail ingested into Microsoft Sentinel
AWSCloudTrail
| where EventName == "AssumeRoleWithWebIdentity"
| where UserIdentityType == "WebIdentityUser"
// For web identity events CloudTrail records the token subject in userIdentity.userName
| where UserIdentityUserName !startswith "repo:example-org/"
| project TimeGenerated, UserIdentityUserName, RequestParameters, SourceIpAddress
```

Column names depend on your connector and parser; map the CloudTrail `userIdentity.userName` value for web identity events to whichever column your pipeline uses.

**Expected false positives:** new repositories onboarded without updating the allowlist, renamed repositories, and reusable workflows producing unfamiliar subject formats.

## 9. Incident response playbook

1. **Triage:** identify the role, the subject that assumed it, time window and source; confirm whether the subject belongs to your organization.
2. **Contain:** attach an inline deny or revoke active sessions (AWS "Revoke active sessions" adds a deny on tokens issued before now); tighten or temporarily remove the trust statement.
3. **Scope:** review CloudTrail for all actions by sessions of that role; look for new users, keys, roles, trust changes or data reads.
4. **Eradicate:** remove any persistence created, rotate secrets the role could read, rebuild artifacts the role could have tampered with.
5. **Recover:** redeploy from a trusted commit via the hardened pipeline; re-enable the role with exact subject conditions.
6. **Lessons learned:** add the pattern to policy-as-code, extend the trust inventory to all accounts, and review CI environment protections.

## 10. Implementation checklist

- [ ] All OIDC providers and federated roles inventoried across accounts and subscriptions
- [ ] Every federated trust has an exact `aud` condition
- [ ] Every federated trust pins `sub` to org, repo and branch or environment
- [ ] No `StringLike` wildcards in the repository segment
- [ ] GCP providers have an `attribute-condition` on repository owner
- [ ] Separate least-privilege roles per environment with permission boundaries
- [ ] Production environments require reviewers and protected branches
- [ ] Workflow default permissions read-only; `id-token: write` only on deploy jobs
- [ ] Policy-as-code blocks trusts without `sub` in CI
- [ ] Alerts on unexpected federated subjects and trust policy changes
- [ ] Authorized negative test from an untrusted repository returns AccessDenied
- [ ] Playbook covers session revocation for federated roles

## 11. References

- GitHub Docs — Security hardening with OpenID Connect; Configuring OpenID Connect in Amazon Web Services
- AWS IAM User Guide — Creating a role for web identity or OpenID Connect federation
- Google Cloud — Workload Identity Federation with deployment pipelines
- Microsoft Learn — Workload identity federation for Microsoft Entra ID
- GitLab Docs — OpenID Connect in AWS / GCP
- OWASP Top 10 CI/CD Security Risks
- NIST SP 800-204D — Strategies for the integration of software supply chain security in DevSecOps CI/CD pipelines
