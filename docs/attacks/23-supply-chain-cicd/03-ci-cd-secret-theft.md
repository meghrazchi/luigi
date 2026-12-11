# CI/CD secret theft

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [Dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md)
> **Standards:** CWE-522 / CWE-532 / MITRE ATT&CK T1552 / OWASP Top 10 CI/CD Security Risks CICD-SEC-6 Insufficient Credential Hygiene

## 1. Summary

CI/CD secret theft is the extraction of credentials that pipelines hold at run time: cloud keys, registry and package publish tokens, signing access, deploy keys and the CI platform's own job tokens. Pipelines concentrate these secrets and run large amounts of third-party code next to them, so one malicious dependency, compromised action or poisoned job can harvest them all. The control that matters most is removing long-lived secrets from pipelines: use short-lived, narrowly scoped credentials issued per job (OIDC federation), and expose each secret only to the specific job and branch that needs it.

## 2. How the attack works

Secrets reach a job as environment variables, files or credential helpers. Anything that executes inside that job, including build tools, dependencies, third-party actions and plugins, runs with the same access and can read them.

In depth:
- **Malicious code in the job.** A compromised third-party action or plugin, a poisoned dependency install script, or code injected through [poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md) reads environment variables and runner memory and sends them out. In March 2025 the widely used `tj-actions/changed-files` GitHub Action was modified to dump runner secrets into build logs (CVE-2025-30066); public repositories exposed those logs to anyone.
- **Log leakage.** Platforms mask registered secret values, but masking matches exact strings. Encoded, split or transformed values (base64, URL-encoding, JSON blobs) and secrets that were never registered are printed in clear text.
- **Artifacts and caches.** `.env` files, kubeconfigs, `~/.docker/config.json`, `.npmrc` with tokens, or `.git/config` with persisted credentials end up in uploaded artifacts, build caches or container image layers.
- **Persisted credentials.** `actions/checkout` stores the job token in `.git/config` by default unless `persist-credentials: false` is set, so later steps and anything uploaded from the workspace can reuse it.
- **Shared and persistent runners.** Non-ephemeral self-hosted runners keep files, Docker credentials and processes between jobs, so one job can read what the next one uses.
- **Platform compromise.** Breaches at CI vendors or tool providers (for example the 2021 Codecov Bash Uploader tampering and the January 2023 CircleCI incident) forced customers to rotate every stored secret.

Why it matters: long-lived CI secrets are rarely rotated, often over-privileged, and valid from anywhere, so a stolen value gives durable access to cloud accounts, registries and production.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Untrusted code runs in job"] --> B["Reads env vars, files, runner memory"]
    B --> C["Exfiltrates via network or build logs"]
    C --> D["Attacker reuses secret outside CI"]
    D --> E["Cloud, registry or prod access"]
    P["Pinned and vetted actions and deps"] -.blocks.-> A
    S["Secrets scoped per job and environment"] -.blocks.-> B
    O["OIDC short-lived federated credentials"] -.blocks.-> D
    N["Runner egress allowlist"] -.blocks.-> C
    M["Log masking and log access control"] -.blocks.-> C
    R["IP and claim conditions on cloud roles"] -.blocks.-> E
    C --> X1["Alert: runner egress to unknown host"]
    D --> X2["Alert: CI credential used from non-CI IP"]
```

## 4. Threat model

- **Preconditions:** a secret is available to a job; untrusted or unvetted code runs in that job; the secret is long-lived or usable outside the CI network; runner egress is unrestricted or logs are readable by outsiders.
- **Assets at risk / impact:** cloud accounts (deploy roles, admin keys), package registry publish rights (enabling downstream supply-chain attacks), container registries, signing services, production databases, SCM tokens with write access.
- **Affected environments:** GitHub Actions, GitLab CI/CD, Jenkins, Azure Pipelines, CircleCI, Bitbucket Pipelines, Buildkite; hosted and self-hosted runners; secret backends (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | OIDC federation (`id-token: write`) instead of stored cloud keys | Prevent | P1 |
| Secrets | Environment-scoped secrets with branch rules and reviewers | Prevent | P1 |
| Secrets | Least-privilege, per-pipeline credentials; no shared org-wide admin keys | Prevent | P1 |
| Code | Pin third-party actions/plugins to commit SHA; allowlist actions | Prevent | P1 |
| Token | Read-only default job token; `persist-credentials: false` | Prevent | P1 |
| Runner | Ephemeral runners; no shared persistent self-hosted runners | Prevent | P2 |
| Network | Runner egress allowlist and DNS logging | Prevent/Detect | P2 |
| Logs | Register derived values as masks; restrict log and artifact access | Prevent | P2 |
| SCM | Secret scanning with push protection | Prevent/Detect | P1 |
| Monitoring | Alert on CI credentials used from outside CI ranges | Detect | P1 |
| Response | Pre-built rotation runbook for every pipeline secret | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the inventory of secrets per org, repo and environment (GitHub, GitLab group/project variables, Jenkins credentials, Azure DevOps variable groups) with owners, scope and last rotation date.
- Classify each secret: replaceable by OIDC? long-lived? privileges? which jobs and branches actually use it?
- List third-party actions, orbs and plugins and whether they are pinned by SHA.
- Scan historical logs, artifacts and caches for leaked secrets with a secret scanner; check whether public repos expose logs.
- Identify self-hosted runners that are persistent or shared across trust levels.

### Phase 2 — Implement

1. **Replace stored cloud keys with OIDC.** Grant `id-token: write` only to the deploy job and constrain the cloud trust policy on repository, branch and environment claims (see [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md)).

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@<full-commit-sha>
        with:
          role-to-assume: arn:aws:iam::111122223333:role/gha-deploy-prod
          aws-region: eu-west-1
      - run: ./deploy.sh
```

2. **Scope remaining secrets.** Move secrets from org/repo level to environments with required reviewers and deployment branch rules; in GitLab use protected and masked variables scoped to environments; in Jenkins use folder-scoped credentials.
3. **Fetch secrets just in time.** Retrieve secrets from Vault or a cloud secret manager inside the step that needs them, using the job's OIDC identity, with short TTLs.

```hcl
# Vault JWT role bound to one repo, branch and environment
resource "vault_jwt_auth_backend_role" "deploy" {
  backend         = "jwt-github"
  role_name       = "app-deploy-prod"
  role_type       = "jwt"
  user_claim      = "sub"
  bound_audiences = ["https://github.com/corp"]
  bound_claims = {
    sub = "repo:corp/app:environment:production"
  }
  token_policies = ["app-deploy-prod"]
  token_ttl      = 900
}
```

4. **Pin and allowlist third-party code.** Pin actions to full commit SHAs, enable "Allow specified actions and reusable workflows" at the org level, and use Dependabot to update pins.
5. **Mask derived values.** When a step derives a sensitive value, register it before any output.

```bash
TOKEN="$(./get-short-lived-token.sh)"
echo "::add-mask::${TOKEN}"
printf 'TOKEN=%s\n' "$TOKEN" >> "$GITHUB_ENV"
```

6. **Ephemeral runners and egress control.** Run self-hosted runners with `--ephemeral` on fresh VMs/pods per job; restrict egress to registries and APIs the pipeline needs (for example with an egress proxy or a runner hardening agent such as StepSecurity Harden-Runner in block mode).
7. **Protect logs and artifacts.** Keep artifact retention short, exclude credential files from uploads, and restrict who can download logs for private repos.
8. **Turn on secret scanning with push protection** for all repos, including partner patterns for cloud and registry tokens.

### Phase 3 — Roll out

- **Pilot:** migrate production deploy pipelines to OIDC and environments first; measure secrets removed.
- **Broad:** enforce action allowlists and SHA pinning; migrate remaining secrets into environments; roll out ephemeral runners.
- **Enforce:** block creation of new org-level secrets except by the platform team; deny long-lived cloud access keys for CI users by policy (for example an SCP denying `iam:CreateAccessKey` for CI principals).
- **Compatibility risks:** egress blocking breaks builds that download tools ad hoc; OIDC needs cloud trust configuration per account. **Rollback:** egress agent in audit mode, keep the old secret disabled (not deleted) for a short window.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Secret inventory and classification | DevOps / AppSec | M |
| OIDC migration and cloud trust policies | Cloud platform team | M |
| Environment scoping and reviewers | Repository owners | S |
| Action allowlist and SHA pinning | Platform / SCM admins | S |
| Ephemeral runners and egress control | Platform engineering | L |
| Detection and rotation runbooks | SOC / detection engineering | M |

## 7. Verification and testing

- **No long-lived cloud keys:** confirm CI principals have no active access keys.

```bash
aws iam list-access-keys --user-name ci-legacy-deployer \
  --query 'AccessKeyMetadata[?Status==`Active`]'   # expect []
```

- **Scope test:** a job on a feature branch cannot read production environment secrets or assume the production role (the OIDC trust policy rejects its `sub` claim).
- **Masking test:** a test job registers a dummy secret, prints transformed variants, and the check confirms the registered value is masked; review that derived values are added with `::add-mask::`.
- **Egress test:** a canary step calling a non-allowlisted host fails and generates an alert.
- **Artifact scan:** run a secret scanner over uploaded artifacts and cache contents in CI.
- **Pinning check:** workflow lint fails on any `uses:` reference that is not a 40-character SHA for third-party actions.

## 8. Detection and monitoring

**Log sources:** cloud audit logs (CloudTrail, Azure Activity/Entra sign-in logs, GCP Cloud Audit Logs), secret manager audit logs, SCM audit log and secret scanning alerts, runner egress/DNS logs, package registry publish logs.

**Key signals:**
- A CI credential used from an IP or ASN outside known runner ranges.
- Secret reads from Vault/secret manager by an identity outside its usual job pattern.
- Package publishes or releases not linked to a pipeline run.
- Secret scanning alerts in logs, artifacts or commits.

```spl
index=aws_cloudtrail userIdentity.type=IAMUser
| search userIdentity.userName="ci-*"
| lookup ci_runner_ranges cidr AS sourceIPAddress OUTPUT is_ci
| where isnull(is_ci)
| stats count values(eventName) values(sourceIPAddress) by userIdentity.userName
```

`aws_cloudtrail` and the `ci_runner_ranges` lookup are placeholders for your own index and runner IP list.

**Expected false positives:** new runner pools not yet in the lookup, VPN or NAT changes, engineers testing with CI credentials (which should itself be discouraged).

## 9. Incident response playbook

1. **Triage:** identify which job, action or dependency exposed which secrets and when; preserve job logs, artifacts and runner images.
2. **Contain:** revoke or disable the exposed secrets immediately, disable the affected workflow or action, and take persistent runners offline.
3. **Scope:** search cloud, registry and SCM audit logs for use of each exposed credential from the exposure time onward; identify any publishes, releases or infrastructure changes.
4. **Eradicate:** rotate every secret the job could read (not only those confirmed leaked), remove malicious actions or dependency versions, and purge logs and artifacts containing secrets.
5. **Recover:** rebuild runners, re-release any artifact published with stolen tokens, and notify downstream consumers if packages were affected.
6. **Lessons learned:** migrate the exposed secret type to OIDC or short-lived credentials and tighten action pinning and egress rules.

## 10. Implementation checklist

- [ ] Secret inventory with owner, scope and rotation date
- [ ] Cloud deploys use OIDC with claim-restricted trust policies
- [ ] `id-token: write` granted only to jobs that need it
- [ ] Remaining secrets scoped to environments with reviewers and branch rules
- [ ] Short-lived secrets fetched just in time from a secret manager
- [ ] Third-party actions pinned to SHA and allowlisted at org level
- [ ] `persist-credentials: false` on checkout; read-only default job token
- [ ] Ephemeral runners; egress allowlist on runners
- [ ] Derived secrets masked; artifact retention minimized
- [ ] Secret scanning with push protection enabled everywhere
- [ ] Alert on CI credentials used outside runner ranges
- [ ] Rotation runbook tested for each critical secret

## 11. References

- OWASP Top 10 CI/CD Security Risks — CICD-SEC-6 Insufficient Credential Hygiene, CICD-SEC-8 Ungoverned Usage of 3rd Party Services
- GitHub Docs — Security hardening for GitHub Actions; Using secrets in GitHub Actions; About security hardening with OpenID Connect
- GitLab Docs — CI/CD variables security; OpenID Connect in GitLab CI/CD
- HashiCorp Vault documentation — JWT/OIDC auth method
- OWASP Secrets Management Cheat Sheet
- CISA/NSA — Defending Continuous Integration/Continuous Delivery (CI/CD) Environments
- NIST SP 800-204D — Strategies for the Integration of Software Supply Chain Security in DevSecOps CI/CD Pipelines
- MITRE ATT&CK T1552 Unsecured Credentials
