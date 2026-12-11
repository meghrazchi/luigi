# Exposed secrets / keys

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md)
> **Standards:** CWE-798 / CWE-312 / MITRE ATT&CK T1552.001 (Unsecured Credentials: Credentials In Files) / OWASP Top 10 A07:2021 Identification and Authentication Failures

## 1. Summary
Cloud access keys, API tokens, database passwords and private keys committed to repositories, baked into container images, or printed in CI logs are harvested — often by automated bots within minutes of a public push — and used directly against cloud APIs. Because a valid key is indistinguishable from legitimate use, exposure equals compromise. The most important control is eliminating long-lived static credentials entirely (secrets managers plus OIDC/workload identity federation), backed by push-time secret blocking.

## 2. How the attack works
Credentials committed to code, container images, or configs are harvested and abused.

Keys in public (or internal) repos, build logs, and image layers are scraped within minutes of exposure by automated bots, granting immediate access. Deleting the file in a later commit does not help: the secret remains in git history, forks, and caches. In container images, a secret written by one layer (`COPY .env`, `ARG`/`ENV`) persists even if a later layer deletes it, and anyone who can pull the image can read every layer. CI logs, crash dumps, `.tfstate` files, notebooks and pasted snippets in tickets or chat are other common leak points. The attacker then uses the key from their own infrastructure, typically to enumerate permissions, launch compute for cryptomining, or exfiltrate data.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Developer commits secret or bakes it into image"] --> A2["Artifact published - repo, registry, log"]
    A2 --> A3["Bots scrape and extract secret"]
    A3 --> A4["Secret used against cloud API"]
    A4 --> A5["Data theft, mining, persistence"]
    C1["Pre-commit hook and push protection"] -.blocks.-> A2
    C2["BuildKit secret mounts - no secrets in layers"] -.blocks.-> A2
    C3["Secrets manager + OIDC federation - no static keys"] -.blocks.-> A3
    C4["Short-lived scoped credentials + auto-rotation"] -.blocks.-> A4
    D1["Repo and image secret scanning alerts"] -.detects.-> A2
    D2["CloudTrail new IP/ASN + GuardDuty credential exfil"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** a long-lived, valid credential exists in an artifact the attacker can read (public repo, leaked private repo, pullable image, shared log).
- **Assets at risk / impact:** whatever the credential grants — cloud accounts, databases, SaaS tenants, payment APIs; financial loss from resource abuse; data breach.
- **Affected environments:** Git hosting (GitHub, GitLab, Bitbucket), container registries, CI/CD systems, IaC state, any language/runtime that reads config from files or env.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Secrets manager with runtime injection and rotation | Prevent | P1 |
| CI/CD | OIDC workload identity federation instead of static keys | Prevent | P1 |
| Developer | Pre-commit secret scanning (gitleaks / detect-secrets) | Prevent | P2 |
| Platform | GitHub push protection / GitLab secret detection | Prevent | P1 |
| Build | BuildKit `--mount=type=secret`; image secret scanning | Prevent | P1 |
| Credential policy | Short TTL, scoped, auto-rotated credentials | Prevent | P2 |
| Monitoring | Secret-scanning alerts to SOC; anomalous key usage | Detect | P1 |
| Response | Revocation and rotation runbook | Respond | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Run a full-history scan of every repository (`gitleaks detect` over history, `trufflehog git`) and of released images (Trivy `--scanners secret`).
- Inventory long-lived credentials: IAM user access keys, service-account JSON keys, Azure service principal secrets, PATs; note age and last use.
- Check CI variables, `.tfstate` storage, and log retention for plaintext secrets.

### Phase 2 — Implement
1. Store secrets in AWS Secrets Manager / Azure Key Vault / GCP Secret Manager / HashiCorp Vault and inject at runtime; enable automatic rotation.
2. Remove long-lived CI keys: use OIDC federation (GitHub Actions `id-token: write` + `AssumeRoleWithWebIdentity`, Azure workload identity federation, GCP Workload Identity Federation).
```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: aws-actions/configure-aws-credentials@<full-commit-sha>
    with:
      role-to-assume: arn:aws:iam::111122223333:role/gha-deploy
      aws-region: eu-west-1
```
   Restrict the role trust policy with `token.actions.githubusercontent.com:sub` matching the specific repo and branch/environment.
3. Block secrets before they land with a pre-commit hook:
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.4
    hooks:
      - id: gitleaks
```
4. Enable GitHub secret scanning with push protection at the organization level (or GitLab secret detection), and image scanning (`trufflehog`, Trivy `--scanners secret`) in CI.
5. Keep secrets out of image layers: use BuildKit secret mounts instead of `ARG`/`ENV`/`COPY`.
```dockerfile
# syntax=docker/dockerfile:1
FROM python:3.12-slim
RUN --mount=type=secret,id=pip_token \
    PIP_INDEX_URL="https://user:$(cat /run/secrets/pip_token)@pypi.internal/simple" \
    pip install -r requirements.txt
# build: docker build --secret id=pip_token,src=./token.txt .
```
6. Read secrets at runtime in code rather than from committed config:
```python
import boto3, json
sm = boto3.client("secretsmanager")
db = json.loads(sm.get_secret_value(SecretId="prod/app/db")["SecretString"])
```
7. Disable creation of long-lived keys where possible (GCP `iam.disableServiceAccountKeyCreation`; AWS SCP denying `iam:CreateAccessKey` outside break-glass).
8. Add `.gitignore`/`.dockerignore` entries for `.env`, `*.pem`, `*.tfstate`, credentials files; mask secrets in CI logs.

### Phase 3 — Roll out
- **Pilot:** enable push protection and pre-commit hooks for one team; tune allowlists for test fixtures.
- **Broad:** migrate CI pipelines to OIDC; migrate app config to the secrets manager.
- **Enforce:** fail builds on secret-scan hits; deny long-lived key creation via org policy.
- **Compatibility risks:** legacy tools without OIDC support, false positives blocking pushes. **Rollback:** documented bypass with justification (push protection supports reasons), time-boxed exceptions for legacy keys with rotation.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| History scan and triage of findings | AppSec engineer | M |
| Secrets manager rollout | Platform team | M |
| CI OIDC migration | DevOps | M |
| Push protection and pre-commit | Developer productivity / AppSec | S |
| Rotation runbook and alert routing | Security operations | S |

## 7. Verification and testing
- Run `gitleaks detect` over full git history and Trivy secret scan over released images in CI; fail the build on hits.
- Confirm push protection is enabled in repo/org security settings (organization "Code security" settings show it on for all repos).
- `aws iam list-access-keys` per user / the credential report shows no keys beyond the allowed exceptions; CI pipelines no longer have static cloud key variables.
- `docker history --no-trunc <image>` and a Trivy secret scan show no secrets in layers.
- Rotation test: rotate a secret in the manager and confirm the application picks it up without redeploy.

## 8. Detection and monitoring
- **Log sources:** GitHub/GitLab secret-scanning alerts and audit log, CloudTrail, GuardDuty, Key Vault / Secret Manager audit logs.
- **Signals:** new secret-scanning alerts; access key used from a new IP/ASN or country; GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`; `GetCallerIdentity` followed by enumeration calls from an unfamiliar source.

```spl
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId=AKIA*
| stats earliest(_time) as first_seen values(eventName) as actions by userIdentity.accessKeyId, sourceIPAddress
| where first_seen > relative_time(now(), "-1h")
| lookup known_key_ips accessKeyId as userIdentity.accessKeyId, ip as sourceIPAddress OUTPUT known
| where isnull(known)
```
- **Expected false positives:** developers travelling or on new VPN egress, new CI runner IP ranges.

## 9. Incident response playbook
1. **Triage:** identify the secret, its scope and owner, where and when it was exposed, and whether it was used (CloudTrail/provider logs since exposure).
2. **Contain:** revoke or deactivate the credential immediately — rotation is mandatory even if the repo was made private or the commit removed.
3. **Eradicate:** review all actions taken with the credential; remove attacker-created resources, users, keys; purge the secret from history (`git filter-repo`) and invalidate cached artifacts/images.
4. **Recover:** issue a new credential via the secrets manager (ideally replacing it with federation); redeploy dependents.
5. **Lessons learned:** find why pre-commit/push protection did not catch it; add custom patterns for internal token formats.

## 10. Implementation checklist
- [ ] Full-history repo scan and image scan completed; findings rotated
- [ ] Secrets manager adopted with automatic rotation
- [ ] CI pipelines use OIDC federation; static CI cloud keys removed
- [ ] OIDC trust policies restricted to repo and branch/environment
- [ ] Push protection enabled org-wide
- [ ] gitleaks/detect-secrets pre-commit hook in all repos
- [ ] BuildKit secret mounts used; image secret scan gates release
- [ ] Long-lived key creation denied by org policy
- [ ] `.gitignore`/`.dockerignore` cover secret file types
- [ ] Secret-scanning alerts routed to SOC
- [ ] Anomalous key-usage detection live
- [ ] Revoke-and-rotate runbook with SLA documented

## 11. References
- OWASP Secrets Management Cheat Sheet
- GitHub Docs — "About secret scanning" and "About push protection"
- AWS — "Use IAM roles to connect GitHub Actions to actions in AWS" / IAM OIDC identity providers
- Docker Docs — "Build secrets"
- CIS Software Supply Chain Security Guide
- MITRE ATT&CK T1552.001
