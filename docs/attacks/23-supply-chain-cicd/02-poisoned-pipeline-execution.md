# Poisoned pipeline execution

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md), [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md)
> **Standards:** CWE-829 / CWE-94 / MITRE ATT&CK T1195.002 / OWASP Top 10 CI/CD Security Risks CICD-SEC-4 Poisoned Pipeline Execution

## 1. Summary

Poisoned pipeline execution (PPE) is when someone who can change code in a repository, but should not control the build, gets their own commands run by the CI/CD system with the pipeline's privileges. It works because pipelines run whatever definitions and scripts the triggering commit contains, often with secrets, write tokens and deploy rights attached. The control that matters most is a strict trust boundary: untrusted changes (forks, unreviewed branches) run only in unprivileged jobs without secrets, and privileged jobs run only reviewed code from protected branches.

## 2. How the attack works

A CI system reads its job definitions (for example `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`) and the scripts they call from the repository itself. Anyone who can influence those files for a run that holds privileges can make the pipeline do something else.

In depth:
- **Direct PPE (D-PPE).** The attacker can push a branch or open a pull request that modifies the pipeline definition, and the CI system runs the modified definition with access to secrets.
- **Indirect PPE (I-PPE).** The definition is protected, but it calls files the attacker can change: `Makefile`, `package.json` scripts, test configs, linters' plugin configs, build scripts. The trusted pipeline executes untrusted content.
- **Public PPE (3PE).** In public repositories, any outsider can open a pull request from a fork. Triggers that run fork code in a privileged context are the main risk. In GitHub Actions, `pull_request_target` runs in the context of the base repository with access to secrets and a write-capable `GITHUB_TOKEN`; checking out and building the PR head in that context hands both to the contributor. `workflow_run` chains can create the same problem.
- **Expression injection.** Inline expansion of attacker-controlled fields (issue titles, PR titles, branch names) such as `${{ github.event.pull_request.title }}` inside a `run:` script lets text become shell commands.
- **Self-hosted runner persistence.** Non-ephemeral self-hosted runners shared between public PRs and internal jobs let one poisoned job leave state behind for the next.

Why it matters: the pipeline often holds the most powerful credentials in the organization (registry publish tokens, cloud deploy roles, signing access). Public research and incidents in 2023–2025 repeatedly found popular open-source projects exposing secrets or publish rights through `pull_request_target` and injection flaws. Theft of secrets once code is running is covered in [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md); tampering with the build platform itself in [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker opens PR or pushes branch"] --> B["Changes pipeline file or a script it calls"]
    B --> C["CI triggers on untrusted change"]
    C --> D["Job runs with secrets and write token"]
    D --> E["Secrets exfiltrated or code and releases altered"]
    F["Fork PR approval for outside contributors"] -.blocks.-> C
    G["CODEOWNERS and rulesets on CI files"] -.blocks.-> B
    H["pull_request not pull_request_target for untrusted code"] -.blocks.-> D
    I["permissions read-only by default"] -.blocks.-> D
    J["Environments with required reviewers for deploy secrets"] -.blocks.-> E
    K["Ephemeral isolated runners"] -.blocks.-> E
    B --> M1["Alert: CI definition changed in PR"]
    D --> M2["Alert: unexpected egress or token use from runner"]
```

## 4. Threat model

- **Preconditions:** the attacker can submit code (fork PR, contributor account, compromised developer token); a trigger runs that code or files it controls in a job holding secrets, a write token or deploy rights; pipeline files and called scripts are not protected by review.
- **Assets at risk / impact:** CI secrets, `GITHUB_TOKEN`/`CI_JOB_TOKEN` write access to the repo and packages, cloud deploy roles, release artifacts and caches, self-hosted runner hosts and the networks they sit in.
- **Affected environments:** GitHub Actions, GitLab CI/CD, Jenkins (multibranch and GitHub Branch Source), Azure Pipelines, Bitbucket Pipelines, CircleCI, Buildkite; especially public open-source repos and orgs with shared self-hosted runners.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Triggers | Untrusted code runs only under `pull_request` (no secrets, read token) | Prevent | P1 |
| Triggers | Never check out or execute PR head code in `pull_request_target`/`workflow_run` | Prevent | P1 |
| Token | Workflow-level `permissions:` read-only; org default token read-only | Prevent | P1 |
| Repo | CODEOWNERS plus rulesets/branch protection on CI files and build scripts | Prevent | P1 |
| Repo | Require approval for workflows from fork PRs by outside contributors | Prevent | P1 |
| Secrets | Deploy secrets only in environments with required reviewers and branch rules | Prevent | P1 |
| Code | Pass event fields via `env:` instead of inline `${{ }}` in `run:` | Prevent | P1 |
| Runners | Ephemeral runners, no self-hosted runners for public repos | Prevent | P2 |
| SDLC | Static analysis of workflows (actionlint, zizmor, CodeQL Actions queries) | Detect | P2 |
| Monitoring | Alerts on CI-definition changes and runner anomalies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory pipelines and their triggers; list every workflow using `pull_request_target`, `workflow_run`, `issue_comment` or other triggers that run with secrets for externally influenced events.
- For each privileged job, list what it executes: does it check out `github.event.pull_request.head.sha` or the merge ref, or call scripts from the checked-out tree?
- Check org and repo settings: default `GITHUB_TOKEN` permissions, fork PR approval policy, "Allow GitHub Actions to create and approve pull requests", self-hosted runner groups and which repos can use them.
- In GitLab, check which variables are marked protected and which branches are protected; in Jenkins, check the GitHub Branch Source "Trust" setting for forks.
- Run workflow static analysis across all repos to baseline injection and trigger findings.

### Phase 2 — Implement

1. **Split untrusted and privileged work.** Build and test PR code under `pull_request`, which gets no repository secrets and a read-only token for forks. If a privileged follow-up is needed (for example posting a comment), use `pull_request_target` or `workflow_run` that only reads artifacts as data and never executes them.

```yaml
name: pr-ci
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>  # pin by SHA
        with:
          persist-credentials: false
      - run: make test
```

2. **Default to read-only tokens.** Set the organization default workflow permissions to read, declare `permissions:` at the top of every workflow, and grant write scopes per job only where needed.
3. **Avoid expression injection.** Move untrusted event fields into environment variables and quote them in the shell.

```yaml
- name: Label check
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: |
    printf 'Title: %s\n' "$PR_TITLE"
    # never: echo "${{ github.event.pull_request.title }}"
```

4. **Protect pipeline files.** Add CODEOWNERS for CI files and build scripts and require code-owner review through rulesets or branch protection.

```text
# .github/CODEOWNERS
/.github/workflows/   @corp/platform-security
/.github/actions/     @corp/platform-security
/Makefile             @corp/platform-security
/scripts/ci/          @corp/platform-security
```

5. **Gate deploy secrets with environments.** Store deploy credentials as environment secrets on an environment with required reviewers and a deployment branch rule restricted to `main`; jobs from other refs cannot read them. In GitLab, mark variables as protected so only protected branches and tags receive them.
6. **Fork PR policy.** In repository Actions settings, require approval for workflow runs from fork pull requests from outside collaborators (or all outside contributors for high-value repos). In Jenkins GitHub Branch Source, set fork trust to users with write permission so `Jenkinsfile` changes from forks are not used.
7. **Isolate runners.** Do not attach self-hosted runners to public repositories; use ephemeral runners (`./config.sh --ephemeral`, or autoscaled controllers) in runner groups restricted to specific repos and workflows.
8. **Lint workflows in CI.** Run workflow static analysis on every change to `.github/workflows/`.

```yaml
- name: Workflow security lint
  run: |
    pipx install zizmor
    zizmor --min-severity medium .github/workflows/
```

### Phase 3 — Roll out

- **Pilot:** fix public repos and repos with deploy rights first; convert `pull_request_target` workflows that check out PR code.
- **Broad:** set org-wide read-only token default, roll out CODEOWNERS templates, enable the lint step in warn mode.
- **Enforce:** lint blocking on high findings; rulesets require code-owner approval on CI paths; environments mandatory for production secrets.
- **Compatibility risks:** read-only tokens break workflows that push tags, comment or publish; fork contributors lose secret-dependent checks. **Rollback:** grant explicit per-job `permissions:` rather than reverting the org default; keep an allowlist for vetted workflows.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Trigger and workflow refactoring | Repository maintainers | M |
| Org token defaults, fork policy, rulesets | Platform / SCM admins | S |
| Environments and secret migration | DevOps | M |
| Ephemeral runner platform | Platform engineering | L |
| Workflow linting and detection | AppSec / detection engineering | S |

## 7. Verification and testing

- **Settings audit:** use the GitHub REST API to confirm repo and org default workflow permissions are read-only.

```bash
gh api repos/OWNER/REPO/actions/permissions/workflow \
  --jq '{default: .default_workflow_permissions, approve_prs: .can_approve_pull_request_reviews}'
# expect: default = "read", approve_prs = false
```

- **Fork test:** from an authorized test fork, open a PR that changes a workflow; confirm it waits for approval and that the run has no access to repository or environment secrets.
- **Environment test:** run a deploy job from a non-`main` branch and confirm it is rejected by the deployment branch rule.
- **Lint gate:** a test branch that adds an inline `${{ github.event.issue.title }}` in `run:` fails CI.
- **Runner check:** confirm public repos are not in any self-hosted runner group and runners re-register after each job.

## 8. Detection and monitoring

**Log sources:** GitHub audit log / GitLab audit events, CI job logs, runner host telemetry (EDR, egress proxy), cloud audit logs for deploy roles.

**Key signals:**
- PRs from forks or new contributors that modify CI definitions or build scripts.
- Workflow runs triggered by `pull_request_target` or `workflow_run` that check out a fork ref.
- Runner egress to hosts outside the allowlist; repo settings changes to Actions permissions.

```kql
// GitHubAuditLog is a placeholder table for your GitHub audit stream
GitHubAuditLog
// verify action names against your audit log schema
| where Action startswith "environment."
    or Action in ("repo.update_actions_settings", "workflows.approve_workflow_job")
| project TimeGenerated, Actor, Action, Repository, Details
| order by TimeGenerated desc
```

**Expected false positives:** platform team maintenance of settings; legitimate contributor PRs updating workflows (handle through review rather than alert fatigue).

## 9. Incident response playbook

1. **Triage:** identify the run, trigger, ref and actor; review the job log and the diff that was executed.
2. **Contain:** disable the affected workflow, cancel queued runs, take the runner offline, and revoke the job's tokens; restrict Actions for the repo if needed.
3. **Scope:** list secrets, environments and cloud roles reachable from the job; check audit logs for pushes, tag or release creation, package publishes and cloud API calls made with them.
4. **Eradicate:** rotate every exposed secret, remove unauthorized commits, tags, releases and packages, and fix the trigger or injection flaw.
5. **Recover:** rebuild runners from clean images, re-release from verified commits, and notify downstream users if a release was affected.
6. **Lessons learned:** add the pattern to workflow lint rules and extend CODEOWNERS and environment protection.

## 10. Implementation checklist

- [ ] No workflow checks out or runs PR head code under `pull_request_target` or `workflow_run`
- [ ] Org default `GITHUB_TOKEN` permissions set to read
- [ ] Every workflow declares `permissions:` explicitly
- [ ] Event fields passed via `env:`, never inline in `run:`
- [ ] CODEOWNERS and rulesets protect CI files and build scripts
- [ ] Fork PR workflow approval required for outside contributors
- [ ] Deploy secrets only in protected environments with reviewers
- [ ] GitLab protected variables / Jenkins fork trust configured
- [ ] Third-party actions pinned to full commit SHA
- [ ] Ephemeral runners, none attached to public repos
- [ ] Workflow lint (zizmor/actionlint/CodeQL) gates CI
- [ ] Alerts on Actions settings and CI-file changes

## 11. References

- OWASP Top 10 CI/CD Security Risks — CICD-SEC-4 Poisoned Pipeline Execution
- GitHub Docs — Security hardening for GitHub Actions
- GitHub Security Lab — Keeping your GitHub Actions and workflows secure (preventing pwn requests, untrusted input)
- GitHub Docs — Managing environments for deployment; Automatic token authentication
- GitLab Docs — Protected branches and CI/CD variables (protected variables)
- Jenkins GitHub Branch Source plugin documentation — trust policy for forks
- SLSA specification — Build track requirements
- CIS Software Supply Chain Security Guide
- MITRE ATT&CK T1195.002 Compromise Software Supply Chain
