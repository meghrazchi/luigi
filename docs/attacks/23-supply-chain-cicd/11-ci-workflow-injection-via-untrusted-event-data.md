# CI workflow injection via untrusted event data

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [CI cache and cross-workflow artifact poisoning](../23-supply-chain-cicd/14-ci-cache-and-cross-workflow-artifact-poisoning.md), [OS command injection](../08-web-application/09-os-command-injection.md), [Third-party CI action and plugin compromise](../23-supply-chain-cicd/12-third-party-ci-action-and-plugin-compromise.md)
> **Standards:** CWE-94 / CWE-78 / MITRE ATT&CK T1195.002 / OWASP Top 10 CI/CD Security Risks CICD-SEC-4 Poisoned Pipeline Execution

## 1. Summary

Workflow injection happens when a CI pipeline pastes text that an outsider controls (an issue title, a pull request body, a branch name, a commit message) directly into a shell script or another interpreted step. The CI system expands the template before the shell runs, so the text becomes code that executes with the job's token, secrets and network access. Unlike classic poisoned pipeline execution, the attacker never edits the workflow file: a comment or a branch name is enough. The control that matters most is never interpolating untrusted event fields into scripts: pass them through environment variables and treat them as data, and enforce this with a workflow linter in CI.

## 2. How the attack works

CI platforms let workflow authors reference event data with template syntax: `${{ ... }}` in GitHub Actions, `$[[ ... ]]` inputs and predefined variables in GitLab CI, and `$(...)` macro or `${{ }}` template expressions in Azure Pipelines. Template expansion happens before the step runs, as plain text substitution. If the result is a `run:` or `script:` block, the shell parses the substituted text, including any quotes, separators or subshell syntax it contains.

In depth:
- **Untrusted event fields.** In GitHub Actions the fields anyone can set include `github.event.issue.title` and `.body`, `github.event.pull_request.title`, `.body` and `.head.ref`, `github.event.comment.body`, `github.event.review.body`, `github.event.pages.*.page_name`, `github.event.commits.*.message` and `.author.name`/`.email`, `github.event.head_commit.message`, and `github.head_ref`. GitLab equivalents include `CI_MERGE_REQUEST_TITLE`, `CI_MERGE_REQUEST_DESCRIPTION`, `CI_COMMIT_MESSAGE`, `CI_COMMIT_REF_NAME` and `CI_COMMIT_BRANCH` when they are expanded into a script as template text rather than read as variables.
- **Triggers that carry privilege.** The risk is highest on triggers that run in the base repository's context with secrets and a write token for outsider-controlled events: `issues`, `issue_comment`, `pull_request_target`, `workflow_run`, `discussion` and `discussion_comment`. A bot workflow that "labels new issues" or "responds to `/deploy` comments" is a typical target.
- **Indirect sinks.** Untrusted text written into `GITHUB_ENV`, `GITHUB_PATH` or `GITHUB_OUTPUT` without delimiter handling can define new environment variables (for example a loader variable) or outputs that later steps trust. Text passed to `actions/github-script` as interpolated JavaScript has the same problem as shell interpolation.
- **Data from artifacts.** Values read from an artifact produced by an untrusted workflow (a PR number, a branch name) and then interpolated are also untrusted; see [CI cache and cross-workflow artifact poisoning](../23-supply-chain-cicd/14-ci-cache-and-cross-workflow-artifact-poisoning.md).

Why it works: the template syntax looks like a variable, so authors assume it is safe, and the template engine does no escaping for the target language. Public research from 2020 to 2025 (GitHub Security Lab's "untrusted input" series and later large-scale scans) repeatedly found this pattern in popular open-source repositories, and GitHub's security hardening guide calls it out specifically. Once code runs, theft of the job's credentials follows the paths in [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Outsider opens issue, PR or comment with crafted text"] --> B["Privileged trigger fires - issue_comment, pull_request_target"]
    B --> C["Template expands text into run script"]
    C --> D["Shell executes attacker text"]
    D --> E["Job token, secrets and network abused"]
    P1["Pass untrusted fields via env, quote in shell"] -.blocks.-> C
    P2["Least-privilege permissions block"] -.blocks.-> E
    P3["Linter gate - actionlint, zizmor, CodeQL"] -.blocks.-> C
    P4["Avoid privileged triggers for outsider events"] -.blocks.-> B
    DT["Audit log and runtime egress alerts"] -.detects.-> E
```

## 4. Threat model

- **Preconditions:** a workflow on a trigger an outsider can fire interpolates an untrusted field into a script or script-like input; the job holds a token with write scope, secrets or network access worth abusing.
- **Assets at risk / impact:** repository contents and releases (write `GITHUB_TOKEN`), package publish and cloud deploy credentials, caches shared with release jobs, self-hosted runner hosts.
- **Affected environments:** GitHub Actions (most common), GitLab CI/CD, Azure Pipelines, Gitea and Forgejo Actions, and any CI that offers template expansion into scripts; most exposed are public repositories with automation bots.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Workflow code | Never interpolate untrusted event fields into `run`, `script` or `github-script`; use env variables | Prevent | P1 |
| Workflow code | Set `permissions:` to read-only by default and grant per job | Prevent | P1 |
| Triggers | Avoid `issue_comment`, `pull_request_target`, `workflow_run` for privileged work on outsider input, or gate them by author association | Prevent | P1 |
| CI gate | Run actionlint and zizmor or CodeQL workflow queries on every change to workflow files | Prevent | P1 |
| Org settings | Default `GITHUB_TOKEN` permission set to read; restrict Actions from approving PRs | Prevent | P2 |
| Workflow code | Use random delimiters for multi-line writes to `GITHUB_ENV`/`GITHUB_OUTPUT` | Prevent | P2 |
| Runtime | Egress allowlisting on runners | Prevent | P2 |
| Monitoring | Alert on unexpected workflow runs, token use and runner egress | Detect | P2 |
| Response | Runbook to disable a workflow and rotate tokens | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory workflows by trigger; flag every workflow on `issues`, `issue_comment`, `discussion*`, `pull_request_target` and `workflow_run`.
- Search workflow files for template expressions that reference untrusted fields inside `run:` blocks, `script:` blocks and `github-script` inputs. A linter does this better than manual grep; run it over the whole organization.
- Record each job's `permissions:` block and which secrets it references.
- For GitLab and Azure, list jobs that expand MR titles, descriptions, commit messages or branch names inside scripts through template syntax.

### Phase 2 — Implement

1. **Move untrusted values into environment variables** and reference them as shell variables in double quotes. The shell then treats the value as data.

```yaml
on: issues
permissions:
  issues: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: Label by title
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}   # data, not code
        run: |
          case "$ISSUE_TITLE" in
            *bug*) echo "label=bug" >> "$GITHUB_OUTPUT" ;;
          esac
```

2. **Lock down permissions.** Add a top-level `permissions: {}` or `contents: read` and grant write scopes per job only where needed. Set the organization default token permission to read-only.
3. **Gate privileged triggers.** For comment-driven automation, check `github.event.comment.author_association` against `OWNER`, `MEMBER` or `COLLABORATOR` in the job `if:` before any step runs, and never check out PR head code in that job.
4. **Handle multi-line writes safely.** When untrusted text must reach `GITHUB_ENV` or `GITHUB_OUTPUT`, use the documented heredoc form with a random, per-run delimiter, and prefer outputs over environment variables, which can change program behavior.
5. **In `actions/github-script`,** read values from `context.payload` or `process.env` inside the script instead of templating them into the script text.
6. **GitLab and Azure.** Reference predefined variables as shell variables (`"$CI_COMMIT_MESSAGE"`) rather than through template or macro expansion into script text; in Azure prefer runtime variables mapped through `env:` over `$(...)` macros inside scripts.
7. **Add a linter gate** that fails the PR when workflow files change:

```yaml
name: workflow-lint
on:
  pull_request:
    paths: [".github/workflows/**", ".github/actions/**"]
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with: { persist-credentials: false }
      - name: actionlint
        uses: rhysd/actionlint@<full-commit-sha>
      - name: zizmor
        run: pipx run zizmor --min-severity medium .github/workflows
```

### Phase 3 — Roll out

- **Pilot:** run the linters in report mode across the organization and fix public repositories and repositories with deploy rights first.
- **Broad:** enforce the lint job as a required status check through rulesets on default branches.
- **Enforce:** set organization-wide read-only token defaults; require CODEOWNERS review for `.github/workflows/**`.
- **Compatibility risks:** workflows that silently relied on write tokens fail until per-job permissions are added; linter findings on trusted contexts need triage. **Rollback:** grant the missing scope to the specific job rather than raising the organization default.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Organization-wide workflow inventory and lint | AppSec / platform engineering | S |
| Fix injection sinks and permissions | Repository maintainers | M |
| Required lint check and CODEOWNERS for workflows | DevOps / SCM administrators | S |
| Org token defaults and trigger policy | Platform engineering | S |
| Detection for anomalous workflow runs | SOC / detection engineering | M |

## 7. Verification and testing

- **Static gate:** the lint job fails on a test branch that adds an untrusted field to a `run:` block (use a deliberately unsafe fixture workflow in a sandbox repository, not a real payload).
- **Org scan:** zizmor or CodeQL's GitHub Actions query pack reports zero high-severity template-injection findings across repositories.
- **Permissions check:** every workflow has an explicit `permissions:` block; the organization default is read-only (API: `GET /orgs/{org}/actions/permissions/workflow`).
- **Trigger review:** comment-driven workflows check author association before any step, confirmed by a test comment from a non-member account in a sandbox repository producing a skipped job.
- **Stand-in:** in a Gitea or Forgejo Actions stand-in, confirm that the env-variable pattern keeps a benign marker string with shell metacharacters as literal text in job output.

## 8. Detection and monitoring

**Log sources:** GitHub organization audit log (workflow runs, token use, `git.push`, release events), workflow run logs, runner egress or DNS logs, package registry audit logs.

**Key signals:**
- Workflow runs on `issue_comment` or `issues` from non-members followed by pushes, releases or package publishes.
- Runner network connections to destinations outside the allowlist during bot workflows.
- New tags or releases created by `github-actions[bot]` outside the release workflow.

```kql
// Placeholder table names: GitHubAudit, RunnerEgress
GitHubAudit
| where Action in ("workflows.completed_workflow_run")
| where Trigger in ("issue_comment", "issues", "pull_request_target", "workflow_run")
| join kind=inner (GitHubAudit
    | where Action in ("git.push", "release.publish", "package.published")
    | where Actor == "github-actions[bot]") on Repo
| where abs(datetime_diff("minute", TimeGenerated1, TimeGenerated)) < 15
| project TimeGenerated, Repo, Workflow, Trigger, Action1
```

**Expected false positives:** legitimate bots that push labels, changelogs or formatting fixes after comments; release automation triggered by maintainers.

## 9. Incident response playbook

1. **Triage:** identify the workflow, the triggering event and author, and the step output; decide whether attacker text executed.
2. **Contain:** disable the workflow, revoke or rotate every secret the job could read, and invalidate tokens; review recent pushes, tags, releases and packages created by the job.
3. **Eradicate:** fix the injection sink, add explicit permissions, and remove any modified files, tags or packages.
4. **Recover:** republish clean releases from a verified commit, purge caches the job could write, and re-enable the workflow behind the lint gate.
5. **Lessons learned:** add the pattern to the lint configuration, extend the org scan, and review all workflows on the same trigger.

## 10. Implementation checklist

- [ ] All workflows on outsider-triggerable events inventoried
- [ ] No untrusted event field interpolated into `run`, `script` or `github-script`
- [ ] Untrusted values passed via `env:` and quoted
- [ ] Explicit least-privilege `permissions:` in every workflow
- [ ] Organization default `GITHUB_TOKEN` permission is read-only
- [ ] Comment-driven jobs check author association first
- [ ] Random delimiters for multi-line `GITHUB_ENV`/`GITHUB_OUTPUT` writes
- [ ] actionlint and zizmor or CodeQL required on workflow changes
- [ ] CODEOWNERS review for workflow files
- [ ] Alerts on bot pushes and releases after outsider-triggered runs

## 11. References

- GitHub Docs — Security hardening for GitHub Actions (understanding the risk of script injections)
- GitHub Security Lab — Keeping your GitHub Actions and workflows secure (untrusted input)
- GitLab Docs — Pipeline security and CI/CD variable expansion
- Microsoft Learn — Azure Pipelines security: protect against script injection
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-4 Poisoned Pipeline Execution
- MITRE CWE-94: Improper Control of Generation of Code; CWE-78: OS Command Injection
- actionlint and zizmor project documentation
