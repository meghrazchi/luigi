# Third-party CI action and plugin compromise

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md), [Self-hosted CI runner compromise](../23-supply-chain-cicd/13-self-hosted-ci-runner-compromise.md), [Package publish token abuse and missing trusted publishing](../23-supply-chain-cicd/16-package-publish-token-abuse-and-missing-trusted-publishing.md)
> **Standards:** CWE-829 / CWE-494 / CWE-1357 / MITRE ATT&CK T1195.001 / T1552 / OWASP Top 10 CI/CD Security Risks CICD-SEC-3 Dependency Chain Abuse and CICD-SEC-8 Ungoverned Usage of 3rd Party Services

## 1. Summary

Pipelines run code written by strangers: GitHub Actions from the Marketplace, GitLab CI components and includes, CircleCI orbs, Jenkins plugins, Azure DevOps extensions. That code runs inside the job with the job's secrets and token. When one of those components is compromised, every pipeline that pulls it by a mutable reference runs the attacker's version on its next build. The March 2025 `tj-actions/changed-files` compromise (CVE-2025-30066), which followed a compromise of `reviewdog/action-setup`, showed how one popular action can leak secrets from thousands of repositories within hours. The control that matters most is pinning every third-party component to an immutable reference (a full commit SHA or digest), combined with an organization allowlist and least-privilege job tokens.

## 2. How the attack works

A workflow line such as `uses: owner/action@v4` resolves a Git tag at run time. Tags and branches are mutable: anyone with write access to the action's repository, or anyone who steals a maintainer token, can move `v4` to a new commit. Every consumer then runs the new code without a change in their own repository, review or diff.

In depth:
- **Tag repointing.** In the `tj-actions/changed-files` incident, the attacker moved existing version tags to a malicious commit that printed runner memory, including secrets, into the build log. Repositories with public logs exposed those secrets to anyone. The entry point was traced to a token stolen through another compromised action (`reviewdog/action-setup`, CVE-2025-30154), showing how actions depend on each other transitively.
- **Composite and nested actions.** A composite action or reusable workflow can itself `uses:` other actions by tag. Pinning the top level by SHA does not pin what it calls internally unless the author also pinned.
- **Maintainer takeover and repojacking.** Renamed or deleted action owners, expired maintainer email domains and phished maintainer accounts give attackers the same capability; see [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md).
- **Other ecosystems.** Jenkins plugins install from the update center with controller-level privileges; CircleCI orbs are referenced by semantic version; GitLab `include:` can pull remote YAML by URL or project ref; Azure DevOps Marketplace extensions add tasks that run on agents. Each has the same mutable-reference and trust problem.
- **Container-based actions.** Actions that run `docker://image:tag` pull a mutable tag at run time, which shifts the trust question to the registry.

Why it matters: third-party CI components are often adopted by copy-paste from documentation, rarely reviewed, and run with full job privileges, which typically include deploy credentials and a write token.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains write to action repo or maintainer token"] --> B["Moves version tag to malicious commit"]
    B --> C["Consumer workflows resolve tag at run time"]
    C --> D["Malicious step runs with job secrets"]
    D --> E["Secrets leaked to logs or attacker endpoint"]
    P1["Pin to full commit SHA or image digest"] -.blocks.-> C
    P2["Org allowlist of actions and reusable workflows"] -.blocks.-> C
    P3["Least-privilege token and scoped secrets"] -.blocks.-> E
    P4["Runner egress allowlist"] -.blocks.-> E
    DT["Advisory feed and pin drift monitoring"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** pipelines reference third-party components by tag, branch or version range; the organization allows any action or plugin; jobs hold secrets or write tokens; logs are readable by outsiders or egress is open.
- **Assets at risk / impact:** CI secrets, cloud deploy roles, package publish tokens, signing access, repository write access, and through them production systems and downstream users.
- **Affected environments:** GitHub Actions, GitLab CI components and remote includes, CircleCI orbs, Jenkins plugins and shared libraries, Azure DevOps extensions, Bitbucket Pipes, Buildkite plugins.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Workflow code | Pin third-party actions, orbs and includes to full commit SHA or digest | Prevent | P1 |
| Org settings | Allow only listed actions and reusable workflows (GitHub "allow specified actions") | Prevent | P1 |
| Workflow code | Least-privilege `permissions:` and job-scoped secrets | Prevent | P1 |
| Governance | Review and approve new third-party components before use | Prevent | P2 |
| Dependency management | Dependabot or Renovate updates pins with review | Prevent | P2 |
| Runtime | Runner egress allowlist and no secrets in logs readable by outsiders | Prevent | P2 |
| Jenkins | Plugin allowlist, pinned versions, controller hardening | Prevent | P2 |
| Monitoring | Subscribe to advisories; alert on unpinned references and known-bad SHAs | Detect | P1 |
| Response | Runbook to block a component org-wide and rotate exposed secrets | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Extract every `uses:` reference in `.github/workflows/**` and `action.yml` files across the organization, plus GitLab `include:`/`component:`, CircleCI `orbs:`, Jenkins plugin lists and Azure DevOps installed extensions.
- Classify each reference: first-party, verified creator, other third-party; pinned by SHA, tag, branch or version range.
- Map which secrets and token permissions each job with a third-party component holds.
- Check whether workflow logs of public repositories could expose secrets and whether runners have open egress.

### Phase 2 — Implement

1. **Pin by full commit SHA** and keep the version as a comment so update bots can manage it:

```yaml
steps:
  - uses: actions/checkout@<40-char-commit-sha>   # v4.2.2
    with:
      persist-credentials: false
  - uses: some-org/build-action@<40-char-commit-sha>   # v3.1.0
```

2. **Enforce pinning and an allowlist at the organization level.** In GitHub organization Actions settings choose "Allow enterprise, and select non-enterprise, actions and reusable workflows", list approved actions by owner/repo, and enable the policy that requires actions to be pinned to a full-length commit SHA where available.
3. **Automate updates with review.** Configure Dependabot for the `github-actions` ecosystem so pin bumps arrive as pull requests with release notes and diffs:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule: { interval: "weekly" }
    groups:
      actions: { patterns: ["*"] }
```

4. **Reduce what a compromised component can reach.** Set `permissions:` per job, expose secrets only to the step that needs them, prefer OIDC short-lived credentials over static secrets, and apply an egress allowlist on runners.
5. **Vendor or fork critical components** (for example release and signing actions) into an organization-owned repository that is reviewed and pinned internally.
6. **Container actions:** reference images by digest (`docker://registry/image@sha256:...`).
7. **Other platforms:** pin CircleCI orbs to exact versions and allow only certified or approved orbs in organization security settings; pin GitLab components and remote includes to a commit SHA or protected tag in a project you control; maintain a Jenkins plugin allowlist with pinned versions in configuration-as-code and update through a staging controller.

### Phase 3 — Roll out

- **Pilot:** pin and allowlist in repositories with deploy or publish rights first.
- **Broad:** run an automated pinning tool across all repositories and merge through normal review.
- **Enforce:** turn on the organization SHA-pinning and allowlist policies; add a CI lint (zizmor `unpinned-uses` or equivalent) as a required check.
- **Compatibility risks:** blocked workflows that use unlisted actions; composite actions that call unpinned dependencies. **Rollback:** temporarily add a specific action to the allowlist at a pinned SHA rather than relaxing the policy.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Inventory of third-party CI components | Platform engineering | S |
| SHA pinning and Dependabot rollout | Repository maintainers | M |
| Organization allowlist and pinning policy | SCM administrators | S |
| Vendoring of critical actions | Platform engineering | M |
| Jenkins plugin governance | CI administrators | M |
| Advisory monitoring and response runbook | Security operations | S |

## 7. Verification and testing

- **Policy check:** a sandbox repository workflow referencing an unlisted action, or a tag instead of a SHA, fails to start with a policy error.
- **Lint:** the required check reports zero unpinned `uses:` references in default branches.
- **Inventory diff:** a weekly job compares current references with the approved list and opens an issue on drift.
- **Secret exposure test:** confirm masked secrets do not appear in logs and that job tokens have only the declared permissions (`GITHUB_TOKEN` permissions are shown in the job setup log).
- **Stand-in:** in a Gitea stand-in with a local action mirror, move a test tag and confirm pinned workflows keep running the original commit.

## 8. Detection and monitoring

**Log sources:** organization audit log (workflow runs, policy changes, allowlist edits), workflow logs, runner egress and DNS logs, GitHub Advisory Database and vendor advisories, Jenkins audit trail.

**Key signals:**
- An action in use appears in a security advisory or is reported as compromised.
- Workflow logs suddenly contain large encoded blobs or memory dumps.
- Runner connections to new domains during steps of a third-party action.
- Changes to the Actions allowlist or pinning policy.

```spl
index=github sourcetype=github:audit action IN ("org.update_actions_settings","repo.update_actions_settings","enterprise.update_actions_settings")
| stats count values(action) AS changes BY actor, org, repo
| append [ search index=ci sourcetype=runner_egress NOT dest_domain IN ("github.com","*.githubusercontent.com","*.actions.githubusercontent.com")
  | stats dc(dest_domain) AS new_domains values(dest_domain) BY repo, workflow ]
```

**Expected false positives:** planned allowlist updates, actions that legitimately download tools from vendor domains, new workflows during onboarding.

## 9. Incident response playbook

1. **Triage:** confirm whether the compromised component and the affected SHA ran in your pipelines and in which window; list jobs and the secrets each held.
2. **Contain:** block the component in the organization allowlist, disable affected workflows, and delete or restrict logs that may contain secrets.
3. **Eradicate:** rotate every secret, token and key reachable by affected jobs; re-pin to a verified safe SHA or a vendored fork.
4. **Recover:** verify artifacts and releases built during the window against provenance, rebuild from clean pipelines and republish if needed.
5. **Lessons learned:** extend pinning to transitive composite actions, reduce secret scope, and add the advisory feed to on-call alerting.

## 10. Implementation checklist

- [ ] Inventory of all third-party actions, orbs, includes and plugins
- [ ] Every third-party reference pinned to a full SHA or digest
- [ ] Organization allowlist of actions and reusable workflows enforced
- [ ] SHA-pinning policy enabled where the platform supports it
- [ ] Dependabot or Renovate updating pins with review
- [ ] Least-privilege job permissions and step-scoped secrets
- [ ] Critical actions vendored into organization-owned repositories
- [ ] Jenkins plugins and CircleCI orbs allowlisted and pinned
- [ ] Runner egress allowlist in place
- [ ] Advisory monitoring and block-and-rotate runbook tested

## 11. References

- GitHub Docs — Security hardening for GitHub Actions (using third-party actions)
- GitHub Docs — Managing GitHub Actions settings for an organization (allowed actions and SHA pinning)
- CISA alert, March 2025 — Supply chain compromise of third-party GitHub Action tj-actions/changed-files (CVE-2025-30066) and reviewdog/action-setup (CVE-2025-30154)
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-3 Dependency Chain Abuse; CICD-SEC-8 Ungoverned Usage of 3rd Party Services
- OpenSSF Scorecard — Pinned-Dependencies check
- Jenkins documentation — Securing Jenkins and managing plugins
- CircleCI documentation — Orb security and organization settings
