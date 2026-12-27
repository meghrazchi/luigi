# Source control flow control and branch protection bypass

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [GitOps controller compromise (Argo CD, Flux)](../32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md), [Insider threat](../17-other/03-insider-threat.md), [Package publish token abuse and missing trusted publishing](../23-supply-chain-cicd/16-package-publish-token-abuse-and-missing-trusted-publishing.md), [Lockfile and manifest integrity gaps](../23-supply-chain-cicd/15-lockfile-and-manifest-integrity-gaps.md)
> **Standards:** CWE-284 / CWE-863 / MITRE ATT&CK T1195.002 / OWASP Top 10 CI/CD Security Risks CICD-SEC-1 Insufficient Flow Control Mechanisms

## 1. Summary

Code review is only a control if nobody can get code into a protected branch, tag or release without it. Insufficient flow control means one identity, human or machine, can push, merge or release on its own: by approving its own pull request, by keeping an approval after pushing new commits, by sitting on a bypass list, by pushing directly to an unprotected release branch or tag, or by using a bot token that is exempt from rules. Because pipelines and GitOps controllers deploy whatever lands on those refs, this becomes a direct path to production. The control that matters most is enforced rulesets on every deploying ref that require independent review of the final commit, with no standing bypass.

## 2. How the attack works

Source control platforms offer branch protection rules and rulesets, but defaults are permissive and exceptions accumulate. An attacker with a compromised developer account, a stolen CI token or insider access looks for the weakest ref that still triggers deployment.

In depth:
- **Self-approval and collusion-free merges.** Rules that require "one approval" but allow the author's second account, a bot, or a CI token with review permission to approve.
- **Stale approvals.** Approval given to a harmless version remains valid after the author pushes new commits, unless "dismiss stale approvals" and "require approval of the most recent push" are enabled.
- **Bypass lists and admin override.** Repository administrators, organization owners, deploy bots or apps on a bypass list can push or merge without checks; "do not allow bypassing" is off.
- **Unprotected refs.** Only `main` is protected, while release branches, tags that trigger publishing (`v*`) or environment branches that GitOps tools watch are not. Anyone with write access can create or move such a tag.
- **CODEOWNERS gaps.** CODEOWNERS exists but is not enforced, does not cover CI files, infrastructure code or the CODEOWNERS file itself, or names teams that include broad groups.
- **Status check spoofing.** Required checks are satisfied by any app or workflow that reports a status with the same name, unless the expected source is pinned.
- **Workflow-created PRs.** CI tokens allowed to create and approve pull requests can merge changes with no human involved.

This class is the first risk in the OWASP Top 10 CI/CD Security Risks because nearly every other pipeline attack becomes easier when flow control is weak.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Compromised account, token or insider"] --> B["Finds weakest deploying ref or bypass"]
    B --> C["Pushes, self-approves or moves tag"]
    C --> D["Pipeline or GitOps deploys change"]
    D --> E["Malicious code in production or release"]
    P1["Rulesets on all deploying branches and tags"] -.blocks.-> B
    P2["Independent approval of the most recent push"] -.blocks.-> C
    P3["No standing bypass, break-glass with alert"] -.blocks.-> C
    P4["Deploy only from protected refs and environments"] -.blocks.-> D
    DT["Audit alerts on bypass, rule changes and force pushes"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** at least one ref that triggers build, release or deployment lacks enforced protection, or protection can be bypassed by an identity the attacker controls.
- **Assets at risk / impact:** integrity of production code and releases, infrastructure-as-code and cluster state managed through GitOps, trust in signed artifacts built from unreviewed code.
- **Affected environments:** GitHub (branch protection, rulesets, CODEOWNERS), GitLab (protected branches and tags, approval rules), Azure Repos (branch policies), Bitbucket (branch permissions, merge checks), Gitea and Forgejo.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Rulesets | Protect every branch and tag pattern that triggers release or deployment | Prevent | P1 |
| Review | Require approval from someone other than the last pusher; dismiss stale approvals | Prevent | P1 |
| Bypass | Empty bypass lists; admins included in rules; break-glass role with alerting | Prevent | P1 |
| Ownership | Enforced CODEOWNERS covering CI, infrastructure and the CODEOWNERS file | Prevent | P1 |
| Tags | Restrict tag creation, update and deletion for release patterns | Prevent | P1 |
| History | Block force pushes and deletions; require linear history where useful | Prevent | P2 |
| Checks | Required status checks pinned to the expected app or workflow | Prevent | P2 |
| Automation | Disallow CI tokens from creating and approving pull requests | Prevent | P2 |
| Commits | Require signed commits on protected refs where the team can support it | Prevent | P3 |
| Monitoring | Alert on rule changes, bypass use and force pushes | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- For each repository, list refs that trigger pipelines, releases or GitOps sync (workflow `on:` filters, GitLab rules, Argo CD and Flux source refs).
- Compare that list with protected branches, rulesets and protected tags; flag any gap.
- Export bypass lists, admin enforcement settings, approval counts, stale-approval and last-push settings, and CODEOWNERS enforcement.
- Use OpenSSF Scorecard (Branch-Protection, Code-Review checks) or Legitify to scan the organization.

### Phase 2 — Implement

1. **Create organization rulesets** targeting default and release branches, with review that requires a different person than the last pusher:

```json
{
  "name": "protected-deploy-branches",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH", "refs/heads/release/*"], "exclude": [] } },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_last_push_approval": true,
        "required_review_thread_resolution": true } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [{ "context": "ci/build", "integration_id": 15368 }] } }
  ]
}
```

The `integration_id` pins the check to the GitHub Actions app; replace it with the app that actually reports the check.

2. **Protect release tags** with a tag ruleset restricting creation, update and deletion of `v*` to the release team or the release workflow identity.
3. **Enforce CODEOWNERS** for sensitive paths:

```text
# .github/CODEOWNERS
/.github/              @org/platform-security
/infra/                @org/platform
/deploy/               @org/platform
/.github/CODEOWNERS    @org/platform-security
```

4. **Remove standing bypass.** Keep bypass lists empty; for emergencies use a time-limited break-glass role granted through an access workflow that pages security.
5. **Restrict automation.** Disable "Allow GitHub Actions to create and approve pull requests"; in GitLab prevent approval by the author and by users who added commits; in Azure Repos disable "allow requestors to approve their own changes".
6. **Deploy only from protected refs.** Restrict deployment environments to protected branches and tags, and point GitOps controllers only at protected refs.

### Phase 3 — Roll out

- **Pilot:** apply rulesets in "evaluate" mode to observe which merges would have been blocked.
- **Broad:** switch to "active" for repositories that deploy to production, then for all repositories.
- **Enforce:** organization-level rulesets that repository admins cannot override; periodic Scorecard scans in CI.
- **Compatibility risks:** small teams without a second reviewer; release bots that pushed tags directly. **Rollback:** move a repository back to evaluate mode temporarily with a dated exception, rather than adding standing bypass actors.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Deploying-ref inventory and gap analysis | Platform engineering | M |
| Organization rulesets and tag protection | SCM administrators | S |
| CODEOWNERS coverage | Repository maintainers | S |
| Break-glass process | Security / IAM | S |
| Audit log alerting | Security operations | S |

## 7. Verification and testing

- **Self-approval test:** in a sandbox repository under the ruleset, an author cannot merge with only their own approval or with an approval given before their latest push.
- **Tag test:** a non-release identity cannot create or move a `v*` tag.
- **Bypass audit:** organization ruleset API shows empty bypass lists; admins are subject to rules.
- **Scorecard:** Branch-Protection and Code-Review checks score at target for production repositories.
- **Stand-in:** in Gitea, protected branch and tag settings reject direct pushes and force pushes from a test account.

## 8. Detection and monitoring

**Log sources:** GitHub organization and enterprise audit logs (`protected_branch.*`, `repository_ruleset.*`, `git.push`), GitLab audit events, Azure DevOps audit, GitOps controller sync logs.

**Key signals:**
- Ruleset or branch protection changed, disabled or bypass actors added.
- Pushes to protected refs recorded as bypasses; force pushes; tag moves.
- Merges where the approver is the author or a bot.

```spl
index=github sourcetype=github:audit
  (action IN ("protected_branch.destroy","protected_branch.policy_override","repository_ruleset.update","repository_ruleset.destroy")
   OR (action="git.push" AND ruleset_bypassed=true))
| stats count values(action) AS actions BY actor, repo, _time
```

**Expected false positives:** planned ruleset maintenance by SCM administrators, documented break-glass use.

## 9. Incident response playbook

1. **Triage:** identify commits that reached protected refs without independent review in the window, and what pipelines and deployments they triggered.
2. **Contain:** restore rulesets, remove bypass actors, revoke the identity used, and freeze deployments from affected repositories.
3. **Eradicate:** review and revert unreviewed commits and tags; rotate secrets reachable from pipelines they triggered.
4. **Recover:** rebuild and redeploy from a reviewed commit; re-sync GitOps targets to the known-good revision.
5. **Lessons learned:** close the ref or setting gap organization-wide and add the signal to alerting.

## 10. Implementation checklist

- [ ] Every deploying branch and tag pattern inventoried
- [ ] Rulesets active on all deploying branches
- [ ] Approval required from someone other than the last pusher
- [ ] Stale approvals dismissed on new pushes
- [ ] Bypass lists empty; admins included
- [ ] Release tags protected against creation, update and deletion
- [ ] CODEOWNERS enforced for CI, infra and CODEOWNERS itself
- [ ] Required checks pinned to the expected app
- [ ] CI tokens cannot create or approve pull requests
- [ ] Deployments and GitOps sync only from protected refs
- [ ] Alerts on rule changes, bypasses and force pushes

## 11. References

- GitHub Docs — About rulesets and About protected branches
- GitHub Docs — About code owners
- GitLab Docs — Protected branches, protected tags and merge request approval settings
- Microsoft Learn — Azure Repos branch policies
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-1 Insufficient Flow Control Mechanisms
- OpenSSF Scorecard — Branch-Protection and Code-Review checks
- SLSA v1.0 specification — source integrity considerations
