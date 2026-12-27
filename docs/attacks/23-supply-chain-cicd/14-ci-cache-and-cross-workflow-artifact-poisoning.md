# CI cache and cross-workflow artifact poisoning

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [CI workflow injection via untrusted event data](../23-supply-chain-cicd/11-ci-workflow-injection-via-untrusted-event-data.md), [Self-hosted CI runner compromise](../23-supply-chain-cicd/13-self-hosted-ci-runner-compromise.md), [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md)
> **Standards:** CWE-345 / CWE-494 / CWE-829 / MITRE ATT&CK T1195.002 / OWASP Top 10 CI/CD Security Risks CICD-SEC-9 Improper Artifact Integrity Validation

## 1. Summary

CI systems pass data between jobs and workflows through caches (dependency and build caches keyed by lockfile hashes) and artifacts (files uploaded by one workflow and downloaded by another). If a low-privilege job can write a cache entry or an artifact that a high-privilege job later restores and executes, the attacker's code crosses the trust boundary without touching the privileged workflow. Release jobs that restore a poisoned dependency cache, or a `workflow_run` job that unpacks artifacts from a fork PR build, are the common paths. The control that matters most is treating every cache and artifact as untrusted unless it was produced at the same or higher trust level, and never restoring caches into release builds.

## 2. How the attack works

Caches are designed to be shared to save time. On GitHub Actions, a cache created on the default branch is readable by every branch, and any workflow on the default branch that can run code (including low-privilege jobs such as issue triage) can write cache entries that later workflows restore. Cache keys are predictable because they are usually derived from a lockfile hash.

In depth:
- **Cache poisoning from a low-privilege workflow.** Code that runs in any workflow with cache write access on the default branch, for example through [workflow injection](../23-supply-chain-cicd/11-ci-workflow-injection-via-untrusted-event-data.md) in an issue bot, can save entries under keys that the release workflow will restore. Research published in 2024 showed that cache entries can also be evicted and replaced, so an attacker does not need to wait for natural expiry.
- **Artifact trust in `workflow_run`.** A common pattern builds fork PRs in an unprivileged `pull_request` workflow, uploads results as artifacts, and processes them in a privileged `workflow_run` workflow (for example to post coverage comments). If the privileged workflow extracts the archive into the workspace, overwrites scripts or configuration, or interpolates artifact contents into commands, the fork controls the privileged job.
- **Path traversal on extraction.** Archives with crafted paths can write outside the intended directory when extracted with tools that do not sanitize entries.
- **Shared build caches.** Remote build caches (Gradle, Bazel, Turborepo, sccache) with write access from PR builds let unreviewed code insert compiled outputs that release builds reuse.
- **Persistent runner caches.** On non-ephemeral self-hosted runners, the tool cache directory is a cache that any job can modify.

The result is code execution, or tampered outputs, in the job that holds publish tokens, signing access or deploy roles, while every reviewed file looks clean.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Low-trust job runs attacker code"] --> B["Writes cache entry or artifact"]
    B --> C["Privileged job restores cache or downloads artifact"]
    C --> D["Poisoned files executed or shipped"]
    P1["No cache restore in release jobs"] -.blocks.-> C
    P2["Separate cache scopes per trust level"] -.blocks.-> B
    P3["Treat artifacts as data - extract to temp dir, validate"] -.blocks.-> D
    P4["Verify checksums and provenance before use"] -.blocks.-> D
    DT["Cache write and artifact audit"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** a low-trust job can write caches or artifacts consumed by a higher-trust job; the consumer executes or ships restored content without verification.
- **Assets at risk / impact:** release artifacts and packages, publish and signing credentials in the consuming job, deploy roles, and downstream users who receive the tampered build.
- **Affected environments:** GitHub Actions cache and artifacts, GitLab CI cache and artifacts across pipelines, CircleCI caches and workspaces, remote build caches (Gradle, Bazel, Nx, Turborepo, sccache), Jenkins stash and shared workspaces.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Release jobs | Do not restore dependency or build caches in release, publish or signing jobs | Prevent | P1 |
| Artifacts | Treat artifacts from lower-trust workflows as data; extract into a temp directory and parse, never execute | Prevent | P1 |
| Workflow code | Remove code-executing steps from workflows that only need cache read | Prevent | P1 |
| Cache scope | Separate caches per trust level (protected branches only for GitLab, read-only remote cache for PR builds) | Prevent | P1 |
| Integrity | Verify checksums, lockfile integrity hashes and provenance of restored content | Prevent | P2 |
| Permissions | Least-privilege tokens in jobs that can write caches | Prevent | P2 |
| Monitoring | Audit cache writes and artifact downloads in privileged workflows | Detect | P2 |
| Response | Purge caches and rebuild from clean state | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every workflow and job that restores a cache or downloads an artifact, and the trust level of the producer (fork PR, branch push, default branch, protected tag).
- Flag release, publish and signing jobs that use `actions/cache`, `setup-*` actions with caching enabled, or remote build caches.
- Flag `workflow_run` workflows that download artifacts and what they do with the contents.
- For remote build caches, check which pipelines hold write credentials.

### Phase 2 — Implement

1. **Disable caching in release jobs.** Turn off built-in caching in setup actions and avoid cache restore in jobs that publish, sign or deploy; rebuild from the lockfile with integrity checks instead.

```yaml
jobs:
  release:
    if: startsWith(github.ref, 'refs/tags/v')
    permissions: { contents: write, id-token: write }
    steps:
      - uses: actions/checkout@<full-commit-sha>
      - uses: actions/setup-node@<full-commit-sha>
        with:
          node-version: 22
          # no "cache:" key: release builds never restore shared caches
      - run: npm ci --ignore-scripts
```

2. **Treat artifacts as untrusted data** in `workflow_run` consumers: download into a temporary directory outside the workspace, parse only expected files (for example one JSON report), validate the schema, and never run scripts from it or interpolate its values into commands.

```yaml
      - uses: actions/download-artifact@<full-commit-sha>
        with:
          name: pr-report
          path: ${{ runner.temp }}/pr-report
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - name: Read PR number as data
        run: |
          pr="$(jq -r '.pr_number' "$RUNNER_TEMP/pr-report/report.json")"
          [[ "$pr" =~ ^[0-9]+$ ]] || { echo "invalid"; exit 1; }
          echo "PR=$pr" >> "$GITHUB_ENV"
```

3. **Reduce who can write caches.** Keep code-executing steps out of issue and comment workflows on the default branch, or move them to repositories without release pipelines. In GitLab, enable "use separate caches for protected branches". For remote build caches, give PR builds read-only credentials and let only protected-branch builds write.
4. **Verify restored content.** Install dependencies through lockfiles with integrity hashes (`npm ci`, `pip install --require-hashes`, `cargo --locked`) so a poisoned package cache fails integrity checks; verify downloaded tools against published checksums.
5. **Sanitize extraction.** Use extraction tools or library options that reject absolute paths and `..` components.

### Phase 3 — Roll out

- **Pilot:** remove caches from release and publish workflows in the highest-impact repositories.
- **Broad:** fix `workflow_run` consumers organization-wide; add a lint rule (zizmor flags cache use in release workflows and dangerous artifact handling).
- **Enforce:** required lint check; read-only remote cache credentials for PR pipelines.
- **Compatibility risks:** longer release builds; consumers that relied on executing helper scripts from artifacts. **Rollback:** accept slower builds rather than re-enabling caches; move helper scripts into the privileged repository at a pinned commit.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Cache and artifact flow inventory | Platform engineering | S |
| Remove caching from release jobs | Repository maintainers | S |
| Fix `workflow_run` artifact handling | Repository maintainers | M |
| Remote build cache credential split | Build engineering | M |
| Lint rules and monitoring | AppSec / detection engineering | S |

## 7. Verification and testing

- **Release job check:** workflow lint confirms no cache restore and no setup-action caching in jobs triggered by tags or release events.
- **Artifact handling test:** in a sandbox repository, feed the `workflow_run` consumer an artifact with an unexpected file and an invalid PR number; the job must fail validation without executing anything.
- **Cache scope test:** in a GitLab or Gitea stand-in, confirm a non-protected branch pipeline cannot read or write the protected-branch cache.
- **Integrity test:** corrupt a cached package in a test cache and confirm `npm ci` or `pip --require-hashes` fails.

## 8. Detection and monitoring

**Log sources:** GitHub Actions cache API and audit log, workflow logs, artifact download events, remote build cache server logs, GitLab job logs.

**Key signals:**
- Cache entries created by workflows that do not normally write caches (issue, comment or triage workflows).
- Unusual cache eviction volume shortly before a release.
- Privileged workflows downloading artifacts from fork-triggered runs and executing files from them.

```spl
index=github sourcetype=actions:cache action="cache.create"
| lookup expected_cache_writers repo workflow OUTPUT expected
| where isnull(expected)
| stats count values(key) AS keys BY repo, workflow, ref
```

**Expected false positives:** new workflows that legitimately add caching, renamed workflows not yet in the lookup table.

## 9. Incident response playbook

1. **Triage:** identify which cache entries or artifacts were written by the suspect job and which privileged jobs restored them.
2. **Contain:** delete all caches for the repository (`gh cache delete --all` or the cache API), revoke secrets held by consuming jobs, and pause release workflows.
3. **Eradicate:** fix the low-trust code execution path and the consumer's handling; remove cache use from release jobs.
4. **Recover:** rebuild and republish releases produced during the window from clean, cache-free builds; verify against provenance.
5. **Lessons learned:** add the pattern to lint rules and review cache-key predictability and scope.

## 10. Implementation checklist

- [ ] Inventory of cache and artifact flows between trust levels
- [ ] Release, publish and signing jobs restore no shared caches
- [ ] `workflow_run` consumers extract artifacts to a temp directory and parse as data
- [ ] Artifact values validated before use
- [ ] No code execution in low-trust workflows that can write caches
- [ ] Separate cache scopes for protected branches
- [ ] PR builds have read-only remote build cache access
- [ ] Dependencies installed with integrity verification
- [ ] Alerts on unexpected cache writers
- [ ] Cache purge procedure documented

## 11. References

- GitHub Docs — Caching dependencies to speed up workflows (cache access restrictions)
- GitHub Security Lab — Keeping your GitHub Actions and workflows secure: preventing pwn requests
- GitLab Docs — Caching in GitLab CI/CD (protected branch cache separation)
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-9 Improper Artifact Integrity Validation
- SLSA v1.0 specification — Build track requirements for isolated builds
- MITRE CWE-345: Insufficient Verification of Data Authenticity
