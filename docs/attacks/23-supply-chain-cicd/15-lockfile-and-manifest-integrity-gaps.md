# Lockfile and manifest integrity gaps

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [CI cache and cross-workflow artifact poisoning](../23-supply-chain-cicd/14-ci-cache-and-cross-workflow-artifact-poisoning.md), [Source control flow control and branch protection bypass](../23-supply-chain-cicd/17-source-control-flow-control-and-branch-protection-bypass.md)
> **Standards:** CWE-353 / CWE-494 / CWE-829 / MITRE ATT&CK T1195.001 / OWASP Top 10 CI/CD Security Risks CICD-SEC-3 Dependency Chain Abuse

## 1. Summary

Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`) record the exact version, source and integrity hash of every dependency, so a build installs what was reviewed. When lockfiles are missing, ignored by CI, regenerated on every build, or changed without review, the build resolves whatever the registry serves at that moment, and an attacker who controls one package version, one tarball URL or one lockfile line can change what ships. The control that matters most is committing lockfiles, installing only in frozen mode with integrity verification, and reviewing lockfile diffs as code.

## 2. How the attack works

Manifests (`package.json`, `pyproject.toml`, `Cargo.toml`) usually allow version ranges. Without a lockfile enforced at install time, each build may pick a newer release, including a malicious one published minutes earlier by a compromised maintainer.

In depth:
- **No lockfile or lockfile ignored.** Applications without committed lockfiles, or CI that runs `npm install` instead of `npm ci`, resolve fresh versions on every build and can also silently rewrite the lockfile.
- **Hidden lockfile changes in pull requests.** Lockfiles are large, machine-generated and often collapsed in review tools. A pull request can change the `resolved` URL or integrity hash of a dependency to point at a different tarball, an attacker-controlled host or a Git URL, and reviewers rarely notice. This has been publicly described as "lockfile injection".
- **Missing integrity hashes.** Python requirements files without `--hash` entries, Go builds with `GOFLAGS=-mod=mod`, or lockfiles from older tools without integrity fields cannot detect content changes for a given version.
- **Manifest confusion.** In 2023 it was publicly shown that the npm registry stored package metadata (dependencies, install scripts) separately from the `package.json` inside the published tarball, and the two could disagree. Tools that trust registry metadata may show a package as having no install scripts or dependencies while the tarball contains them.
- **Non-registry sources.** Git, URL and file dependencies bypass registry controls and often pin a branch rather than a commit.

Why it matters: lockfile and integrity gaps turn every other supply-chain attack, from [dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md) to maintainer takeover, into an automatic, unreviewed update.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malicious version published or lockfile line altered"] --> B["CI resolves ranges or trusts altered lockfile"]
    B --> C["Unreviewed package installed"]
    C --> D["Code runs in build and ships to users"]
    P1["Committed lockfile and frozen install"] -.blocks.-> B
    P2["Integrity hashes verified"] -.blocks.-> C
    P3["Lockfile diff review and lint for sources"] -.blocks.-> A
    P4["Internal registry proxy with allowed sources"] -.blocks.-> C
    DT["Dependency review and SCA alerts"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** dependency ranges in manifests; lockfiles missing, not enforced or changed without effective review; installers that accept non-registry sources or lack integrity checks.
- **Assets at risk / impact:** build integrity, CI secrets reachable by install-time code, shipped software and its users.
- **Affected environments:** npm, pnpm and Yarn; pip, Poetry and uv; Cargo; Go modules; Bundler; Composer; Maven and Gradle (dependency locking and verification metadata).

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Repository | Commit lockfiles for all applications and services | Prevent | P1 |
| CI | Install in frozen mode (`npm ci`, `pnpm install --frozen-lockfile`, `cargo build --locked`, `pip install --require-hashes`) | Prevent | P1 |
| CI | Fail the build if install modifies the lockfile | Prevent | P1 |
| Review | Lockfile lint that rejects non-registry hosts and missing integrity fields | Prevent | P2 |
| Review | Dependency review on pull requests showing added and changed packages | Detect | P2 |
| Registry | Route installs through an internal proxy with allowed upstreams | Prevent | P2 |
| Tooling | Use tools that read the tarball manifest, not only registry metadata | Prevent | P3 |
| Response | Procedure to pin back and rebuild when a malicious version is found | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List repositories without committed lockfiles, and CI jobs that run non-frozen install commands.
- Scan lockfiles for `resolved` hosts outside approved registries, Git or URL sources, and entries without integrity hashes.
- Check Python projects for hash-pinned requirements or a lock tool, and Go builds for `-mod=mod` or disabled checksum database (`GONOSUMDB`, `GOFLAGS`).

### Phase 2 — Implement

1. **Enforce frozen installs in CI** and fail when the lockfile changes:

```yaml
- name: Install dependencies (frozen)
  run: |
    npm ci --ignore-scripts
    git diff --exit-code -- package-lock.json
```

Equivalent commands: `pnpm install --frozen-lockfile`, `yarn install --immutable`, `cargo build --locked`, `poetry install --sync` with a committed `poetry.lock`, `uv sync --locked`, `go mod verify` with the checksum database enabled, `bundle config set frozen true`.

2. **Require hashes for Python** where pip is used directly:

```text
# requirements.txt (generated by pip-compile --generate-hashes)
requests==2.32.3 \
    --hash=sha256:<published-sha256>
```

Install with `pip install --require-hashes -r requirements.txt`.

3. **Lint lockfiles in CI.** Use `lockfile-lint` (npm/Yarn) or an equivalent check to allow only HTTPS hosts of approved registries and to require integrity fields:

```json
{
  "path": "package-lock.json",
  "type": "npm",
  "allowedHosts": ["registry.npmjs.org", "npm.internal.example"],
  "validateHttps": true,
  "validateIntegrity": true
}
```

4. **Make lockfile changes visible.** Enable GitHub dependency review (or an SCA bot) as a required check so PRs show added, removed and changed packages with advisories; mark lockfiles as code-owned by the platform team for sensitive repositories.
5. **Constrain sources.** Configure `.npmrc`, `pip.conf` and Cargo source replacement to use the internal proxy; disallow Git and URL dependencies except through a reviewed exception list.
6. **Account for manifest confusion.** Prefer installers and scanners that inspect the tarball's `package.json`; keep `--ignore-scripts` in CI so undeclared install scripts do not run.

### Phase 3 — Roll out

- **Pilot:** enforce frozen installs and lockfile lint in services that deploy to production.
- **Broad:** add lockfiles to remaining applications; roll out dependency review organization-wide.
- **Enforce:** make lint and dependency review required checks through rulesets.
- **Compatibility risks:** stale lockfiles failing builds; packages that need install scripts (allowlist them explicitly). **Rollback:** regenerate the lockfile in a reviewed PR rather than switching CI back to non-frozen installs.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Lockfile and install-mode inventory | AppSec | S |
| Frozen installs and diff check in CI | Repository maintainers | S |
| Lockfile lint and dependency review | Platform engineering | S |
| Internal proxy source configuration | Build engineering | M |
| Python hash pinning migration | Repository maintainers | M |

## 7. Verification and testing

- **Frozen mode test:** change a manifest range without updating the lockfile in a test branch; CI must fail.
- **Lint test:** a fixture lockfile with a non-approved host or a missing integrity field fails the lint job.
- **Hash test:** alter a hash in a fixture requirements file; `pip install --require-hashes` must refuse to install.
- **Coverage:** a scheduled report lists repositories without lockfiles or with non-frozen installs; target zero for production services.

## 8. Detection and monitoring

**Log sources:** CI job logs, dependency review results, SCA alerts, internal registry proxy logs.

**Key signals:**
- Pull requests that change lockfile `resolved` hosts or integrity values without a corresponding manifest change.
- Builds downloading packages from hosts other than the internal proxy.
- Newly published versions of critical dependencies installed within hours of publication.

```spl
index=proxy sourcetype=registry_proxy
| where NOT match(upstream_host, "^(registry\.npmjs\.org|pypi\.org|files\.pythonhosted\.org|crates\.io|static\.crates\.io)$")
| stats count values(package) AS packages BY upstream_host, ci_job
```

**Expected false positives:** approved mirrors not yet listed, vendor registries added during onboarding.

## 9. Incident response playbook

1. **Triage:** identify which builds installed the suspect version or source and which artifacts they produced.
2. **Contain:** block the version at the internal proxy, pin the lockfile to a known-good version, and pause releases.
3. **Eradicate:** remove altered lockfile entries, revert the PR that introduced them, and rotate secrets exposed to install-time code.
4. **Recover:** rebuild and redeploy affected artifacts from the corrected lockfile.
5. **Lessons learned:** tighten lockfile lint rules and require code-owner review for lockfiles in sensitive repositories.

## 10. Implementation checklist

- [ ] Lockfiles committed for all applications and services
- [ ] CI installs in frozen mode for every ecosystem
- [ ] Build fails if install changes the lockfile
- [ ] Python dependencies hash-pinned or installed from a lock tool
- [ ] Lockfile lint restricts hosts and requires integrity
- [ ] Dependency review required on pull requests
- [ ] Installs routed through the internal registry proxy
- [ ] Git and URL dependencies only by reviewed exception
- [ ] Install scripts disabled in CI by default
- [ ] Block-and-rebuild procedure documented

## 11. References

- npm Docs — `npm ci` and `package-lock.json`
- pip documentation — Secure installs and hash-checking mode
- Go documentation — Module authentication with `go.sum` and the checksum database
- Cargo Book — `--locked` and `Cargo.lock`
- GitHub Docs — About dependency review
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-3 Dependency Chain Abuse
- OpenSSF — Concise Guide for Developing More Secure Software
