# Malicious package / typosquatting

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Backdoor](../11-malware-endpoint/10-backdoor.md)
> **Standards:** CWE-1357 (Reliance on Insufficiently Trustworthy Component) / CWE-494 (Download of Code Without Integrity Check) / MITRE ATT&CK T1195.001 (Compromise Software Dependencies and Development Tools) / OWASP Top 10 2021 A06 and A08

## 1. Summary

Attackers publish packages to public registries (npm, PyPI and others) with names close to popular ones, or hijack legitimate packages, so that developers or CI install them. Install scripts execute immediately, stealing environment variables and tokens or planting backdoors on developer machines and build runners. The control that matters most is routing all installs through a controlled internal registry with lockfiles and integrity hashes, and disabling install-time scripts by default.

## 2. How the attack works

A fake or look-alike package is installed and runs malicious install or runtime code. Attackers publish packages named like popular ones (character swaps, hyphen/underscore variants, scope confusion), or inject code into compromised legitimate packages through stolen maintainer credentials. Dependency confusion is a related variant where a public package uses the same name as an internal one and wins resolution. Install scripts (`preinstall`/`postinstall` in npm, `setup.py` in Python source distributions) execute immediately on install, stealing environment variables and tokens or planting backdoors on developer and CI machines, often before any human has reviewed the code.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker publishes look-alike or hijacked package"] --> A2["Developer or bot adds dependency"]
    A2 --> A3["Package manager resolves from public registry"]
    A3 --> A4["Install script executes on dev or CI host"]
    A4 --> A5["Secrets and tokens exfiltrated"]
    A4 --> A6["Backdoor in build artifacts"]
    C1["Dependency review in PRs flags typo-close and new packages"] -.blocks.-> A2
    C2["Internal registry proxy with allowlist and quarantine"] -.blocks.-> A3
    C3["Scoped registry mapping prevents dependency confusion"] -.blocks.-> A3
    C4["ignore-scripts and require-hashes"] -.blocks.-> A4
    C5["Ephemeral runners, no long-lived secrets, restricted egress"] -.blocks.-> A5
    D1["Detect: package manager spawning shells or curl"] -.monitors.-> A4
    D2["Detect: unexpected egress from build runners"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** developers or automation can install directly from public registries; lockfiles absent or not enforced; install scripts allowed; CI holds long-lived secrets with open egress.
- **Assets at risk / impact:** developer credentials, cloud and registry tokens, source code, signed build artifacts shipped to customers.
- **Affected environments:** npm/yarn/pnpm, PyPI/pip, RubyGems, NuGet, Maven, Go modules; developer laptops, CI/CD runners, container builds.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Registry | Internal proxy (Artifactory, Nexus, Azure Artifacts) with allowlist and quarantine of new packages/versions | Prevent | P1 |
| Resolution | Map internal scopes/namespaces to internal registry (dependency confusion) | Prevent | P1 |
| Install | `ignore-scripts=true`; pnpm `onlyBuiltDependencies` allowlist; `npm ci`; `pip install --require-hashes` | Prevent | P1 |
| Review | Dependency review in PRs (GitHub dependency review, Socket, OpenSSF Scorecard) | Prevent | P1 |
| CI | Ephemeral runners, no long-lived secrets, OIDC short-lived credentials, restricted egress | Prevent | P1 |
| Detection | EDR on dev/CI hosts; egress monitoring | Detect | P2 |
| Response | Secret rotation runbook; artifact provenance (SLSA) | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory package ecosystems per repo and where installs resolve from (developer machines and CI).
- Check for lockfiles and whether CI uses `npm ci`/frozen lockfiles; check for install-script usage.
- List internal package names and scopes that could be claimed publicly.
- Inventory secrets available to CI jobs and whether runners are ephemeral.

### Phase 2 — Implement

1. **Disable install scripts by default** and use deterministic installs.

```ini
# .npmrc
ignore-scripts=true
registry=https://npm.internal.example.com/
@myorg:registry=https://npm.internal.example.com/
```

```yaml
# pnpm-workspace.yaml — only these packages may run build scripts
onlyBuiltDependencies:
  - esbuild
  - sharp
```

2. **Python with hashes** and internal index only.

```ini
# pip.conf
[global]
index-url = https://pypi.internal.example.com/simple
require-hashes = true
```

3. **Internal registry proxy** with allowlist and quarantine of brand-new packages/versions (for example a minimum-age policy before a new version is served); map internal scopes to the internal registry.
4. **Dependency review in PRs.**

```yaml
# .github/workflows/dependency-review.yml
name: dependency-review
on: [pull_request]
permissions: { contents: read }
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/dependency-review-action@v4
        with:
          fail-on-severity: moderate
```

5. **Harden CI:** ephemeral runners, no long-lived secrets (use OIDC federation for cloud access), restricted egress to the internal registry, separate install and build steps from publish/deploy credentials.
6. **Reserve names:** register your internal scope/organization on public registries to block dependency confusion.

### Phase 3 — Roll out

- **Pilot:** one team adopts `.npmrc`/`pip.conf` and the internal proxy; capture packages needing scripts.
- **Broad:** distribute config through repo templates and developer workstation management.
- **Enforce:** CI blocks direct public-registry access by egress policy; lockfile-lint gate required.
- **Compatibility risks:** native modules needing build scripts; quarantine delays urgent security updates (provide an expedited approval path). Rollback: per-package exception in the allowlist.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Internal registry proxy and policies | Platform / DevOps | M |
| Repo configuration templates | Developer experience | S |
| Dependency review workflow | AppSec | S |
| CI runner hardening and OIDC | Platform security | M |
| Name reservation on public registries | AppSec | S |

## 7. Verification and testing

- `lockfile-lint --path package-lock.json --type npm --validate-https --allowed-hosts npm.internal.example.com` passes in CI.
- Build logs show installs from the internal registry only; egress logs from runners show no direct public-registry connections.
- Test that a PR adding a non-allowlisted package fails dependency review.
- `pip install --require-hashes -r requirements.txt` fails when a hash is missing (assert in CI).

```bash
# CI gate
npx lockfile-lint --path package-lock.json --type npm \
  --validate-https --allowed-hosts npm.internal.example.com
grep -q '^ignore-scripts=true' .npmrc || { echo ".npmrc must disable scripts"; exit 1; }
```

## 8. Detection and monitoring

- **Log sources:** EDR on developer and CI hosts, registry proxy logs, runner egress/firewall logs, cloud audit logs for CI identities.
- **Key signals:** package managers (`node`, `npm`, `pip`) spawning shells, `curl`/`wget`, or touching credential files during install; unexpected egress from build runners; new packages requested from the proxy that are typo-close to popular names.

```kusto
// KQL (Defender for Endpoint): package manager spawning network tools or shells
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("node.exe","node","npm","npm.cmd","pip","pip3","python","python3")
| where FileName in~ ("curl","curl.exe","wget","bash","sh","powershell.exe","pwsh","cmd.exe")
| where InitiatingProcessCommandLine has_any ("install","postinstall","preinstall","setup.py")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```

- **Expected false positives:** legitimate packages that download binaries at install time (allowlisted), build tooling invoking shells.

## 9. Incident response playbook

1. **Triage:** identify the package/version, which repos and hosts installed it, and when.
2. **Contain:** block the package in the internal registry; isolate affected developer machines and runners.
3. **Eradicate:** rotate every secret exposed to affected hosts and jobs (registry tokens, cloud keys, SSH keys); remove the dependency; rebuild artifacts from clean runners.
4. **Recover:** verify artifact provenance; notify downstream consumers if a shipped artifact was affected; report the package to the registry.
5. **Lessons learned:** tighten allowlist/quarantine; add the pattern to dependency review rules.

## 10. Implementation checklist

- [ ] Ecosystem and install-source inventory complete
- [ ] All installs routed through the internal registry proxy
- [ ] Internal scopes mapped to internal registry; names reserved publicly
- [ ] `ignore-scripts=true` and pnpm `onlyBuiltDependencies` allowlist
- [ ] Lockfiles committed; CI uses `npm ci` / frozen installs
- [ ] `pip --require-hashes` for Python
- [ ] Quarantine/minimum-age policy for new package versions
- [ ] Dependency review action on all PRs
- [ ] Ephemeral CI runners with OIDC and restricted egress
- [ ] EDR alert on package managers spawning shells/network tools
- [ ] Secret rotation runbook for compromised dependencies

## 11. References

- OWASP Top 10 2021: A06 Vulnerable and Outdated Components, A08 Software and Data Integrity Failures
- OWASP Software Component Verification Standard (SCVS)
- SLSA (Supply-chain Levels for Software Artifacts) framework
- NIST SP 800-218, Secure Software Development Framework (SSDF)
- npm documentation: `ignore-scripts`, `npm ci`; pip documentation: secure installs and hash-checking mode
- OpenSSF Scorecard and OpenSSF Concise Guide for Evaluating Open Source Software
