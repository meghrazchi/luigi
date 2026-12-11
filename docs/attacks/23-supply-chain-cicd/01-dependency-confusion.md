# Dependency confusion

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md)
> **Standards:** CWE-427 / MITRE ATT&CK T1195.001 / OWASP Top 10 2021 A08 Software and Data Integrity Failures / OWASP Top 10 CI/CD Security Risks CICD-SEC-3 Dependency Chain Abuse

## 1. Summary

Dependency confusion (also called namespace confusion or substitution) happens when a package manager that can see both a private and a public registry resolves an internal package name to an attacker-published public package, usually because the public copy has a higher version number. The malicious package then runs install-time scripts on developer laptops and build agents. The control that matters most is making resolution deterministic: every internal name must resolve only to the internal registry, through scopes, source mapping or a single proxy that never fetches internal names from upstream.

## 2. How the attack works

Many organizations publish internal libraries to a private registry and also consume open-source packages from public registries. If a client is configured with more than one source and treats them as equals, it picks the "best" match across all of them, typically the highest version. An attacker who learns an internal package name can publish a public package with the same name and an inflated version, and the resolver silently prefers it.

In depth:
- **Name discovery.** Internal names leak through committed lockfiles and manifests, JavaScript source maps, public bug reports, container images and job postings. The names are rarely secret, so the defense cannot depend on them being secret.
- **Multi-source resolution.** pip with `--extra-index-url` merges the extra index with PyPI and chooses the highest version from either; it does not prefer the "extra" index. Unscoped npm packages, NuGet feeds without Package Source Mapping and Maven builds with several `<repository>` entries have similar ambiguity.
- **Install-time execution.** npm `preinstall`/`postinstall` scripts, Python `setup.py` builds of source distributions and similar hooks run code at install time, before any test or review. CI agents often hold tokens and cloud credentials, which turns the build into the real target.
- **Variants.** Unclaimed npm scopes or organization names; internal names that collide with existing but abandoned public packages; Go module paths that fall back to the public proxy because `GOPRIVATE` is not set.

Real-world context: in 2021 a security researcher demonstrated the technique by getting harmless test packages executed inside dozens of large companies; registries and vendors then shipped mitigations such as Azure Artifacts upstream behavior controls and NuGet Package Source Mapping. The root cause is configuration, not a bug in any single tool.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker learns internal package name"] --> B["Publishes same name on public registry with higher version"]
    B --> C["Build or developer runs install with mixed sources"]
    C --> D["Resolver picks public package"]
    D --> E["Install script runs on agent or laptop"]
    E --> F["Credentials and source code stolen"]
    R["Claim internal names and scopes publicly"] -.blocks.-> B
    S["Scoped registries and source mapping"] -.blocks.-> C
    P["Single proxy that never fetches internal names upstream"] -.blocks.-> D
    L["Lockfiles with integrity hashes"] -.blocks.-> D
    I["Ignore install scripts in CI"] -.blocks.-> E
    N["Least-privilege short-lived CI credentials"] -.blocks.-> F
    D --> D1["Proxy alert: internal name served from upstream"]
    E --> D2["Egress alert: build agent to unknown host"]
```

## 4. Threat model

- **Preconditions:** a client can resolve packages from more than one source; at least one internal package name is not reserved on the public registry; the build does not pin artifacts by hash or resolved URL; install hooks are allowed to run.
- **Assets at risk / impact:** CI secrets and cloud credentials, developer workstation credentials (SSH keys, tokens), source code, and downstream customers if the poisoned build output is shipped.
- **Affected environments:** npm/Yarn/pnpm, pip/Poetry/uv, NuGet, Maven/Gradle, RubyGems, Go modules; artifact proxies (JFrog Artifactory, Sonatype Nexus, Azure Artifacts, AWS CodeArtifact, GitHub Packages); CI agents and developer laptops.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Registry | Single internal proxy/virtual repo as the only source for all clients | Prevent | P1 |
| Registry | Block upstream fetch for internal names (exclude patterns, upstream behavior) | Prevent | P1 |
| Client config | npm scopes in `.npmrc`, NuGet Package Source Mapping, Go `GOPRIVATE` | Prevent | P1 |
| Client config | pip `--index-url` to the proxy only, never `--extra-index-url` | Prevent | P1 |
| Namespace | Register org scope and internal names on public registries | Prevent | P2 |
| Build | Lockfiles with integrity hashes, `npm ci`, pip `--require-hashes` | Prevent | P1 |
| Build | Disable install scripts in CI where feasible | Prevent | P2 |
| Network | Build agents can reach only the internal proxy | Prevent | P2 |
| Monitoring | Alerts on internal names fetched from upstream or new public lookalikes | Detect | P2 |
| Response | Credential rotation playbook for build agents | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every package ecosystem in use and every registry each client is configured for (`.npmrc`, `.yarnrc.yml`, `pip.conf`, `requirements*.txt` options, `nuget.config`, Maven `settings.xml`, `GOPROXY`/`GOPRIVATE`).
- Export the list of internal package names from the private registry and check each against the public registry; flag names that are unclaimed or already taken by someone else.
- Search repos and CI templates for `--extra-index-url`, multiple `<repository>` entries, and unscoped internal npm packages.
- Confirm whether lockfiles are committed and whether CI uses frozen installs (`npm ci`, `pnpm install --frozen-lockfile`, `poetry install` with lock).
- Check egress rules: can build agents reach public registries directly?

### Phase 2 — Implement

1. **Route everything through one proxy.** Create a virtual repository per ecosystem that combines the internal repo and a remote (upstream) repo, and point all clients only at it. In Artifactory, set exclude patterns on the remote repo for internal prefixes; in Azure Artifacts keep the upstream behavior setting that blocks externally sourced versions of internal packages; in Nexus, use routing rules to block internal prefixes on proxy repositories.
2. **Scope npm packages.** Publish internal packages under an organization scope and map that scope to the internal registry.

```ini
# .npmrc (committed at repo root)
@corp:registry=https://artifacts.corp.example/api/npm/npm-internal/
registry=https://artifacts.corp.example/api/npm/npm-virtual/
ignore-scripts=true
```

3. **Use a single Python index.** Replace `--extra-index-url` with `--index-url` pointing at the proxy, and pin hashes.

```ini
# /etc/pip.conf or %APPDATA%\pip\pip.ini
[global]
index-url = https://artifacts.corp.example/api/pypi/pypi-virtual/simple
# never set extra-index-url: pip merges sources and picks the highest version

[install]
require-hashes = true
```

4. **Map NuGet sources.** Package Source Mapping makes each package ID resolvable from exactly one source.

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="corp" value="https://artifacts.corp.example/nuget/v3/index.json" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="corp"><package pattern="Corp.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
```

5. **Maven and Go.** In Maven `settings.xml`, use one `<mirror>` with `<mirrorOf>*</mirrorOf>` pointing at the proxy. For Go, set `GOPRIVATE=git.corp.example/*` so internal modules bypass the public proxy and checksum database, and set `GOPROXY` to the internal proxy.
6. **Reserve names.** Register the organization scope on npm and placeholder packages for internal names on public registries where the registry's policy allows it, owned by a shared org account with MFA.
7. **Freeze installs in CI.** Use `npm ci`, `pnpm install --frozen-lockfile`, `pip install --require-hashes -r requirements.txt`, and `dotnet restore --locked-mode`; lockfiles record resolved URLs and integrity hashes, so a newly published public version is not picked up silently.
8. **Restrict egress.** Allow build agents to reach only the internal proxy, so a misconfigured client fails instead of resolving publicly.

### Phase 3 — Roll out

- **Pilot:** migrate one team per ecosystem to the virtual repo and scoped config; verify builds and developer onboarding docs.
- **Broad:** push shared `.npmrc`/`pip.conf`/`nuget.config` through repo templates and workstation management; turn on the egress block in warn/log mode first.
- **Enforce:** block direct public registry egress from CI; add a CI policy check that fails on `--extra-index-url` or unscoped internal names.
- **Compatibility risks:** renaming packages into a scope is a breaking change for consumers; `ignore-scripts` breaks packages that need native builds (allow them explicitly). **Rollback:** keep the old registry config in a branch and revert the egress rule if critical builds fail.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Proxy/virtual repos and exclude rules | Platform / artifact management team | M |
| Client config templates | DevOps / developer experience | S |
| Scope migration of internal packages | Library owners | M |
| Public name reservation | AppSec | S |
| CI egress restriction | Platform / network | M |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- **Config lint in CI:** fail the build if any file sets `extra-index-url` or if an internal package is referenced without the org scope.

```bash
#!/usr/bin/env bash
set -euo pipefail
if grep -rIn --include='*.txt' --include='*.conf' --include='*.ini' \
     --include='*.toml' --include='Dockerfile' -e 'extra-index-url' . ; then
  echo "extra-index-url is not allowed; use the internal proxy only" >&2
  exit 1
fi
```

- **Resolution test:** in an isolated test environment, publish a harmless canary package with an internal name and a high version to a test upstream that the proxy uses, and confirm the proxy refuses to serve it.
- **Lockfile check:** confirm every `resolved` URL in `package-lock.json` points at the internal proxy host.
- **Egress test:** from a build agent, confirm direct requests to public registries are blocked.
- **Name audit:** a scheduled job confirms every internal name is still reserved publicly.

## 8. Detection and monitoring

**Log sources:** artifact proxy request logs, CI job logs, build agent DNS and proxy logs, public registry monitoring for new packages matching internal names.

**Key signals:**
- An internal-prefixed package served from a remote/upstream repository.
- A new public package whose name matches an internal package or scope.
- Build agents contacting hosts outside the allowlist during install steps.

```spl
index=artifact_proxy sourcetype=artifactory:request
| where match(path, "(?i)/(corp-|@corp/|Corp\.)")
| where repo_type="remote"
| stats count values(client_ip) as clients values(path) as paths by repo
| where count > 0
```

`index` and `sourcetype` above are placeholders for your proxy log source.

**Expected false positives:** legitimate public packages that share a prefix with internal naming conventions; proxy cache warm-up jobs.

## 9. Incident response playbook

1. **Triage:** identify the package, version and source; confirm from proxy logs and lockfiles which builds and machines installed it.
2. **Contain:** block the package name and version at the proxy, purge it from caches, pause affected pipelines, and isolate developer machines that installed it.
3. **Scope:** review install-time behavior from sandbox analysis or EDR, list secrets reachable on affected agents, and check whether any release artifact was built with it.
4. **Eradicate:** rotate all credentials exposed to affected agents and laptops, rebuild agents from clean images, and fix the client config that allowed the resolution.
5. **Recover:** rebuild and re-release affected artifacts from clean dependencies; report the malicious package to the public registry.
6. **Lessons learned:** reserve the leaked name, extend exclude rules, and add the case to the CI config lint.

## 10. Implementation checklist

- [ ] One proxy/virtual repo per ecosystem is the only configured source
- [ ] Internal name patterns excluded from upstream fetch at the proxy
- [ ] Internal npm packages scoped and mapped in `.npmrc`
- [ ] No `--extra-index-url` anywhere; pip uses `--index-url` to the proxy
- [ ] NuGet Package Source Mapping and `<clear />` in `nuget.config`
- [ ] Maven single mirror; Go `GOPRIVATE` and internal `GOPROXY` set
- [ ] Org scope and internal names reserved on public registries
- [ ] Frozen installs with integrity hashes in CI
- [ ] Install scripts disabled in CI by default
- [ ] Build agent egress limited to the proxy
- [ ] Proxy alert on internal names served from upstream
- [ ] Public registry monitoring for lookalike names
- [ ] Build-agent credential rotation playbook tested

## 11. References

- OWASP Top 10 CI/CD Security Risks — CICD-SEC-3 Dependency Chain Abuse
- OWASP Software Component Verification Standard (SCVS)
- Microsoft whitepaper "3 Ways to Mitigate Risk When Using Private Package Feeds"
- NuGet documentation — Package Source Mapping
- npm documentation — scopes and `.npmrc` configuration
- pip documentation — `--index-url`, `--extra-index-url` and secure installs (hash-checking mode)
- Go documentation — `GOPRIVATE`, `GONOSUMDB` and module proxies
- SLSA specification (supply-chain levels for software artifacts)
- NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management Practices
- MITRE ATT&CK T1195.001 Compromise Software Dependencies and Development Tools
