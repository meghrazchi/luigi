# Hallucinated package names (slopsquatting)

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md), [Dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md), [Supply chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md)
> **Standards:** CWE-829 / CWE-1357 / MITRE ATT&CK T1195.001 / OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation

## 1. Summary

Code-generating models sometimes recommend packages that do not exist: plausible names assembled from common naming patterns. Because the same prompts tend to produce the same invented names, an attacker can register those names on a public registry (npm, PyPI, crates.io and others) and wait for developers or autonomous coding agents to install them; this has been nicknamed "slopsquatting". Unlike typosquatting, the victim spells the name correctly; the model was wrong. The control that matters most is that no dependency reaches a build or a developer machine unless it resolves through a controlled registry proxy that enforces an allowlist or a vetting policy, so an AI suggestion is never sufficient on its own to add a package.

## 2. How the attack works

Large language models predict likely text, and package names are text. When a model lacks a real library for a task, or blends names from different ecosystems, it can produce an import statement or install command for a package that has never been published.

In depth:
- **Prevalence.** A large academic study of code-generating models found that a substantial fraction of recommended packages did not exist, with higher rates for open-source models than for commercial ones, and identified hundreds of thousands of unique hallucinated names across tested models and languages.
- **Repeatability.** The same study found many hallucinated names recur across repeated runs of the same prompt, which makes them predictable targets rather than random noise. Some invented names are also valid in a different ecosystem, causing cross-language confusion.
- **Registration and wait.** An attacker who collects recurring names can publish packages under them with install-time scripts or malicious code, then rely on organic installs. A security researcher demonstrated the concept in 2024 by publishing an empty placeholder package under a name that models repeatedly invented, which then received thousands of downloads and appeared in public projects' install instructions.
- **Agents amplify the risk.** Coding agents that run install commands themselves remove the moment where a human might notice an unfamiliar name. If the agent also runs tests, install-time scripts execute immediately on the developer's machine or CI runner.
- **Trust signals are weak.** A newly registered package can have a convincing README, generated documentation and inflated download counts, and the developer is already primed by the model's confident suggestion.

Why it matters: this is an AI-specific entry point into the classic malicious-package problem covered in [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md). It lands on developer workstations and CI runners, which typically hold source code, signing material and cloud credentials.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Model suggests a non-existent package name"] --> B["Attacker registers the recurring name on a public registry"]
    B --> C["Developer or coding agent runs install command"]
    C --> D["Package resolved from public registry"]
    D --> E["Install scripts or imported code execute"]
    E --> F["Credential theft or persistence on dev machine or CI"]
    PX["Registry proxy with allowlist or vetting policy"] -.blocks.-> D
    AG["Agent policy: no installs without approval"] -.blocks.-> C
    AGE["Minimum package age and reputation checks"] -.blocks.-> D
    LS["Install scripts disabled and lockfiles with hashes"] -.blocks.-> E
    SB["Sandboxed dev containers without long-lived secrets"] -.blocks.-> F
    REV["Dependency review on every new package in PRs"] -.blocks.-> C
    D --> DET["Alert on first-seen package from proxy logs"]
```

## 4. Threat model

- **Preconditions:** developers or agents accept AI-generated dependency suggestions; builds or workstations can pull directly from public registries; no new-dependency review or package-age policy exists; install-time scripts run by default.
- **Assets at risk / impact:** developer workstations, CI runners and their secrets, source code, signing keys, production artifacts built from compromised dependencies, and downstream customers.
- **Affected environments:** npm, PyPI, RubyGems, crates.io, Go modules, NuGet and other public ecosystems; IDE assistants, chat assistants and autonomous coding agents; CI systems that install dependencies on every run.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Registry | All installs go through an internal proxy (Artifactory, Nexus, CodeArtifact or similar) | Prevent | P1 |
| Registry | Allowlist or vetting policy for new packages; block packages younger than N days | Prevent | P1 |
| Build | Lockfiles with integrity hashes; CI installs only from lockfile | Prevent | P1 |
| Build | Disable install-time scripts by default | Prevent | P2 |
| Process | New-dependency review in pull requests (dependency review action or SCA) | Detect | P1 |
| AI tooling | Coding agents require human approval for package installs | Prevent | P1 |
| AI tooling | Assistant guidance to prefer existing approved dependencies | Prevent | P3 |
| Endpoint | Dev containers without long-lived credentials | Prevent | P2 |
| Monitoring | Alerts on first-seen packages and failed resolutions in proxy logs | Detect | P2 |
| Response | Rapid block and purge from proxy cache | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify how developers and CI resolve packages: direct to public registries or via a proxy.
- Check whether lockfiles are committed and enforced (`npm ci`, `pip install --require-hashes`, `poetry install` with lock).
- List coding assistants and agents in use and whether they can execute shell commands unattended.
- Review recent pull requests for newly added dependencies and how they were vetted.
- Pull proxy or network logs for packages first fetched in the last 90 days and check their publication age.

### Phase 2 — Implement

1. **Route all installs through a proxy.** Point package managers at the internal registry and block direct egress to public registries from CI and, where feasible, from workstations.

```ini
# /etc/pip.conf or per-user pip.conf
[global]
index-url = https://artifacts.example.internal/api/pypi/pypi-remote/simple
# hash checking is enforced per project in CI: pip install --require-hashes -r requirements.txt
```

```ini
# .npmrc committed to each repository
registry=https://artifacts.example.internal/api/npm/npm-remote/
ignore-scripts=true
audit=true
```

2. **Enforce a new-package policy at the proxy.** Use curation or firewall features of the repository manager (or an SCA tool) to block packages below a minimum age, with no maintainer history, or flagged as malicious; require an approval ticket for anything not already on the allowlist.
3. **Check existence and age in CI for new dependencies.** A small gate catches hallucinated names before merge.

```python
import json, sys, urllib.request
from datetime import datetime, timezone

MIN_AGE_DAYS = 30

def pypi_age_days(name: str) -> int | None:
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=10) as r:
            releases = json.load(r)["releases"]
    except Exception:
        return None                                 # not found: likely hallucinated
    times = [f["upload_time_iso_8601"] for files in releases.values() for f in files]
    first = min(datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)
    return (datetime.now(timezone.utc) - first).days

for pkg in sys.argv[1:]:                            # names newly added in this PR
    age = pypi_age_days(pkg)
    if age is None or age < MIN_AGE_DAYS:
        sys.exit(f"blocked new dependency {pkg!r}: missing or younger than {MIN_AGE_DAYS} days")
```

4. **Install only from lockfiles in CI.** Use `npm ci` and hash-pinned Python requirements so a new name cannot appear without a reviewed lockfile change.
5. **Dependency review on pull requests.** Enable a dependency-review check (for example GitHub's dependency review action or an SCA tool) that comments on and can fail for new or risky packages.
6. **Constrain coding agents.** Configure agents so package-manager commands require explicit human approval, and run them in disposable dev containers without production credentials.
7. **Guide the assistant.** Add repository instructions telling assistants to prefer the existing dependency set and to state when a suggested package must be verified; this reduces but does not replace the controls above.
8. **Developer awareness.** Teach a simple rule: verify any unfamiliar AI-suggested package on its registry page and in the source repository before requesting approval.

### Phase 3 — Roll out

- **Pilot:** turn on the proxy policy in report-only mode and the CI gate as a warning on a few active repositories.
- **Broad:** make the proxy mandatory for CI; enforce `ignore-scripts` and lockfile installs organisation-wide.
- **Enforce:** block direct public-registry egress from CI; CI gate and dependency review become required checks.
- **Compatibility risks:** legitimately new packages and private-name collisions need exceptions; some packages require install scripts (native builds). **Rollback:** per-package allowlist entries with an owner and expiry rather than disabling the policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Registry proxy and egress controls | Platform / DevOps | M |
| Proxy curation policy | AppSec | S |
| CI new-dependency gate and dependency review | DevOps / AppSec | S |
| Agent approval and dev container configuration | Developer experience team | M |
| Developer guidance | AppSec / engineering enablement | S |
| Proxy log detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Gate test:** a test pull request adding a name confirmed not to exist on the registry fails the CI gate.
- **Proxy test:** request a package younger than the policy threshold through the proxy in a test project and confirm it is blocked.
- **Egress test:** from a CI runner, confirm direct connections to public registry hosts fail.
- **Script test:** in a sandbox, install a benign internal test package containing a harmless postinstall marker and confirm the marker does not run with the committed `.npmrc`.
- **Agent test:** ask the coding agent in a test repository to add a dependency and confirm it pauses for approval.

## 8. Detection and monitoring

**Log sources:** repository manager request logs, CI job logs, egress proxy or firewall logs, SCA and dependency-review results, EDR on developer machines.

**Key signals:**
- First-ever fetch of a package name across the organisation.
- Resolution failures (404) for package names, which can indicate hallucinated names being tried before an attacker registers them.
- Packages fetched whose first publication is very recent.
- Direct connections to public registries bypassing the proxy.

```kql
// placeholder table: ArtifactProxyLogs
ArtifactProxyLogs
| where TimeGenerated > ago(1d) and Ecosystem in ("npm", "pypi")
| summarize first_seen = min(TimeGenerated), requesters = dcount(ClientId),
            not_found = countif(HttpStatus == 404) by Ecosystem, PackageName
| join kind=leftanti (KnownPackages | project Ecosystem, PackageName) on Ecosystem, PackageName
| order by first_seen desc
```

**Expected false positives:** legitimate new packages adopted by teams, internal packages not yet in the known list, developers mistyping names.

## 9. Incident response playbook

1. **Triage:** identify the package, version, who or what installed it (developer or agent), and whether install scripts ran.
2. **Contain:** block the package at the proxy and purge cached copies; isolate affected workstations and runners.
3. **Scope:** search lockfiles, proxy logs and build logs for every repository and artifact that resolved the package.
4. **Eradicate:** remove the dependency, rebuild affected artifacts from clean runners, and rotate credentials present on affected hosts.
5. **Recover:** release clean builds; report the package to the registry's security team.
6. **Lessons learned:** add the name pattern to proxy policy; review why the gate or review did not stop it.

## 10. Implementation checklist

- [ ] All package installs routed through an internal registry proxy
- [ ] Direct public-registry egress blocked from CI
- [ ] Proxy policy blocks very new or unvetted packages
- [ ] Lockfiles with integrity hashes enforced in CI
- [ ] Install-time scripts disabled by default
- [ ] CI gate verifies existence and age of newly added dependencies
- [ ] Dependency review required on pull requests
- [ ] Coding agents need human approval for installs
- [ ] Dev containers hold no long-lived production credentials
- [ ] Alerts on first-seen packages and 404 resolution bursts
- [ ] Proxy block-and-purge procedure documented and tested

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation
- MITRE ATT&CK — T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools
- CWE-829 Inclusion of Functionality from Untrusted Control Sphere
- CWE-1357 Reliance on Insufficiently Trustworthy Component
- Spracklen et al., "We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs" (USENIX Security 2025)
- OpenSSF Concise Guide for Evaluating Open Source Software
- OWASP Software Component Verification Standard (SCVS)
- npm documentation — `ignore-scripts` configuration and `npm ci`
- pip documentation — Secure installs and hash-checking mode
- NIST SP 800-218 Secure Software Development Framework (SSDF)
