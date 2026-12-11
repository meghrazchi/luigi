# Supply-chain / dependency attack

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Backdoor](../11-malware-endpoint/10-backdoor.md), [Trojan](../11-malware-endpoint/02-trojan.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md)
> **Standards:** CWE-494 / CWE-1357 / MITRE ATT&CK T1195.001 (Compromise Software Dependencies and Development Tools), T1195.002 (Compromise Software Supply Chain) / OWASP Top 10 A08:2021 Software and Data Integrity Failures, A06:2021 Vulnerable and Outdated Components

## 1. Summary
In a supply-chain attack the adversary does not attack you directly; they compromise something you trust — an open-source package, a maintainer account, a build tool, a CI action, or a vendor's update channel — so that your own pipeline pulls in and ships their code. One compromised component can reach thousands of downstream organizations. The most important control is integrity end to end: pin dependencies by hash, build on isolated ephemeral runners, sign artifacts with provenance, and verify signatures at deploy time.

## 2. How the attack works
A compromised library, build tool, or update delivers malicious code into many downstream victims.

Attackers publish malicious package versions, hijack maintainer accounts, or tamper with build pipelines so trusted software ships a backdoor (e.g., poisoned updates reaching thousands of organizations). Entry points include: a new malicious version of a legitimate dependency (often using install-time scripts), dependency confusion where a public package shadows an internal name, compromised maintainer credentials, mutable references such as floating version ranges or CI actions pinned to tags that can be re-pointed, and compromise of the build system itself so a clean source tree produces a tampered artifact. Because the malicious code runs with the trust of the build or application, it can steal CI secrets, implant backdoors, or exfiltrate data from production.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker compromises package, maintainer, or action"] --> A2["Malicious version published upstream"]
    A2 --> A3["Build resolves and installs it"]
    A3 --> A4["Install script or build step runs in CI"]
    A4 --> A5["Tampered artifact signed and deployed"]
    A5 --> A6["Backdoor in production, secrets stolen"]
    C1["Internal mirror with quarantine for new versions"] -.blocks.-> A3
    C2["Lockfiles with hashes, SHA-pinned actions"] -.blocks.-> A3
    C3["Ephemeral isolated runners, least-privilege tokens, egress limits"] -.blocks.-> A4
    C4["SBOM + cosign signature + SLSA provenance"] -.blocks.-> A5
    C5["Admission controller verifies signatures"] -.blocks.-> A6
    D1["SBOM diff alerts"] -.detects.-> A3
    D2["Runner EDR / egress monitoring"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** builds resolve dependencies or tools from mutable/public sources without integrity verification; build environment has secrets and network access; deployment does not verify artifact origin.
- **Assets at risk / impact:** source code, CI/CD secrets and cloud deploy roles, every environment receiving the artifact, customers who install your software.
- **Affected environments:** npm, PyPI, Maven, NuGet, Go modules, RubyGems, crates.io, container base images, GitHub Actions / GitLab CI / Jenkins, vendor software updates.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Dependencies | Lockfiles with integrity hashes; install only from lockfile | Prevent | P1 |
| Dependencies | Internal mirror/proxy with quarantine; scoped/namespaced internal packages | Prevent | P1 |
| CI | Pin actions to full commit SHA; `permissions: contents: read` | Prevent | P1 |
| Build | Ephemeral, isolated runners with restricted egress | Prevent | P1 |
| Artifacts | SBOM per build; cosign signing; SLSA provenance | Prevent | P1 |
| Deploy | Admission verification (Kyverno / Sigstore policy-controller / Connaisseur) | Prevent | P1 |
| Process | Reviewed Dependabot/Renovate PRs; no auto-merge of majors/new deps | Prevent | P2 |
| Monitoring | SBOM diffs, runner EDR, signature-failure alerts | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory repositories, package ecosystems and CI systems; generate a baseline SBOM for each deployed artifact (Syft, CycloneDX).
- Find unpinned dependencies (no lockfile, version ranges), actions referenced by tag, and base images referenced by tag rather than digest.
- Check for internal package names that could be shadowed on public registries (dependency confusion).
- Run OpenSSF Scorecard on your repos and critical dependencies; review CI token permissions and which secrets each job can access.

### Phase 2 — Implement
1. Commit lockfiles with integrity hashes and install only from them (`npm ci`, `pip install --require-hashes -r requirements.txt`, `go mod verify`).
```bash
npm ci --ignore-scripts            # enable scripts only for vetted packages
pip install --require-hashes --no-deps -r requirements.txt
go mod verify
```
2. Pin GitHub Actions to full commit SHAs and set minimal token permissions:
```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # v4.1.1
```
3. Pin base images by digest (`FROM image@sha256:...`) and rebuild on a schedule.
4. Proxy all package installs through an internal mirror (Artifactory, Nexus) with quarantine for new versions; configure clients to use only the mirror:
```ini
# .npmrc
registry=https://artifacts.internal/api/npm/npm-remote/
@mycorp:registry=https://artifacts.internal/api/npm/npm-internal/
```
5. Generate an SBOM per build (Syft or CycloneDX plugins), sign artifacts with Sigstore `cosign`, and emit SLSA provenance (e.g. the SLSA GitHub generator or GitHub artifact attestations).
```bash
syft "$IMAGE" -o cyclonedx-json > sbom.cdx.json
cosign sign --yes "$IMAGE@$DIGEST"               # keyless via OIDC
cosign attest --yes --type cyclonedx --predicate sbom.cdx.json "$IMAGE@$DIGEST"
```
6. Verify signatures at deploy time with an admission controller:
```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: verify-image-signature }
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-cosign
      match: { any: [ { resources: { kinds: ["Pod"] } } ] }
      verifyImages:
        - imageReferences: ["registry.internal/*"]
          attestors:
            - entries:
                - keyless:
                    issuer: "https://token.actions.githubusercontent.com"
                    subject: "https://github.com/myorg/*"
```
7. Run builds on ephemeral, isolated runners with least-privilege tokens and restricted egress (only the mirror and required endpoints); separate build and release/sign jobs; protect release branches and require reviews.
8. Review Dependabot/Renovate PRs rather than auto-merging; apply a minimum release age before adopting new versions.
9. Require MFA/hardware keys for maintainers of your published packages and enable registry provenance where supported (e.g. npm provenance, PyPI trusted publishing).

### Phase 3 — Roll out
- **Pilot:** enable hash-pinned installs and signing for one service; run the admission policy in `Audit` mode.
- **Broad:** migrate all repos to the mirror and SHA-pinned actions (Renovate can keep SHAs updated); generate SBOMs everywhere.
- **Enforce:** admission policy to `Enforce`; block direct internet access from runners; fail CI on unpinned dependencies.
- **Compatibility risks:** packages needing install scripts, third-party images without signatures, break-glass deploys. **Rollback:** namespace-scoped policy exceptions with expiry; switch admission policy to `Audit` during incidents.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| SBOM baseline and pinning | DevOps / developers | M |
| Internal mirror and quarantine | Platform / build engineering | M |
| Runner isolation and egress | Platform / build engineering | L |
| Signing, provenance, admission | Platform security | M |
| Dependency review process | Engineering leads | S (recurring) |

## 7. Verification and testing
- `cosign verify` / `slsa-verifier verify-artifact` succeed on release artifacts.
- OpenSSF Scorecard reports pinned dependencies and token-permission checks passing.
- The admission controller rejects unsigned images (`kubectl run` of an unsigned test image is denied in staging).
- CI test: a build that tries to install a package not in the lockfile, or reach the public registry directly, fails.
- SBOMs exist for every deployed artifact and are queryable for a given component/version.
- Tabletop or authorized, in-scope exercise simulating a compromised dependency.

## 8. Detection and monitoring
- **Log sources:** CI/CD audit logs, runner EDR, egress proxy/firewall logs, artifact repository logs, admission controller events, SBOM/SCA platform.
- **Signals:** unexpected network egress or process launches from build runners; SBOM diffs introducing new or changed dependencies; signature-verification failures at admission; new install scripts; actions referenced by mutable tag.

```yaml
title: Build runner connects to non-allowlisted destination
logsource: { category: proxy }
detection:
  selection:
    src_host|startswith: "ci-runner-"
  filter_allowed:
    dst_host|endswith:
      - "artifacts.internal"
      - "github.com"
      - "sigstore.dev"
  condition: selection and not filter_allowed
falsepositives:
  - New legitimate tooling endpoints not yet allowlisted
level: high
```
- **Expected false positives:** new build tools, CDN host changes for allowed services.

## 9. Incident response playbook
1. **Triage:** identify the compromised component and versions; use SBOMs to list every artifact and environment that includes it.
2. **Contain:** block the version in the mirror; stop deployments; revoke CI tokens and secrets exposed to affected builds; isolate affected runners.
3. **Eradicate:** pin to a known-good version; rebuild from clean runners; hunt in production for indicators published for the compromise.
4. **Recover:** redeploy signed clean artifacts; rotate all credentials the malicious code could have reached; notify downstream customers if you ship software.
5. **Lessons learned:** tighten quarantine/minimum age, egress rules and token scopes; add a detection for the observed behavior.

## 10. Implementation checklist
- [ ] Lockfiles with hashes committed; installs use `npm ci` / `--require-hashes` / `go mod verify`
- [ ] GitHub Actions pinned to full SHAs; default token permissions read-only
- [ ] Base images pinned by digest
- [ ] All installs go through internal mirror with quarantine
- [ ] Internal package names reserved/scoped against dependency confusion
- [ ] SBOM generated and stored per build
- [ ] Artifacts signed with cosign; SLSA provenance emitted
- [ ] Admission controller enforces signature verification
- [ ] Ephemeral isolated runners with restricted egress
- [ ] Dependency update PRs reviewed, no blind auto-merge
- [ ] Runner egress and SBOM-diff alerts live
- [ ] Supply-chain compromise runbook documented

## 11. References
- SLSA specification (Supply-chain Levels for Software Artifacts)
- NIST SP 800-218 Secure Software Development Framework (SSDF) and NIST SP 800-161
- CISA/NSA "Securing the Software Supply Chain" recommended practices
- OpenSSF Scorecard and Sigstore documentation
- GitHub Docs — "Security hardening for GitHub Actions"
- CIS Software Supply Chain Security Guide
- MITRE ATT&CK T1195
