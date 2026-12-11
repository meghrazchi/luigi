# Use of components with known vulnerabilities

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Unsafe software update and patching gaps](../17-other/10-unsafe-software-update-and-patching-gaps.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md)
> **Standards:** CWE-1395 (Dependency on Vulnerable Third-Party Component), CWE-1104 (Use of Unmaintained Third Party Components) / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / OWASP Top 10 2021 A06 Vulnerable and Outdated Components

## 1. Summary

Modern applications are mostly third-party code: open-source libraries, frameworks, runtimes, base container images and embedded products. When one of those components has a publicly disclosed vulnerability and the application keeps shipping the affected version, attackers can use published advisories to target it at scale. The control that matters most is a complete, continuously updated software bill of materials (SBOM) for every deployed artifact, scanned against vulnerability data with risk-based remediation SLAs and automated dependency updates.

## 2. How the attack works

Once a vulnerability is disclosed with a CVE, the window between disclosure and widespread exploitation can be days or even hours for high-value targets. Attackers scan the internet for fingerprints of the affected component and attack anything still running it.

In depth:
- **Direct and transitive dependencies.** Teams often know their direct dependencies but not the libraries those pull in. A vulnerable logging or parsing library several levels deep is still loaded at runtime.
- **Unknown inventory.** Without an SBOM, an organization cannot answer "where do we run this version?" when a critical advisory lands, so remediation is slow and incomplete.
- **Pinned and forgotten.** Lockfiles and base images pinned years ago are never refreshed; vendored or copied code receives no updates at all.
- **Unmaintained components.** Abandoned projects stop receiving fixes, so new vulnerabilities are never patched upstream.
- **Reachability matters.** Not every vulnerable dependency is exploitable in context — the vulnerable function may never be called — but proving that takes analysis, and high-profile issues should be fixed regardless.

Notable examples include Apache Struts (CVE-2017-5638), linked to the 2017 Equifax breach, and Log4Shell in Apache Log4j 2 (CVE-2021-44228), where a deeply transitive logging dependency exposed a vast number of Java applications at once.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Vulnerability disclosed in component"] --> B["Attacker fingerprints exposed systems"]
    B --> C["Target still runs affected version"]
    C --> D["Exploit reaches vulnerable code path"]
    D --> E["Code execution or data access"]
    S["SBOM for every artifact"] -.blocks.-> C
    V["Continuous SCA scanning and alerts"] -.blocks.-> C
    U["Automated dependency update PRs"] -.blocks.-> C
    G["CI gate on critical and KEV findings"] -.blocks.-> C
    W["WAF virtual patch as interim"] -.blocks.-> D
    L["Least privilege and egress control"] -.blocks.-> E
    B --> D1["WAF and IDS signature alerts"]
```

## 4. Threat model

- **Preconditions:** a deployed artifact includes a component version with a known vulnerability; the vulnerable code is reachable (often via network input); no compensating control blocks it.
- **Assets at risk / impact:** depends on the flaw — remote code execution on application servers, data theft, authentication bypass, denial of service; mass exploitation can affect many services simultaneously.
- **Affected environments:** application dependencies (npm, PyPI, Maven, NuGet, Go modules, RubyGems), container base images and OS packages, language runtimes, commercial products and appliances, firmware.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Inventory | SBOM (CycloneDX or SPDX) generated for every build and image | Detect | P1 |
| SDLC | Software composition analysis (SCA) in CI | Detect/Prevent | P1 |
| SDLC | Build gate on critical or known-exploited vulnerabilities | Prevent | P1 |
| Maintenance | Automated update PRs (Dependabot, Renovate) | Prevent | P1 |
| Prioritization | Risk-based triage using CVSS, CISA KEV, EPSS and reachability | Prevent | P1 |
| Images | Minimal, regularly rebuilt base images; registry scanning | Prevent | P2 |
| Governance | Component selection policy; retire unmaintained libraries | Prevent | P2 |
| Runtime | Continuous scanning of deployed SBOMs against new advisories | Detect | P1 |
| Edge | WAF virtual patching for critical issues pending fix | Prevent | P2 |
| Response | Emergency patch playbook with defined SLAs | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate all repositories, build pipelines, container registries and deployed workloads.
- Generate an SBOM for each with Syft, `cdxgen` or the ecosystem's CycloneDX plugin; store SBOMs alongside artifacts.
- Scan SBOMs and images with an SCA tool (OWASP Dependency-Check, OSV-Scanner, Trivy, Grype, or a commercial SCA) to get a baseline of open findings.
- Identify components that are end-of-life or unmaintained (no release in a long period, archived repository).
- Define remediation SLAs, for example critical/KEV within days, high within weeks — calibrated to your risk appetite.

### Phase 2 — Implement

1. **Generate SBOMs in CI** and attach them to the build artifact or image.

```yaml
# GitHub Actions excerpt
- name: Generate SBOM
  run: syft dir:. -o cyclonedx-json > sbom.cdx.json
- name: Scan SBOM
  run: grype sbom:sbom.cdx.json --fail-on critical
- uses: actions/upload-artifact@v4
  with:
    name: sbom
    path: sbom.cdx.json
```

2. **Ecosystem-native audits** as fast pre-merge checks.

```bash
npm audit --audit-level=high --omit=dev
pip-audit -r requirements.txt --strict
osv-scanner --lockfile=package-lock.json
mvn org.owasp:dependency-check-maven:check -DfailBuildOnCVSS=9
```

3. **Automated update PRs** so fixes arrive continuously rather than in painful bulk upgrades.

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 10
    groups:
      minor-and-patch:
        update-types: ["minor", "patch"]
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
```

4. **Lock and verify.** Commit lockfiles, install with `npm ci` / `pip install --require-hashes`, and use a curated internal registry proxy.
5. **Prioritize by real risk.** Fix anything in the CISA Known Exploited Vulnerabilities catalog first, then high EPSS and reachable findings; record accepted risks with an expiry date (for example a VEX statement or a tool ignore entry with a reason and expiry).
6. **Container images.** Use minimal base images, rebuild on a schedule to pick up OS patches, and scan in the registry.

```bash
trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 \
  registry.example.com/app:1.4.2
```

7. **Track deployed SBOMs.** Load SBOMs into a platform such as OWASP Dependency-Track so new advisories are matched against what is actually running, not only against the last build.
8. **Interim mitigation.** When a fix cannot ship immediately, apply vendor-recommended configuration mitigations and WAF virtual patching, and reduce exposure.

### Phase 3 — Roll out

- **Pilot:** enable SBOM generation and SCA on a few critical services; tune noise (dev-only dependencies, unfixed OS packages).
- **Broad:** roll out to all repositories via a shared CI template; turn on update PRs everywhere; onboard registries.
- **Enforce:** block merges and deployments with critical or KEV findings lacking an approved exception; report SLA compliance to engineering leadership.
- **Compatibility risks:** major version upgrades can break APIs; a strict gate can block urgent releases. **Rollback:** good automated tests make upgrades safe to merge; provide a documented, time-limited exception path rather than disabling the gate.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SBOM generation and storage | DevOps / platform | S |
| SCA and CI gates | AppSec / DevSecOps | M |
| Dependency update PR handling | Application developers | M (ongoing) |
| Base image program | Platform engineering | M |
| Deployed SBOM monitoring | Vulnerability management | M |
| Exception and SLA governance | Security leadership | S |

## 7. Verification and testing

- **Coverage:** every deployed artifact has an SBOM; a report lists workloads without one.
- **Gate test:** a test branch that pins a dependency version with a known critical CVE fails the pipeline.
- **SLA metrics:** mean time to remediate by severity and the count of KEV findings open past SLA trend down.
- **Rapid query drill:** given a component and version range, the team can list every affected deployment from the SBOM store within an agreed time.
- **Regression tests:** automated test suites run on every dependency update PR, so upgrades are merged with confidence.
- **Authorized scanning:** in-scope authenticated vulnerability scans of hosts and containers confirm runtime versions match SBOM data.

## 8. Detection and monitoring

**Log sources:** SCA and registry scan results, Dependency-Track notifications, WAF and IDS alerts, EDR telemetry, vulnerability scanner output.

**Key signals:**
- New critical or KEV advisory matching a deployed component.
- WAF or IDS signatures for exploitation of a known component vulnerability against your assets.
- Unusual child processes from application runtimes (for example a Java server spawning a shell) after an advisory.

```kql
// Microsoft Defender XDR advanced hunting: exposure to critical CVEs
// KevList is a placeholder: a datatable or watchlist of CISA KEV CVE IDs
let KevList = dynamic(["<CVE-ID-1>", "<CVE-ID-2>"]);
DeviceTvmSoftwareVulnerabilities
| where VulnerabilitySeverityLevel == "Critical" or CveId in (KevList)
| summarize Devices = dcount(DeviceId), Software = make_set(SoftwareName)
    by CveId, IsKev = CveId in (KevList)
| order by IsKev desc, Devices desc
```

**Expected false positives:** vulnerabilities in code paths not used by the application, OS packages present in images but not executed, and duplicate findings across scanners.

## 9. Incident response playbook

1. **Triage:** when a critical advisory lands, query the SBOM store for affected versions; rank by internet exposure and data sensitivity.
2. **Contain:** apply interim mitigations (configuration flags, WAF virtual patch, take non-essential exposed services offline).
3. **Investigate:** search logs for exploitation indicators published with the advisory, covering the period since the vulnerable version was deployed.
4. **Eradicate:** upgrade or replace the component, rebuild and redeploy images; if exploitation is found, run the compromise playbook and rotate secrets on affected hosts.
5. **Recover:** confirm deployed SBOMs show the fixed version; remove temporary mitigations only once fixes are verified.
6. **Lessons learned:** measure time from advisory to full remediation; fix inventory gaps that slowed the response.

## 10. Implementation checklist

- [ ] SBOM generated and stored for every build and image
- [ ] SCA scanning on every pull request and build
- [ ] CI gate blocks critical and KEV findings without exception
- [ ] Dependabot or Renovate enabled for all repositories
- [ ] Lockfiles committed; installs use `npm ci` or hash-pinned requirements
- [ ] Risk-based remediation SLAs defined and tracked
- [ ] Deployed SBOMs monitored for new advisories (Dependency-Track or equivalent)
- [ ] Minimal base images rebuilt on a schedule and scanned in the registry
- [ ] Unmaintained and end-of-life components identified and replacement planned
- [ ] Time-limited exception process with documented justification
- [ ] Emergency advisory playbook rehearsed

## 11. References

- OWASP Top 10 2021 — A06 Vulnerable and Outdated Components
- OWASP Vulnerable Dependency Management Cheat Sheet
- OWASP Software Component Verification Standard (SCVS)
- OWASP CycloneDX specification; SPDX specification (ISO/IEC 5962)
- CISA Known Exploited Vulnerabilities Catalog and BOD 22-01
- FIRST Exploit Prediction Scoring System (EPSS) and CVSS v3.1 / v4.0
- NIST SP 800-218 Secure Software Development Framework (SSDF)
- NTIA "The Minimum Elements For a Software Bill of Materials"
