# Compromised build system or artifact tampering

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Compromised software update mechanism](../23-supply-chain-cicd/05-compromised-software-update-mechanism.md), [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)
> **Standards:** CWE-494 / CWE-506 / MITRE ATT&CK T1195.002

## 1. Summary

A build system compromise lets an attacker change what is compiled or packaged without touching the reviewed source, so the shipped artifact differs from the code everyone audited, and it is often signed by the vendor's legitimate key. Artifact tampering is the same outcome achieved after the build, by replacing files in an artifact repository, release page or download bucket. Both defeat code review and signing. The control that matters most is verifiable provenance: build on hardened, ephemeral, isolated builders that emit signed SLSA provenance (in-toto attestations), and verify that provenance, not just a signature, before anything is published or deployed.

## 2. How the attack works

Signing proves who released an artifact, not how it was made. If the build machine, build scripts or artifact store are compromised, the malicious artifact is signed and shipped as normal.

In depth:
- **Build-time injection.** Malware on a long-lived build server watches for a specific compilation and swaps a source file in memory or on disk for the duration of the build, then restores it. This is how the SolarWinds Orion compromise (SUNSPOT implanting SUNBURST, 2020) stayed invisible in the source repository.
- **Release tarball divergence.** The published release archive contains build scripts that are not in the version-controlled source. The 2024 xz-utils backdoor was activated by build-time logic present in release tarballs, hidden behind test files.
- **Post-build replacement.** An attacker with storage credentials replaces a hosted artifact or script. In 2021 Codecov's Bash Uploader script was altered in storage and exfiltrated CI environment variables from customers' pipelines.
- **Cascading compromise.** A tampered upstream artifact compromises a downstream vendor's build, as in the 2023 3CX incident.
- **Shared or persistent build state.** Caches, reused workspaces and self-hosted runners that persist between jobs let one job poison the output of the next.

Scope note: this plan covers the integrity of build infrastructure and produced artifacts. Malicious pipeline definitions run from untrusted code are covered by poisoned pipeline execution; stolen CI secrets and signing keys have their own plans.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains access to build host or artifact store"] --> B["Implant modifies sources or outputs during build"]
    B --> C["Tampered artifact signed by legitimate pipeline"]
    A --> T["Artifact replaced after build in storage"]
    C --> D["Artifact published and distributed"]
    T --> D
    D --> E["Customers and production run tampered code"]
    P1["Ephemeral isolated builders, no persistence"] -.blocks.-> B
    P2["Reproducible builds and independent rebuild"] -.blocks.-> C
    P3["Signed SLSA provenance from build platform"] -.blocks.-> C
    P4["Immutable artifact store, CI-only write"] -.blocks.-> T
    P5["Verify provenance before publish and deploy"] -.blocks.-> D
    T --> D1["Alert on artifact write by non-CI identity"]
    C --> D2["Alert on rebuild hash mismatch"]
```

## 4. Threat model

- **Preconditions:** long-lived or shared build hosts; broad administrative access to build infrastructure; artifact storage writable by humans or many service accounts; consumers verify only a checksum published next to the artifact, or nothing.
- **Assets at risk / impact:** every customer and environment that installs the artifact; trust in the vendor's signature; secrets present in builds; regulatory standing for software sold to governments.
- **Affected environments:** self-hosted CI (Jenkins, GitLab Runner, GitHub Actions self-hosted runners, TeamCity, Azure DevOps agents), cloud-hosted CI, artifact repositories (Artifactory, Nexus, S3/GCS buckets, GitHub Releases), and package registries.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Build platform | Ephemeral, single-use builders; no reuse between jobs | Prevent | P1 |
| Build platform | Isolate build steps from signing and provenance generation | Prevent | P1 |
| Build platform | Restrict and MFA-protect admin access to CI and runners | Prevent | P1 |
| Provenance | Generate signed SLSA provenance (Build L2, target L3) | Prevent | P1 |
| Build | Hermetic builds with pinned, hash-verified inputs | Prevent | P2 |
| Build | Reproducible builds and an independent rebuilder | Detect | P2 |
| Artifact store | Immutable versions; write only from CI identity | Prevent | P1 |
| Consumer | Verify provenance and digest before publish and deploy | Prevent | P1 |
| Monitoring | File integrity and audit logs on builders and artifact stores | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map each release pipeline end to end: source, build host, build scripts, caches, signing, artifact store, distribution channel.
- Record for each builder whether it is ephemeral, who has admin or shell access, and whether runners are shared across projects or trust levels.
- List every identity that can write to artifact stores and release pages.
- Score each pipeline against the SLSA v1.0 Build track: L1 (provenance exists), L2 (hosted build platform, signed provenance), L3 (hardened builds with isolated runs and unforgeable provenance).
- Check whether release archives are generated from the tagged commit by CI, or uploaded by hand.

### Phase 2 — Implement

1. **Ephemeral builders.** Use hosted runners or autoscaled single-use runners (for example GitHub Actions just-in-time runners, GitLab autoscaling with fresh VMs); never let a runner serve two jobs. Separate runner pools by trust level.
2. **Emit provenance.** Generate signed build provenance in the pipeline. On GitHub, artifact attestations use Sigstore and the workflow's OIDC identity.

```yaml
permissions:
  contents: read
  id-token: write
  attestations: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
      - run: make release   # produces dist/app.tar.gz from the tagged commit
      - uses: actions/attest-build-provenance@<full-commit-sha>
        with:
          subject-path: dist/app.tar.gz
```

3. **Reach SLSA Build L3** for critical products: provenance generated by the build platform in an isolated step the build cannot influence (for example the OpenSSF `slsa-github-generator` reusable workflows), with no user-controlled secrets available to the build step.
4. **Hermetic, pinned inputs.** Pin toolchains, base images and dependencies by digest or hash; block network access during the build step where the build system supports it.
5. **Reproducible builds.** Remove timestamps and path dependence (`SOURCE_DATE_EPOCH`, sorted archive entries, fixed file ownership), then rebuild independently and compare.

```bash
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 \
    --numeric-owner -czf dist/app.tar.gz -C build .
sha256sum dist/app.tar.gz > dist/app.tar.gz.sha256
```

6. **Lock the artifact store.** Make released versions immutable (no overwrite or delete), allow writes only from the CI identity, and enable object versioning and audit logging on buckets.
7. **Verify before publish and deploy.** Release promotion and deployment jobs verify provenance against the expected repository, workflow and ref.

```bash
gh attestation verify dist/app.tar.gz --repo example-org/app
slsa-verifier verify-artifact dist/app.tar.gz \
  --provenance-path app.intoto.jsonl \
  --source-uri github.com/example-org/app --source-tag v1.2.3
```

8. **Protect build infrastructure.** Treat CI controllers and runners as tier-0: MFA and PAM for admins, no interactive logins on runners, EDR on persistent build hosts, change control on build scripts with code-owner review.

### Phase 3 — Roll out

- **Pilot:** one high-value product gets ephemeral runners, provenance and verification in a pre-production promotion step.
- **Broad:** template the workflow for all release pipelines; add an independent rebuilder for top-tier products.
- **Enforce:** promotion and deployment fail without valid provenance; artifact stores reject non-CI writes.
- **Compatibility risks:** some toolchains are not reproducible without work; ephemeral runners lose warm caches and slow builds. **Rollback:** keep verification in warn mode per pipeline while fixing gaps, never by disabling provenance generation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Pipeline mapping and SLSA gap assessment | Release engineering / AppSec | M |
| Ephemeral, isolated runners | Platform / DevOps | L |
| Provenance generation and verification gates | Release engineering | M |
| Reproducible build work | Development teams | L |
| Artifact store immutability and access | Platform engineering | S |
| Builder and artifact-store detections | Detection engineering | M |

## 7. Verification and testing

- `gh attestation verify` or `slsa-verifier` succeeds for released artifacts and fails for a deliberately modified copy of the same file.
- An independent rebuild of a tagged release produces an identical SHA-256; any mismatch blocks the release.
- Attempting to overwrite a released version in the artifact store with a human account is refused.
- Runner audit: confirm no runner served more than one job (runner registration and job logs) and that no persistent workspace survives a job.
- Diff the release archive against the tagged source tree; any file not produced by the documented build is a finding.

## 8. Detection and monitoring

**Log sources:** CI audit logs (GitHub enterprise audit log, GitLab audit events, Jenkins audit trail plugin), artifact repository and bucket access logs (S3 server access logs or CloudTrail data events, GCS data access logs), EDR on persistent build hosts, rebuilder results.

**Key signals:**
- Artifact uploads, overwrites or deletes by any identity other than the CI publisher.
- Changes to runner configuration, build scripts or shared build templates outside reviewed pull requests.
- Unexpected processes on build hosts monitoring or writing to source directories during builds.
- Published artifact digest that does not match the digest in its provenance, or a rebuild mismatch.

```spl
index=artifact_store action IN ("upload","overwrite","delete")
  repository IN ("releases-*")
| search NOT principal IN ("ci-release-publisher")
| table _time principal src_ip action repository path sha256
```

`index=artifact_store`, field names and the publisher identity are placeholders for your logging schema.

**Expected false positives:** administrative cleanup of old snapshots, repository migrations, and replication service accounts.

## 9. Incident response playbook

1. **Triage:** compare the suspect artifact's digest with its provenance and with an independent rebuild from the tagged source; identify the first affected version.
2. **Contain:** pull affected artifacts from distribution, stop release pipelines, isolate build hosts, and revoke credentials for the artifact store and CI administration.
3. **Scope:** list customers and environments that downloaded affected versions; review build host forensics for implants and the time window of tampering.
4. **Eradicate:** rebuild builders from clean images, rotate all secrets present on build infrastructure, and revoke signing certificates if tampered artifacts were signed.
5. **Recover:** rebuild and re-release from verified source on clean infrastructure with provenance; publish customer guidance and indicators.
6. **Lessons learned:** raise the pipeline's SLSA level, add independent rebuild for the product, and extend artifact-store write alerts.

## 10. Implementation checklist

- [ ] Every release pipeline mapped and scored against SLSA Build levels
- [ ] Runners ephemeral and single-use, separated by trust level
- [ ] Admin access to CI and runners behind MFA and PAM
- [ ] Signed provenance generated for every released artifact
- [ ] Provenance generation isolated from build steps for critical products
- [ ] Build inputs pinned by hash or digest
- [ ] Reproducible build and independent rebuild for top-tier products
- [ ] Released artifact versions immutable; CI-only write access
- [ ] Provenance verified in promotion and deployment gates
- [ ] Alerts on non-CI artifact writes and build-config changes
- [ ] Artifact recall and re-release runbook tested

## 11. References

- SLSA specification v1.0 — Build track levels and provenance format
- in-toto attestation framework specification
- GitHub Docs — Using artifact attestations to establish provenance for builds
- OpenSSF slsa-github-generator and slsa-verifier documentation
- Reproducible Builds project documentation (`SOURCE_DATE_EPOCH` specification)
- NIST SP 800-218 Secure Software Development Framework (SSDF) — PS.2 and PS.3
- NIST SP 800-204D Strategies for the Integration of Software Supply Chain Security in DevSecOps CI/CD Pipelines
- CISA/NSA/ODNI Securing the Software Supply Chain: Recommended Practices Guide for Developers
- MITRE ATT&CK T1195.002 Compromise Software Supply Chain
