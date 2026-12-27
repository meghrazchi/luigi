# Package publish token abuse and missing trusted publishing

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Third-party CI action and plugin compromise](../23-supply-chain-cicd/12-third-party-ci-action-and-plugin-compromise.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md)
> **Standards:** CWE-798 / CWE-522 / MITRE ATT&CK T1195.001 / T1552 / OWASP Top 10 CI/CD Security Risks CICD-SEC-6 Insufficient Credential Hygiene

## 1. Summary

Anyone holding a package registry publish token can release a new version of the package under the maintainer's name, and every consumer that accepts the new version installs it. Long-lived, broadly scoped tokens stored in CI secrets, developer dotfiles and environment variables are among the most valuable things an infostealer or malicious package can find. In September 2025 a self-propagating npm worm ("Shai-Hulud") used stolen tokens to republish further packages automatically. The control that matters most is removing long-lived publish tokens entirely: publish only from CI through OIDC-based trusted publishing, with provenance, and require phishing-resistant 2FA for any remaining human publishing.

## 2. How the attack works

Registries such as npm, PyPI, RubyGems, crates.io and NuGet authenticate publishing with API tokens. Classic tokens are often valid for years, cover every package the account can write, and bypass interactive 2FA so that automation can use them.

In depth:
- **Where tokens leak.** `.npmrc`, `.pypirc` and `~/.cargo/credentials.toml` on developer machines; CI secrets readable by any job in the repository; tokens printed into build logs; tokens committed by mistake; and environment variables harvested by malicious install scripts or compromised CI actions (see [Third-party CI action and plugin compromise](../23-supply-chain-cicd/12-third-party-ci-action-and-plugin-compromise.md)).
- **Worm-style propagation.** Malicious code that runs on a maintainer's machine or CI job looks for publish tokens, enumerates the packages each token can publish, injects itself into those packages and publishes new versions. Each new victim who installs a poisoned version and holds tokens extends the chain. The September 2025 npm incident followed a maintainer phishing compromise and showed this pattern at scale (see [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md)).
- **Over-scoped tokens.** A single token with publish rights to an entire organization or user namespace turns one leak into many compromised packages.
- **Weak 2FA settings.** Packages that do not require 2FA for publishing, or accounts using SMS or TOTP that can be phished in real time, let stolen passwords or sessions publish.

Why trusted publishing helps: with OIDC-based trusted publishing (PyPI, npm, RubyGems, crates.io and others offer it), the registry accepts a short-lived identity token issued by the CI platform for a specific repository and workflow, so there is no stored secret to steal. Combined with build provenance attestations, consumers can check that a version was built from the expected repository and workflow.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Infostealer, malicious package or CI compromise"] --> B["Finds long-lived publish token"]
    B --> C["Publishes malicious version"]
    C --> D["Consumers install update"]
    D --> E["Code harvests more tokens - worm spreads"]
    P1["Trusted publishing via OIDC - no stored token"] -.blocks.-> B
    P2["Granular, short-lived, package-scoped tokens"] -.blocks.-> C
    P3["Phishing-resistant 2FA required to publish"] -.blocks.-> C
    P4["Consumers verify provenance and delay new versions"] -.blocks.-> D
    DT["Registry publish alerts and provenance mismatch"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** long-lived publish tokens exist on developer machines or in CI secrets; tokens are broadly scoped; packages do not require 2FA or provenance; consumers accept new versions automatically.
- **Assets at risk / impact:** integrity of every package the token can publish, downstream users and their CI secrets, organizational reputation.
- **Affected environments:** npm, PyPI, RubyGems, crates.io, NuGet, Maven Central, container registries used as package channels, and internal registries that mirror them.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Publishing | Publish only from CI using OIDC trusted publishing | Prevent | P1 |
| Tokens | Revoke classic long-lived tokens; use granular, package-scoped, expiring tokens where OIDC is not available | Prevent | P1 |
| Accounts | Require phishing-resistant 2FA (security keys or passkeys) for maintainers and for publishing | Prevent | P1 |
| CI | Publish job in a protected environment with required reviewers and tag-only triggers | Prevent | P1 |
| Provenance | Generate and publish provenance attestations (npm `--provenance`, PyPI attestations) | Prevent | P2 |
| Endpoints | Keep no publish credentials in developer dotfiles; secret scanning on workstations and repos | Prevent | P2 |
| Consumers | Minimum release age before adopting new versions; verify provenance | Prevent | P2 |
| Monitoring | Alerts on every publish, token creation and maintainer change | Detect | P1 |
| Response | Runbook to revoke tokens, deprecate or unpublish, and notify users | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every package the organization publishes, its registry, its maintainers and how releases are produced.
- List all publish tokens: registry token pages (npm `npm token list`, PyPI account API tokens), CI secrets that contain registry tokens, and developer machines (secret scanning or EDR queries for `.npmrc` and `.pypirc` with tokens).
- Record 2FA settings per account and per package.

### Phase 2 — Implement

1. **Set up trusted publishing.** Register the repository, workflow file and environment as a trusted publisher in the registry, then publish with an OIDC token and no stored secret:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: release            # protected: required reviewers
    permissions:
      contents: read
      id-token: write               # OIDC for trusted publishing
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with: { persist-credentials: false }
      - uses: actions/setup-python@<full-commit-sha>
        with: { python-version: "3.12" }
      - run: python -m pip install build && python -m build
      - uses: pypa/gh-action-pypi-publish@<full-commit-sha>
```

For npm, configure the package's trusted publisher and run `npm publish --provenance` from the equivalent job.

2. **Revoke classic tokens.** After trusted publishing works, delete classic and automation tokens; where a token is still required, use granular tokens restricted to specific packages, with write-only scope and a short expiry, stored only in the protected environment.
3. **Enforce 2FA.** Require 2FA for all organization members on the registry and set packages to require 2FA for publishing and settings changes; enroll security keys or passkeys for maintainers.
4. **Protect the release path.** Trigger publishing only from protected tags (see [Source control flow control and branch protection bypass](../23-supply-chain-cicd/17-source-control-flow-control-and-branch-protection-bypass.md)), use a deployment environment with required reviewers, and keep the publish job free of third-party actions other than pinned, vetted ones.
5. **Clean developer machines.** Remove stored publish credentials from dotfiles, and detect them with workstation secret scanning.
6. **Consumer side.** Configure a minimum release age in your package manager or proxy where supported (for example pnpm `minimumReleaseAge`), and verify provenance for critical dependencies (`npm audit signatures`).

### Phase 3 — Roll out

- **Pilot:** move the most downloaded packages to trusted publishing first.
- **Broad:** migrate all packages; revoke classic tokens in batches and watch for failing pipelines.
- **Enforce:** organization policy that new packages must use trusted publishing and require 2FA.
- **Compatibility risks:** registries or ecosystems without trusted publishing; release tooling that expects a token. **Rollback:** issue a short-lived granular token stored in the protected environment, with an expiry date and a ticket to remove it.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Package and token inventory | Open-source program office / AppSec | S |
| Trusted publishing migration | Package maintainers | M |
| Token revocation and 2FA enforcement | Registry organization owners | S |
| Protected release environments | Platform engineering | S |
| Workstation credential cleanup | IT / endpoint security | M |
| Publish monitoring and runbook | Security operations | S |

## 7. Verification and testing

- **No tokens:** registry token lists show no classic or automation tokens for organization accounts; CI secret scan finds no registry tokens outside protected environments.
- **Trusted publishing:** a release from a non-allowed workflow or branch is rejected by the registry; a release from the configured workflow succeeds without any stored secret.
- **Provenance:** published versions show a provenance attestation linked to the expected repository and workflow (`npm audit signatures`, PyPI attestation view).
- **2FA:** registry organization settings show 2FA required for all members and packages.
- **Stand-in:** in a local registry (for example Verdaccio) confirm that publishing without valid credentials fails and that publish events are logged.

## 8. Detection and monitoring

**Log sources:** registry organization audit logs and publish notifications, CI audit logs, secret scanning alerts, EDR on developer machines.

**Key signals:**
- Publishes that did not come from the release workflow or lack provenance.
- New tokens created, maintainers added, or 2FA settings changed.
- Publishes outside release windows or many packages published by one identity in a short time.

```spl
index=registry sourcetype=npm:audit action="package.publish"
| eval has_provenance=if(isnotnull(provenance_repo),1,0)
| stats count dc(package) AS packages values(package) AS names max(has_provenance) AS prov BY actor
| where prov=0 OR packages > 3
```

**Expected false positives:** coordinated releases of a monorepo, maintainers publishing from legacy pipelines during migration.

## 9. Incident response playbook

1. **Triage:** confirm which versions were published by the compromised identity and when; compare contents with the source repository.
2. **Contain:** revoke all tokens for affected accounts, reset maintainer credentials and 2FA, and deprecate or unpublish malicious versions following registry policy.
3. **Eradicate:** remove the infection source (malicious dependency, compromised workstation or CI job) and rotate every secret it could reach.
4. **Recover:** publish clean versions from trusted publishing with provenance, and notify users through advisories with affected version ranges.
5. **Lessons learned:** finish trusted publishing migration and add publish monitoring to on-call alerting.

## 10. Implementation checklist

- [ ] Inventory of published packages, maintainers and tokens
- [ ] Trusted publishing configured for every package that supports it
- [ ] Classic long-lived tokens revoked
- [ ] Remaining tokens granular, package-scoped and expiring
- [ ] Phishing-resistant 2FA required for maintainers and publishing
- [ ] Publishing only from protected tags and environments
- [ ] Provenance attestations published with releases
- [ ] No publish credentials in developer dotfiles
- [ ] Alerts on publishes, token creation and maintainer changes
- [ ] Revoke-deprecate-notify runbook tested

## 11. References

- PyPI documentation — Trusted publishers
- npm Docs — Trusted publishing and generating provenance statements
- npm Docs — About access tokens (granular access tokens)
- OpenSSF — Trusted Publishers for All Package Repositories
- GitHub Docs — Using environments for deployment (required reviewers)
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-6 Insufficient Credential Hygiene
- CISA alert, September 2025 — Widespread supply chain compromise impacting the npm ecosystem
