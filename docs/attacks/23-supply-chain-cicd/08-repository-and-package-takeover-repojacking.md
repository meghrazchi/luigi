# Repository and package takeover (repojacking)

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md)
> **Standards:** CWE-494 / CWE-829 / MITRE ATT&CK T1195.001, T1195.002

## 1. Summary

Repository and package takeover is when an attacker gains control of a name that other software already trusts: a GitHub `owner/repo` path left behind after a rename, an abandoned package, or a maintainer account recovered through an expired email domain or phished credentials. Every consumer that resolves that name then fetches attacker content without changing anything on their side. The control that matters most for consumers is pinning to immutable identifiers (commit SHAs, lockfile integrity hashes, checksum databases) so a changed owner cannot change the code you receive; for publishers, it is protecting maintainer accounts (phishing-resistant MFA, trusted publishing) and never abandoning a namespace.

## 2. How the attack works

Package managers and CI systems refer to code by name. The name is only as trustworthy as whoever controls it today.

In depth:
- **Repojacking after renames.** When a GitHub user or organization is renamed, GitHub redirects old repository URLs to the new location. If someone registers the old name and creates a repository with the same name, the redirect stops and the old URL serves their content. Go modules, scripts that `git clone` by URL, GitHub Actions `uses: owner/action@ref`, Terraform modules and install scripts are all affected. GitHub mitigates this with "popular repository namespace retirement": a name is retired if repositories under it met a popularity threshold (on the order of 100 clones in the week before the rename), but less popular repositories that are still referenced remain exposed.
- **Maintainer account takeover.** Attackers phish maintainer credentials or MFA codes, or re-register a maintainer's expired email domain and use password reset. In September 2025 widely used npm packages were compromised after a maintainer was phished, and a self-propagating worm ("Shai-Hulud") then used stolen tokens to republish further packages.
- **Abandoned or transferred packages.** Ownership is handed to a volunteer who later ships malicious code (the 2018 `event-stream` incident), or a deleted package name is re-registered.
- **Deleted accounts and namespaces.** Registries differ on whether deleted names can be reclaimed; where they can, consumers pinned only by name receive the new owner's releases.

Unlike typosquatting, the victim typed the right name. That makes takeovers hard to spot in review, because no dependency declaration changes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Owner renames, abandons or loses control of a name"] --> B["Attacker claims old namespace or recovers account"]
    B --> C["Attacker publishes new code under trusted name"]
    C --> D["Consumers resolve by name or mutable tag"]
    D --> E["Malicious code runs in builds or production"]
    O1["Keep or retire old names, phishing-resistant MFA"] -.blocks.-> B
    O2["Registry domain-expiry checks and trusted publishing"] -.blocks.-> B
    C1["Pin actions to full commit SHA"] -.blocks.-> D
    C2["Lockfile integrity and checksum DB"] -.blocks.-> D
    C3["Internal proxy with quarantine for new versions"] -.blocks.-> E
    D --> D1["Alert on redirect or owner change for dependency"]
    C --> D2["Alert on unexpected new maintainer or release"]
```

## 4. Threat model

- **Preconditions (consumer):** dependencies or actions referenced by name and mutable ref; no lockfile integrity checking; builds fetch directly from public sources. **Preconditions (publisher):** an organization or user rename without keeping the old name, maintainer accounts with password or SMS MFA, recovery email on a domain that can expire.
- **Assets at risk / impact:** CI secrets and cloud credentials in build environments, production workloads, developer machines, and all downstream users of anything you publish.
- **Affected environments:** GitHub/GitLab-hosted code, GitHub Actions, Go modules, npm, PyPI, RubyGems, crates.io, Terraform registry modules, Homebrew taps, and `curl | sh` install scripts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Consumer | Pin GitHub Actions and reusable workflows to full commit SHA | Prevent | P1 |
| Consumer | Lockfiles with integrity hashes; Go `go.sum` with checksum database | Prevent | P1 |
| Consumer | Internal package proxy with cooldown/quarantine for new versions | Prevent | P2 |
| Consumer | Detect renamed or redirected dependency sources | Detect | P2 |
| Publisher | Do not release old org/user names after rename; hold placeholder | Prevent | P1 |
| Publisher | Phishing-resistant MFA (security keys/passkeys) for maintainers | Prevent | P1 |
| Publisher | Trusted publishing (OIDC) instead of long-lived registry tokens | Prevent | P1 |
| Publisher | Maintainer email on an organization domain with auto-renew | Prevent | P2 |
| Monitoring | Alerts on maintainer, owner or release changes for critical dependencies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Extract every external source reference: `uses:` lines in `.github/workflows/*.yml`, Go `module` and `require` paths, `git+https` dependencies in `package.json`/`requirements.txt`, Terraform `source =` URLs, and install scripts.
- For each GitHub reference, check whether it redirects (the repository was renamed or transferred). A redirect means the old name may be claimable.

```bash
# Read-only: flag GitHub dependencies whose canonical name differs (renamed/transferred)
while read -r ref; do
  canonical=$(gh api "repos/${ref}" --jq .full_name 2>/dev/null || echo "MISSING")
  lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
  [ "$(lc "$canonical")" != "$(lc "$ref")" ] && echo "CHECK ${ref} -> ${canonical}"
done < github-deps.txt
```

- For your own organization, list past org and user renames and whether the old names are still held.
- List maintainers of packages you publish, their MFA type, and the domains of their registry account emails.

### Phase 2 — Implement

1. **Pin actions by SHA.** Replace tag references with full 40-character commit SHAs and keep the tag as a comment so update bots can manage them. GitHub also offers an organization or repository policy requiring actions to be pinned to a full-length commit SHA.

```yaml
steps:
  - uses: actions/checkout@<full-40-char-commit-sha> # v4.2.2
  - uses: example-org/deploy-action@<full-40-char-commit-sha> # v1.3.0
```

2. **Update references to canonical names.** Point every redirected dependency at its new canonical location, so a squatter on the old name cannot capture you.
3. **Enforce lockfile integrity.** Use `npm ci` (fails if `package-lock.json` and `package.json` disagree), `pip install --require-hashes -r requirements.txt`, and keep Go's default checksum verification.

```bash
npm ci --ignore-scripts
pip install --require-hashes --no-deps -r requirements.lock
# Go: keep GOSUMDB at its default; do not add public modules to GONOSUMDB/GOFLAGS=-insecure
go mod verify
```

4. **Route through an internal proxy** (Artifactory, Nexus, a Go module proxy) with a minimum-age policy so brand-new releases of critical packages wait for review.
5. **Protect your namespaces.** After any GitHub org or user rename, immediately recreate the old name as a placeholder organization owned by your team. Never delete packages that others depend on; deprecate them instead.
6. **Harden maintainer accounts.** Require security-key or passkey MFA for registry and code-host accounts, use trusted publishing (PyPI, npm and others support OIDC from CI), and remove classic long-lived publish tokens.
7. **Keep recovery emails safe.** Use an organizational domain with auto-renew and registry lock; see the expired domain reuse plan.

### Phase 3 — Roll out

- **Pilot:** SHA-pin actions and enable lockfile enforcement on a few critical repositories; run the redirect scan weekly.
- **Broad:** use Renovate or Dependabot to convert and maintain SHA pins across all repositories; turn on the SHA-pinning policy at organization level.
- **Enforce:** fail CI on unpinned actions and on missing lockfiles; make phishing-resistant MFA mandatory for all publishers.
- **Compatibility risks:** SHA pins require bot-driven updates or they go stale; hash-pinned Python requirements need regeneration for each platform. **Rollback:** pins are per-line and can be reverted per repository without disabling the policy globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| External reference inventory and redirect scan | AppSec | M |
| SHA pinning and bot configuration | DevOps | M |
| Lockfile and hash enforcement in CI | Development teams | M |
| Namespace placeholders and rename procedure | Source control admins | S |
| Maintainer MFA and trusted publishing | Open source program office / release engineering | S |

## 7. Verification and testing

- CI check fails a test branch that adds `uses: some-org/some-action@v1` (tag instead of SHA).
- `npm ci` fails when the lockfile integrity value is altered in a test branch; `pip install --require-hashes` fails on a hash mismatch.
- The redirect scan returns no `CHECK` lines for production repositories.
- Confirm in the code host that every former organization name is held by your enterprise.
- Registry account review shows all maintainers on phishing-resistant MFA and no classic publish tokens.

## 8. Detection and monitoring

**Log sources:** code-host audit logs (GitHub organization and enterprise audit log), package registry security notifications, internal proxy logs, dependency-update bot pull requests, OpenSSF Scorecard and similar dependency health feeds.

**Key signals:**
- A dependency's canonical repository changes or its owner account is newly created.
- New maintainers added to a critical upstream package, or a release published without the usual provenance attestation.
- Your own organization renamed, or a member's account renamed, in audit logs.
- Install-time scripts added in a minor or patch release.

```spl
index=github_audit action IN ("org.rename","user.rename","repo.transfer","repo.rename","repo.destroy")
| table _time actor action org repo old_name new_name
```

`index=github_audit` and field names are placeholders; map them to your GitHub audit log streaming schema.

**Expected false positives:** planned reorganizations and repository transfers; upstream projects that legitimately move to a foundation organization.

## 9. Incident response playbook

1. **Triage:** confirm the takeover (owner change, unexpected release, redirect broken) and identify the affected versions or commits.
2. **Contain:** pin to the last known-good SHA or version, block the bad versions in the internal proxy, and halt pipelines that consumed them.
3. **Scope:** list builds and deployments that fetched the malicious content (proxy and CI logs) and the secrets those jobs could access.
4. **Eradicate:** rotate exposed CI and cloud credentials, rebuild affected artifacts from clean inputs, and remove the dependency or switch to the canonical source.
5. **Recover:** if your own namespace was taken, work with the code host or registry to reclaim it, publish an advisory, and yank malicious releases.
6. **Lessons learned:** add the dependency to monitoring, extend SHA pinning and hash enforcement, and document the rename procedure.

## 10. Implementation checklist

- [ ] External code references inventoried across workflows, modules and scripts
- [ ] Redirect/rename scan running on a schedule
- [ ] GitHub Actions pinned to full commit SHAs; pinning policy enabled
- [ ] Lockfiles with integrity hashes enforced in CI
- [ ] Go checksum database verification left enabled
- [ ] Internal proxy with minimum-age quarantine for new releases
- [ ] Former org and user names held as placeholders
- [ ] Maintainers on phishing-resistant MFA
- [ ] Trusted publishing used; classic publish tokens revoked
- [ ] Maintainer recovery emails on auto-renewed organizational domains
- [ ] Audit-log alerts for renames and transfers
- [ ] Takeover response runbook documented

## 11. References

- GitHub Docs — Renaming a user or organization and repository redirects
- GitHub Docs — Security hardening for GitHub Actions (pinning actions to a full-length commit SHA)
- GitHub Blog — popular repository namespace retirement
- Go Modules Reference — checksum database and `go.sum`
- npm Docs — `npm ci`, trusted publishing and provenance
- PyPI Docs — Trusted Publishers and account security
- OpenSSF Scorecard (Pinned-Dependencies check) and OpenSSF Principles for Package Repository Security
- MITRE ATT&CK T1195.001 and T1195.002
