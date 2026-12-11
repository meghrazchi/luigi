# Malicious IDE extensions and plugins

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Malicious browser extensions](../24-browser-client-side/02-malicious-browser-extensions.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md)
> **Standards:** CWE-506 / CWE-829 / MITRE ATT&CK T1176.002, T1195.001

## 1. Summary

IDE extensions and plugins (VS Code and its forks, JetBrains IDEs, Eclipse, Visual Studio) run with the full privileges of the developer who installs them, on the machine that holds source code, cloud credentials, SSH keys and package-publishing tokens. A malicious or hijacked extension is therefore a direct route into both the developer workstation and everything it can push to. Marketplaces do limited vetting, and extensions auto-update silently. The control that matters most is an enforced extension allowlist (for VS Code, the `extensions.allowed` setting delivered as a managed policy), backed by an approved internal source of extensions and EDR visibility of what the extension host spawns.

## 2. How the attack works

Modern editors are platforms: an extension is ordinary code (JavaScript/TypeScript in VS Code, Java/Kotlin in JetBrains) that runs in-process or in an extension host with no sandbox. It can read the workspace, the file system, environment variables and stored tokens, spawn processes and open network connections.

In depth:
- **Impersonation and typosquatting.** Attackers publish extensions whose name, icon and description copy a popular one. Researchers have shown that marketplace "verified" badges and install counts can be gamed, and that users rarely check the publisher ID.
- **Hijacked publisher.** A legitimate extension's publisher account or publishing token is stolen, and a malicious update is pushed to an existing install base. Because extensions auto-update by default, the payload reaches every user within hours.
- **Alternative marketplaces.** Forks of VS Code (VSCodium, Cursor, Windsurf and others) commonly use Open VSX, an Eclipse Foundation registry. Namespaces there are first-come unless verified, so a popular Microsoft-marketplace name may be claimable on Open VSX. In 2025, self-propagating campaigns (publicly reported as "GlassWorm") abused stolen publishing tokens to push malicious updates across Open VSX extensions.
- **Sideloaded packages.** `.vsix` files or JetBrains plugin ZIPs shared in chat, tutorials or "fix" instructions bypass marketplace scanning entirely.
- **Payload behavior.** Typical payloads harvest `.npmrc`, `.pypirc`, `~/.aws`, `~/.ssh`, Git credential helpers and browser sessions, install a remote-access tool, or plant code into the repository being edited so the compromise flows downstream into builds.

It matters because developers are high-value, often have local admin rights, and are frequently excluded from strict application control. One extension can reach the whole organization's source and release path.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes lookalike or hijacks real extension"] --> B["Developer installs or auto-updates extension"]
    B --> C["Extension host runs attacker code as the user"]
    C --> D["Reads tokens, keys and source"]
    C --> E["Spawns shell or drops remote-access tool"]
    D --> F["Credentials used to publish, push or access cloud"]
    P1["Managed extension allowlist"] -.blocks.-> B
    P2["Internal approved marketplace or mirror"] -.blocks.-> A
    P3["Auto-update pinned to vetted versions"] -.blocks.-> B
    P4["Short-lived credentials and secret managers"] -.blocks.-> F
    P5["EDR rules on extension host child processes"] -.blocks.-> E
    C --> D1["EDR alert on unusual child process"]
    D --> D2["Alert on new extension folder write"]
```

## 4. Threat model

- **Preconditions:** developers can install arbitrary extensions; auto-update is on; no policy restricts publishers or versions; developer machines hold long-lived tokens in plain files or environment variables.
- **Assets at risk / impact:** source code and intellectual property, package registry and cloud tokens, SSH and Git credentials, signed commits, and downstream customers if the attacker pushes code or publishes packages.
- **Affected environments:** VS Code and forks (Microsoft Marketplace and Open VSX), JetBrains IDEs (JetBrains Marketplace and custom plugin repositories), Visual Studio (VSIX), Eclipse, plus browser-based IDEs and remote dev environments (Codespaces, dev containers) where extensions also run.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | VS Code `extensions.allowed` / `AllowedExtensions` policy enforced via MDM or GPO | Prevent | P1 |
| Policy | JetBrains plugin restrictions via JetBrains IDE Services or a custom plugin repository | Prevent | P1 |
| Source | Internal approved marketplace or vetted mirror of extensions | Prevent | P2 |
| Process | Extension review: publisher identity, permissions, source, maintenance | Prevent | P1 |
| Endpoint | Block sideloading of `.vsix` outside the approved process | Prevent | P2 |
| Secrets | Remove long-lived tokens from disk; use SSO, short-lived credentials, OS keychain | Prevent | P1 |
| Endpoint | EDR telemetry and rules on IDE child processes and network | Detect | P1 |
| Inventory | Periodic extension inventory per device | Detect | P2 |
| Response | Fleet-wide extension removal and credential rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory installed extensions per developer device with `code --list-extensions --show-versions` (and the equivalent for Insiders and forks), or by reading the `extensions.json` file in each user's `~/.vscode/extensions` folder via your endpoint management tool.
- For JetBrains, collect the plugins directory contents from each IDE configuration folder.
- Classify each extension: publisher, marketplace (Microsoft or Open VSX), install count, last update, open source or not, whether it was sideloaded.
- Identify which IDE forks are in use; they may not honor the same policies.
- List developer-held long-lived secrets: `.npmrc` tokens, `.pypirc`, cloud access keys, personal access tokens.

### Phase 2 — Implement

1. **Enforce an allowlist.** VS Code supports `extensions.allowed` (exposed to device management as the `AllowedExtensions` policy). When configured, extensions not matching an entry are blocked from install and disabled if already present. Entries may be a publisher ID or a full extension ID, with an optional version constraint.

```json
{
  "extensions.allowed": {
    "microsoft": true,
    "github": true,
    "ms-python.python": true,
    "esbenp.prettier-vscode": true,
    "dbaeumer.vscode-eslint": true,
    "redhat.vscode-yaml": "stable"
  }
}
```

2. **Deliver it as policy, not user settings.** On Windows use the VS Code ADMX template; on macOS a configuration profile; on Linux the policy JSON file. User-level settings can be changed by the user and are not a control.
3. **Control updates.** Set `extensions.autoUpdate` to update only allowlisted or vetted versions, or pin versions in the allowlist for high-risk extensions, so a hijacked publisher cannot push instantly.
4. **JetBrains.** Use JetBrains IDE Services (or a custom plugin repository configured in the IDE) to restrict which plugins and versions may be installed, and disable the public marketplace where feasible.
5. **Review new requests.** Require a short ticket: publisher, purpose, repository link, requested permissions or activation events, and a reviewer sign-off. Prefer extensions from verified publishers with public source.
6. **Reduce what a malicious extension can steal.** Move registry tokens and cloud credentials to short-lived, SSO-issued credentials and OS credential stores.

```bash
# Example: audit a device for long-lived tokens in common dotfiles (read-only)
for f in ~/.npmrc ~/.pypirc ~/.docker/config.json ~/.aws/credentials; do
  [ -f "$f" ] && grep -Eq '(_authToken|password|aws_secret_access_key|"auth")' "$f" \
    && echo "Long-lived credential found in $f"
done
```

7. **Detection content.** Deploy EDR rules (Section 8) for shells, downloaders and remote-access tools spawned by the IDE, and for writes to extension folders outside of approved install events.

### Phase 3 — Roll out

- **Pilot:** apply the allowlist to one engineering team in audit mode (inventory only), compile the real extension set, then enforce for that team.
- **Broad:** expand by department; publish the allowlist and the request process in the developer portal.
- **Enforce:** enable the policy fleet-wide, including remote dev environments and dev container images.
- **Compatibility risks:** blocked extensions disable language support or debuggers; forks may ignore the VS Code policy. **Rollback:** the policy is a single key; widen it to a publisher entry temporarily rather than removing it.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Extension inventory and classification | Endpoint engineering | M |
| Allowlist policy design and approval workflow | AppSec / developer experience | M |
| MDM/GPO delivery of IDE policies | Endpoint engineering | S |
| Secret migration off developer disks | Platform / IAM | L |
| EDR detections for IDE behavior | Detection engineering | S |

## 7. Verification and testing

- On a managed test device, attempt to install a non-allowlisted extension from the marketplace and from a `.vsix` file; both must be refused, and the Extensions view should show it as not allowed.
- Confirm the policy source is managed: the setting appears as controlled by the organization and cannot be edited in user settings.
- Re-run the inventory and assert no device reports extensions outside the allowlist.

```bash
# CI-style check against an exported inventory (one "id@version" per line)
code --list-extensions --show-versions > installed.txt
grep -v -F -f approved-extensions.txt installed.txt && \
  { echo "Unapproved extensions present"; exit 1; } || echo "OK"
```

- Run a benign test extension (internally built) that spawns a harmless child process, and confirm the EDR alert fires.

## 8. Detection and monitoring

**Log sources:** EDR process, file and network telemetry; MDM inventory; proxy/DNS logs; registry and code host audit logs (for misuse of stolen tokens).

**Key signals:**
- Shells, script interpreters, `curl`/`wget` or remote-access tools whose parent is the IDE or its extension host.
- New folders under the user extensions directory outside an approved install window.
- First-seen outbound domains contacted by the IDE process.
- Developer tokens used from unusual IPs shortly after a new extension install.

```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("Code.exe", "Code - Insiders.exe", "Cursor.exe")
| where InitiatingProcessCommandLine has_any ("extensionHost", "utility-sub-type=node")
| where FileName in~ ("powershell.exe", "cmd.exe", "curl.exe", "certutil.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
```

**Expected false positives:** language servers, linters, test runners and task runners legitimately spawn processes; tune by allowlisting known extension command lines rather than whole parents. The integrated terminal is a separate process tree and should be excluded.

## 9. Incident response playbook

1. **Triage:** identify the extension ID and versions involved; query the inventory for every device with it installed; check the publisher's marketplace page and advisories.
2. **Contain:** add a deny (remove from allowlist) via policy so the extension is disabled fleet-wide; isolate devices that show payload behavior.
3. **Scope:** review EDR timelines on affected devices for files read, processes spawned and connections made; review code host, registry and cloud audit logs for activity with developer credentials.
4. **Eradicate:** remove the extension folders, any dropped persistence, and rotate every credential reachable from affected devices (PATs, SSH keys, registry tokens, cloud keys).
5. **Recover:** check repositories for unexpected commits or workflow changes from affected users and review packages published during the window.
6. **Lessons learned:** tighten allowlist entries to version-pinned for that class of extension and report the extension to the marketplace.

## 10. Implementation checklist

- [ ] Extension inventory collected from all developer devices
- [ ] Allowlist defined by publisher or extension ID with version pins for high-risk items
- [ ] `extensions.allowed` delivered via MDM/GPO policy, not user settings
- [ ] JetBrains plugins restricted via IDE Services or a custom repository
- [ ] IDE forks in use identified and covered or blocked
- [ ] Sideloaded `.vsix` installs blocked outside the approved process
- [ ] Extension request and review workflow published
- [ ] Long-lived tokens removed from developer dotfiles
- [ ] EDR rule on IDE extension-host child processes deployed
- [ ] Alert on unexpected writes to extension folders
- [ ] Fleet-wide removal and credential rotation runbook tested

## 11. References

- Visual Studio Code documentation — Manage extensions in enterprise environments (allowed extensions policy)
- Visual Studio Code documentation — Extension runtime security
- Eclipse Foundation Open VSX Registry publisher and namespace documentation
- JetBrains IDE Services documentation — Plugin management
- MITRE ATT&CK T1176.002 Software Extensions: IDE Extensions
- MITRE ATT&CK T1195.001 Compromise Software Dependencies and Development Tools
- NIST SP 800-218 Secure Software Development Framework (SSDF) — PO.5 secure development environments
- OpenSSF Secure Supply Chain Consumption Framework (S2C2F)
