# Unsafe software update and patching gaps

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Compromised software update mechanism](../23-supply-chain-cicd/05-compromised-software-update-mechanism.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Worm](../11-malware-endpoint/03-worm.md), [UEFI/BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Network device compromise](../10-network/19-network-device-compromise-routers-firewalls.md)
> **Standards:** CWE-494 (Download of Code Without Integrity Check), CWE-1329 (Reliance on Component That is Not Updateable), CWE-1277 (Firmware Not Updateable) / MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1210 (Exploitation of Remote Services), T1195.002 (Compromise Software Supply Chain) / OWASP Top 10 2021 A08 Software and Data Integrity Failures

## 1. Summary

This weakness has two halves: patching gaps, where systems run with security fixes that were available but not applied (or are end-of-life and receive none), and unsafe update mechanisms, where software fetches and installs updates without verifying their authenticity. Either one gives an attacker a reliable path in — the first through known exploits, the second by substituting a malicious update. The controls that matter most are a risk-based patch management program with measured SLAs and full asset coverage, and update channels that verify cryptographic signatures before installing anything.

## 2. How the attack works

**Patching gaps.** Vendors publish fixes and advisories; attackers compare patched and unpatched versions and target systems that lag behind. Edge devices (VPNs, firewalls, file transfer appliances) and internet-facing servers are prime targets because they are exposed and often patched manually and infrequently. Self-propagating malware has repeatedly exploited flaws for which patches had been available for weeks or months — WannaCry in 2017 spread through SMBv1 (MS17-010) on unpatched Windows systems.

Common causes:
- Incomplete asset inventory, so some systems are never in a patch cycle.
- Fear of breaking production, leading to indefinitely deferred patching without compensating controls.
- End-of-life operating systems, appliances and firmware that no longer receive fixes.
- Patches installed but not activated (reboot pending, service not restarted).
- Third-party applications and firmware outside the OS update tooling.

**Unsafe updates.** An updater that downloads over plain HTTP, accepts unsigned packages, does not pin the signing key, or permits downgrades to old vulnerable versions lets an on-path attacker or a compromised mirror deliver arbitrary code that runs with the updater's (often high) privileges. Robust update frameworks such as The Update Framework (TUF) also protect against rollback, freeze (serving stale metadata) and key-compromise scenarios.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fix published for known flaw"] --> B["Attacker scans for unpatched hosts"]
    B --> C["Host still on vulnerable version"]
    C --> D["Exploit and foothold"]
    U["Updater fetches package"] --> V["Package tampered on path or mirror"]
    V --> W["Malicious update installed with high privilege"]
    I["Complete asset inventory"] -.blocks.-> C
    P["Risk-based patch SLAs and automation"] -.blocks.-> C
    E["Replace or isolate end-of-life systems"] -.blocks.-> C
    S["Signature verification with pinned keys"] -.blocks.-> W
    T["HTTPS and anti-rollback metadata"] -.blocks.-> V
    C --> D1["Vulnerability scan and patch compliance alerts"]
```

## 4. Threat model

- **Preconditions:** a reachable system missing an available security fix, or running unsupported software; or an update client that does not verify authenticity and freshness of updates.
- **Assets at risk / impact:** full compromise of servers, endpoints and network devices; ransomware and worm propagation; mass compromise of every client of a tampered update channel.
- **Affected environments:** Windows, Linux and macOS fleets; network and security appliances; hypervisors; OT and IoT devices with firmware; in-house applications with self-update features; mobile and desktop apps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Inventory | Authoritative asset inventory including versions and owners | Detect | P1 |
| Process | Risk-based patch SLAs (KEV and internet-facing first) | Prevent | P1 |
| Automation | Automatic OS and third-party patching with staged rings | Prevent | P1 |
| Lifecycle | End-of-life tracking; replace, isolate or buy extended support | Prevent | P1 |
| Verification | Authenticated vulnerability scanning to confirm patch state | Detect | P1 |
| Update channel | Signed updates verified against pinned keys | Prevent | P1 |
| Update channel | TLS transport, anti-rollback and metadata expiry | Prevent | P2 |
| Compensating | Segmentation, WAF and feature disablement for unpatchable systems | Prevent | P2 |
| Monitoring | Patch compliance dashboards and overdue alerts | Detect | P2 |
| Response | Emergency patch process for critical exploited flaws | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Reconcile the CMDB with discovery sources (EDR, vulnerability scanner, cloud APIs, network scans) to find unmanaged assets.
- Measure current patch latency per asset class and severity; list systems with pending reboots.
- Identify end-of-life software and firmware and the business owner of each.
- Review in-house and vendor update mechanisms: transport, signature verification, key storage, rollback protection.
- Prioritize internet-facing assets and anything with a vulnerability in the CISA KEV catalog.

### Phase 2 — Implement

1. **Define SLAs** by severity and exposure (for example KEV or internet-facing critical in days, others in weeks) and publish them with an exception process.
2. **Windows update rings** with Windows Update for Business / Intune or WSUS: pilot ring, broad ring, critical-servers ring; enforce deadlines so restarts happen.
3. **Linux automatic security updates.**

```bash
# Debian/Ubuntu: /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";

# /etc/apt/apt.conf.d/50unattended-upgrades (excerpt)
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:30";
```

```ini
# RHEL/Fedora: /etc/dnf/automatic.conf (excerpt)
[commands]
upgrade_type = security
apply_updates = yes
```

Enable with `systemctl enable --now dnf-automatic.timer`.

4. **Third-party and firmware patching** through the endpoint management tool's catalog; subscribe to vendor advisories for appliances and schedule firmware updates in maintenance windows.
5. **Immutable infrastructure.** For cloud and container workloads, patch by rebuilding images on a schedule and redeploying, rather than patching in place.
6. **Unsupported systems.** Replace them; if impossible, isolate on a dedicated segment, remove internet access, and apply strict allowlisting.
7. **Secure in-house updaters.** Download over HTTPS, verify a signature against a public key embedded in the client, reject version numbers lower than the installed version, and install only after verification.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

PINNED_KEY = Ed25519PublicKey.from_public_bytes(bytes.fromhex(EMBEDDED_PUBKEY_HEX))

def verify_update(package: bytes, signature: bytes,
                  new_version: tuple, current_version: tuple) -> None:
    if new_version <= current_version:
        raise ValueError("rollback or replay rejected")
    try:
        PINNED_KEY.verify(signature, package)
    except InvalidSignature:
        raise ValueError("update signature invalid") from None
    # only now write package to disk and install
```

8. **Use proven frameworks** where possible: TUF-based clients, OS package managers with GPG-signed repositories (`gpgcheck=1` in yum/dnf repo files), Sigstore signing for artifacts, and platform code signing (Authenticode, Apple notarization).
9. **Protect signing keys** in an HSM or managed KMS with separate approval for release signing.

### Phase 3 — Roll out

- **Pilot:** a ring of IT and volunteer devices plus non-production servers receives patches first; monitor for regressions for a few days.
- **Broad:** expand to production rings with deadlines; patch internet-facing systems first.
- **Enforce:** report SLA compliance per owner; escalate overdue items; require exceptions with compensating controls and expiry dates.
- **Compatibility risks:** patches can break applications or drivers; automatic reboots can interrupt services. **Rollback:** keep ring structure so a bad update is paused before broad deployment; use snapshots or image rollback for servers; for updater changes, ship signature verification in report-only telemetry first if the existing fleet has inconsistent signing.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Asset inventory reconciliation | IT asset management | M |
| Patch rings and automation | Endpoint and server operations | M |
| Appliance and firmware patching | Network and infrastructure team | M |
| End-of-life remediation | Service owners | L |
| Secure updater design | Product engineering | M |
| SLA reporting and exceptions | Vulnerability management | S |

## 7. Verification and testing

- **Authenticated scans** confirm installed versions; compare against the patch tool's reported compliance to catch false "installed" states.
- **Pending reboot check:** on Linux `needs-restarting -r` (dnf-utils) or presence of `/var/run/reboot-required`; on Windows, endpoint management compliance reports.
- **Metrics:** percentage of assets within SLA, mean time to patch for KEV entries, count of end-of-life systems.
- **Updater tests:** unit tests feed the updater a package with a wrong signature, a package signed by a different key, and an older version; each must be rejected without installing.
- **Repository config check:** confirm `gpgcheck=1` in all yum/dnf repo files and that apt sources are signed.

```bash
grep -L '^gpgcheck=1' /etc/yum.repos.d/*.repo   # any output is a finding
apt-config dump | grep -i 'AllowInsecureRepositories'  # should be absent or "false"
```

## 8. Detection and monitoring

**Log sources:** vulnerability scanner and endpoint management data, Microsoft Defender Vulnerability Management, package manager logs (`/var/log/apt/history.log`, `/var/log/dnf.log`), updater client telemetry, EDR.

**Key signals:**
- Assets with KEV vulnerabilities past SLA; internet-facing assets missing critical patches.
- Assets that have stopped reporting to the patch tool.
- Updater signature verification failures (possible tampering or misconfiguration).
- Unexpected processes spawned by updater services.

```kql
// Defender XDR: devices missing patches for critical CVEs, grouped by device
DeviceTvmSoftwareVulnerabilities
| where VulnerabilitySeverityLevel == "Critical"
| summarize MissingCves = dcount(CveId),
            Software = make_set(SoftwareName, 10) by DeviceName, OSPlatform
| where MissingCves > 0
| order by MissingCves desc
```

**Expected false positives:** backported fixes not recognized by version-based scanners, approved exceptions, and newly built hosts before their first patch cycle.

## 9. Incident response playbook

1. **Triage:** for a newly exploited flaw, identify affected assets from inventory and scan data; prioritize exposed ones.
2. **Contain:** apply vendor mitigations, restrict access, or take exposed vulnerable systems offline until patched.
3. **Investigate:** hunt for exploitation indicators from the advisory across the exposure window; for suspected update tampering, compare installed package hashes against the vendor's signed metadata.
4. **Eradicate:** patch or rebuild; for compromised update channels, revoke and rotate signing keys and publish a clean signed update.
5. **Recover:** restore from known-good images where compromise is confirmed; validate patch state with a fresh scan.
6. **Lessons learned:** review why the system was unpatched (inventory gap, exception, failure) and adjust SLAs, automation or architecture.

## 10. Implementation checklist

- [ ] Asset inventory reconciled across CMDB, EDR, scanner and cloud APIs
- [ ] Patch SLAs defined by severity, exposure and KEV status
- [ ] Windows update rings with enforced deadlines
- [ ] Linux automatic security updates (unattended-upgrades or dnf-automatic)
- [ ] Third-party applications and firmware in a patch process
- [ ] End-of-life systems replaced or isolated with compensating controls
- [ ] Authenticated scanning verifies patch and reboot state
- [ ] Package repositories enforce signature checks
- [ ] In-house updaters verify signatures against pinned keys and reject rollback
- [ ] Signing keys stored in HSM or KMS
- [ ] Patch compliance dashboard with overdue alerts
- [ ] Emergency patch playbook tested

## 11. References

- NIST SP 800-40 Rev. 4 Guide to Enterprise Patch Management Planning
- CISA Known Exploited Vulnerabilities Catalog and BOD 22-01
- CIS Critical Security Controls v8 — Control 7 Continuous Vulnerability Management
- The Update Framework (TUF) specification
- Sigstore documentation
- OWASP Top 10 2021 — A08 Software and Data Integrity Failures
- NIST SP 800-193 Platform Firmware Resiliency Guidelines
- Microsoft Windows Update for Business documentation
- Debian unattended-upgrades and Red Hat dnf-automatic documentation
