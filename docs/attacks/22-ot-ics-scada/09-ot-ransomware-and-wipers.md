# OT ransomware and wipers

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Ransomware](../11-malware-endpoint/01-ransomware.md), [Wiper](../11-malware-endpoint/15-wiper.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [HMI compromise](../22-ot-ics-scada/03-hmi-compromise.md), [Engineering workstation compromise](../22-ot-ics-scada/06-engineering-workstation-compromise.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md)
> **Standards:** MITRE ATT&CK for ICS T0809 Data Destruction / T0828 Loss of Productivity and Revenue / T0827 Loss of Control / T0829 Loss of View / T0881 Service Stop / MITRE ATT&CK T1486 Data Encrypted for Impact / T1485 Data Destruction / T1490 Inhibit System Recovery / IEC 62443 / NIST SP 800-82 Rev. 3

## 1. Summary

Ransomware and wipers that reach OT encrypt or destroy the Windows systems that operators and engineers depend on — HMIs, SCADA servers, historians, engineering workstations — causing loss of view and loss of control even when the controllers themselves keep running. Many operators also shut down production pre-emptively when IT is hit because they cannot trust the boundary or run the business processes that production depends on. The control that matters most is recoverability that does not depend on IT: offline, tested golden images and PLC project backups, combined with an IT/OT boundary strong enough to let OT keep running while IT is isolated.

## 2. How the attack works

Most OT ransomware is commodity enterprise ransomware that crosses into OT through flat networks, shared Active Directory, dual-homed hosts or remote access. Some families go further: EKANS (Snake, 2020) included a list of industrial software processes to stop before encrypting, and destructive wipers have been deployed alongside ICS-specific tooling, such as CaddyWiper with Industroyer2 against Ukrainian power infrastructure in 2022.

In depth:
- **Direct OT impact.** Encrypted HMIs and SCADA servers cause loss of view; operators may lose the ability to change setpoints or respond to alarms, forcing manual operation or shutdown. Encrypted engineering workstations and project files remove the ability to recover controller logic quickly.
- **Indirect OT impact.** IT-only ransomware still stops production when OT depends on IT services — scheduling, billing, quality release, shared AD or DNS. Norsk Hydro (LockerGoga, 2019) moved plants to manual operation; Colonial Pipeline (2021) shut down OT as a precaution although the ransomware was on IT.
- **Wipers.** NotPetya (2017) masqueraded as ransomware but irreversibly destroyed systems, halting global logistics and manufacturing operations. Wipers in OT target the same Windows hosts, plus firmware and backups where reachable.
- **Recovery inhibition.** Actors delete shadow copies, backups and backup catalogues, and target hypervisors hosting virtualized SCADA.
- **Double extortion.** Theft of process and engineering data before encryption adds a leak threat.

Why it matters: the outcome is measured in hours or days of lost production, potential safety exposure during abnormal operation, and regulatory reporting. Root causes are shared IT/OT identity, weak segmentation, online-only backups, and untested OT recovery.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial access in IT via phishing, VPN or exposed service"] --> B["Domain compromise and lateral movement"]
    B --> C["Crossing into OT via shared AD, dual-homed host or remote access"]
    C --> D["Backups and shadow copies deleted"]
    D --> E["HMI, SCADA, historian and EWS encrypted or wiped"]
    E --> F["Loss of view and control, production halted"]
    S["IDMZ with zones and conduits and separate OT identity"] -.blocks.-> C
    K["Pre-authorized IT/OT isolation procedure"] -.blocks.-> C
    O["Offline immutable OT backups and golden images"] -.blocks.-> D
    W["Allowlisting and OT EDR on OT Windows hosts"] -.blocks.-> E
    M["Manual operations plan and tested restore"] -.blocks.-> F
    B --> D1["SIEM alert on mass lateral movement"]
    D --> D2["Alert on shadow copy or backup deletion"]
```

## 4. Threat model

- **Preconditions:** a foothold in IT with a path into OT (shared domain, flat network, dual-homed host, remote access), or OT operational dependence on IT services; OT backups reachable or deletable from the compromised domain; no tested offline recovery.
- **Assets at risk / impact:** HMIs, SCADA and DCS servers, historians, engineering workstations and project files, virtualization hosts, OT backups; production output, safety during abnormal operation, contractual and regulatory obligations.
- **Affected environments:** manufacturing, energy, water, pipelines, healthcare facilities and building automation running Windows-based supervisory systems, often with legacy or unsupported OS versions.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Recovery | Offline/immutable backups of OT servers, golden images and PLC/SIS project files | Respond | P1 |
| Recovery | Documented, tested restore and manual operations procedures | Respond | P1 |
| Architecture | IDMZ and IEC 62443 zones and conduits, no direct IT-to-OT paths | Prevent | P1 |
| Identity | Separate OT domain or local accounts, no IT domain trust into OT | Prevent | P1 |
| Response | Pre-authorized IT/OT isolation decision and procedure | Respond | P1 |
| Business | Map OT dependencies on IT services and build local fallbacks | Prevent | P1 |
| Host | Application allowlisting on HMI/SCADA/EWS; OT EDR in monitor mode | Prevent/Detect | P2 |
| Remote access | MFA on all external and vendor access | Prevent | P1 |
| Detection | Alerts on lateral movement, backup deletion, mass file changes | Detect | P2 |
| Patching | Risk-based, vendor-qualified patching and compensating controls | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every OT Windows host, hypervisor and backup system; record OS version, domain membership and whether it can be reached from IT.
- Map OT dependencies on IT: authentication, DNS, time, file shares, ERP/MES integrations, licensing servers. For each, ask "can production run if this is unavailable for a week?".
- Check where OT backups live, who can delete them, and when a full OT restore was last tested.
- Confirm that current PLC/SIS project files exist offline and match running logic.
- Review the incident plan: who may order IT/OT disconnection, and how fast.

### Phase 2 — Implement

1. **Golden backups, offline.** Back up OT server images, HMI/SCADA configurations and PLC/SIS projects on a schedule and after every change. Keep at least one copy offline or immutable and outside the IT domain (3-2-1 with one offline).

```powershell
# Example: copy current PLC project exports and hashes to removable media for offline storage
$src  = 'D:\OT-Backups\Projects'                # placeholder
$dest = "F:\golden\$(Get-Date -f yyyyMMdd)"    # F:\ is removable, stored offline after copy
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Copy-Item -Path "$src\*" -Destination $dest -Recurse
Get-ChildItem $dest -Recurse -File | Get-FileHash -Algorithm SHA256 |
  Export-Csv "$dest\manifest.csv" -NoTypeInformation
```

2. **Separate OT identity.** Move OT hosts to an OT-only domain or local accounts; remove IT domain trust and IT admin groups from OT; use distinct admin credentials for OT.
3. **Enforce the boundary.** IDMZ for all IT/OT data exchange (replicated historian, patch staging, file transfer); deny SMB, RDP, WinRM and RPC from IT to OT.
4. **Pre-authorize isolation.** Define, with operations leadership, who may disconnect IT from OT and under which triggers; document the switch/firewall action and practice it.
5. **Reduce IT dependency.** Provide local fallbacks: OT DNS and time, local authentication, offline copies of recipes and work instructions.
6. **Harden OT Windows hosts.** Application allowlisting in enforce mode on HMIs and SCADA servers after an audit period, disable SMBv1, restrict PowerShell and admin shares, and deploy vendor-qualified OT EDR in monitor mode.

```powershell
# Hardening checks commonly applied to OT Windows hosts (validate with vendor first)
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
  -Name AutoShareServer -Value 0 -Type DWord   # disable admin shares on servers
vssadmin list shadowstorage                     # confirm VSS configured where used
```

7. **Protect backup infrastructure.** Backup servers in their own OT zone, with separate credentials, MFA on the console, and immutability or retention locks.
8. **Manual operations plan.** Operators train on running or safely shutting down each unit without HMIs; keep printed P&IDs, alarm response and setpoint sheets.

### Phase 3 — Roll out

- **Pilot:** one production line: take golden backups, perform a full restore of an HMI and a SCADA server onto spare hardware, and time it.
- **Broad:** extend backups and identity separation site by site; run a tabletop that includes the IT/OT isolation decision.
- **Enforce:** quarterly restore tests, annual full-site recovery exercise, backups as a gating step in change management.
- **Compatibility risks:** domain separation can break vendor licensing or HMI user management; SMB changes can affect older SCADA products; allowlisting can block vendor updaters. **Rollback:** stage changes per host with vendor guidance, keep pre-change images, and roll back by host rather than site-wide.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| OT backup and golden image program | OT systems / controls engineering | M |
| Restore testing and timing | OT systems with operations | M |
| OT identity separation | IAM / OT systems | L |
| IDMZ and boundary enforcement | OT network team | L |
| Isolation decision procedure | CISO / plant manager / operations | S |
| Manual operations procedures and drills | Operations | M |
| OT host hardening and EDR | OT security | M |

## 7. Verification and testing

- **Restore test:** restore an HMI and SCADA server from the offline copy onto clean hardware in an isolated lab; record recovery time against the target.
- **Logic integrity:** compare restored PLC project files against running controllers using the vendor compare function.
- **Isolation drill:** execute the IT/OT disconnect in a planned window and confirm production continues; measure time to isolate.
- **Boundary:** authorized scans from IT confirm SMB, RDP, WinRM and RPC to OT are blocked.
- **Identity:** no IT domain accounts or groups have rights on OT hosts (review local Administrators membership).
- **Backup protection:** a test account in the IT domain cannot reach or delete OT backups.

## 8. Detection and monitoring

**Log sources:** Windows Security and Sysmon from OT hosts, OT EDR, backup software logs, IT/OT boundary firewall, OT NSM, IT SIEM (ransomware precursors usually appear in IT first).

**Key signals:**
- Shadow copy or backup catalogue deletion, backup job failures or retention changes.
- Service stops of HMI/SCADA or historian services by non-vendor processes.
- New SMB/RDP connections from IT into OT, mass file renames on OT shares, new scheduled tasks or services deployed broadly.

```yaml
title: Shadow copy or backup deletion on OT Windows host
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  selection_wbadmin:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains: 'delete'
  selection_wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all: ['shadowcopy', 'delete']
  condition: 1 of selection_*
fields: [ComputerName, User, CommandLine, ParentImage]
level: critical
```

**Expected false positives:** scheduled backup maintenance that prunes old shadow copies, vendor upgrade scripts that stop services; document these as exceptions by host and account.

## 9. Incident response playbook

1. **Triage:** determine whether ransomware is confined to IT or has reached OT hosts; check HMI/SCADA availability and controller state with operations. Safety first: confirm the process is in a safe state.
2. **Contain:** execute the pre-authorized IT/OT isolation; disconnect affected OT hosts from the network rather than powering them off; disable compromised accounts; stop replication to backups that could be overwritten.
3. **Operate:** move affected units to manual operation or controlled shutdown per procedure; do not restart encrypted HMIs.
4. **Scope:** identify patient zero and the crossing path into OT; verify controllers and SIS logic against golden copies from a clean engineering workstation.
5. **Eradicate:** rebuild OT hosts from golden images on clean or reimaged hardware; rotate all OT credentials; close the crossing path.
6. **Recover:** restore in dependency order (network, identity, historian, SCADA servers, HMIs, EWS); bring units back with operations sign-off; reconnect to IT only after IT is declared clean.
7. **Lessons learned:** update dependency maps and recovery times, report to regulators, CISA and the sector ISAC as required, and fund the gaps found.

## 10. Implementation checklist

- [ ] Inventory of OT Windows hosts, hypervisors and backups with IT reachability
- [ ] OT dependency map on IT services with local fallbacks
- [ ] Offline/immutable golden images and PLC/SIS project backups
- [ ] Quarterly restore tests with measured recovery time
- [ ] OT hosts removed from IT domain trust; separate OT admin credentials
- [ ] IDMZ enforced; SMB, RDP, WinRM, RPC from IT to OT denied
- [ ] Pre-authorized IT/OT isolation procedure, drilled
- [ ] Manual operations procedures and printed references at each unit
- [ ] Allowlisting enforced on HMI/SCADA; OT EDR in monitor mode
- [ ] Backup infrastructure in its own zone with MFA and retention lock
- [ ] Alerts on shadow copy/backup deletion and IT-to-OT SMB/RDP
- [ ] IR playbook covers safe-state verification and logic comparison

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-2 and 62443-3-3 — zones and conduits, system security requirements
- CISA #StopRansomware Guide (joint CISA/partner publication)
- CISA guidance on rising ransomware threats to operational technology assets
- MITRE ATT&CK for ICS — T0809 Data Destruction, T0828 Loss of Productivity and Revenue, T0827 Loss of Control
- MITRE ATT&CK — T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery
- NIST Cybersecurity Framework 2.0 — Recover function
