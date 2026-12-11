# PLC logic and firmware manipulation

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Unauthenticated industrial protocol commands (Modbus, DNP3)](../22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md), [Engineering workstation compromise](../22-ot-ics-scada/06-engineering-workstation-compromise.md), [Safety instrumented system attacks](../22-ot-ics-scada/05-safety-instrumented-system-attacks.md), [UEFI/BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Compromised software update mechanism](../23-supply-chain-cicd/05-compromised-software-update-mechanism.md)
> **Standards:** MITRE ATT&CK for ICS T0843 Program Download / T0889 Modify Program / T0839 Module Firmware / T0858 Change Operating Mode / IEC 62443-3-3 / IEC 62443-4-2 / NIST SP 800-82 Rev. 3

## 1. Summary

Programmable logic controllers execute logic that directly drives pumps, valves, motors and breakers. An attacker who can download modified logic or flash altered firmware can change how the process behaves while the operator screens still look normal, and the change can persist through reboots. The control that matters most is making the controller refuse unplanned changes: physical key switch in RUN (or the vendor's equivalent protection level), with program downloads possible only from a designated engineering workstation over a restricted conduit. Continuous comparison of running logic and firmware against a known-good baseline catches what prevention misses.

## 2. How the attack works

Most PLCs accept program and firmware changes over the network using the vendor's engineering protocol (for example S7comm/S7comm-Plus, EtherNet/IP with CIP, CODESYS, Omron FINS). Historically these paths had weak or no authentication, and many sites leave controllers in a mode that accepts remote changes.

- **Logic modification.** The attacker uploads the current project, inserts extra logic (a hidden routine, altered timer or setpoint, a condition that triggers on a date or process state), and downloads it back. Online edits may not even require stopping the controller.
- **Program download and mode changes.** Full downloads usually force the CPU to STOP or PROGRAM mode, which is visible; attackers who can change modes remotely may stop the controller outright, causing loss of control.
- **Firmware manipulation.** Modified module or CPU firmware gives persistence below the logic layer and can hide logic changes from the engineering software. Communication modules and protocol gateways are also targets.
- **Concealment.** Malicious code may report original logic to the engineering tool or replay normal values to the HMI.

Real-world context: Stuxnet (discovered 2010) altered Siemens S7-300/400 logic and hid the changes from the STEP 7 engineering software. During the 2015 Ukrainian grid attack, operators found serial-to-Ethernet gateway firmware overwritten, which made the devices unusable and slowed recovery. The PIPEDREAM/INCONTROLLER toolkit (2022) targeted Schneider and Omron controllers and CODESYS-based devices. The common root causes: controllers left in remote-program mode, flat networks, no project integrity checking and unsigned or unverified firmware.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches control network or EWS"] --> B["Uploads PLC project"]
    B --> C["Inserts malicious logic"]
    C --> D["Downloads logic or flashes firmware"]
    D --> E["Controller runs altered behaviour"]
    E --> F["Process manipulation persists and is hidden"]
    S["Conduit allows engineering protocol only from EWS"] -.blocks.-> A
    P["CPU access protection and passwords"] -.blocks.-> B
    K["Key switch in RUN mode"] -.blocks.-> D
    SF["Signed firmware and vendor hash check"] -.blocks.-> D
    BC["Baseline logic and firmware compare"] -.blocks.-> F
    D --> D1["NDR alert on download or mode change"]
    E --> D2["Controller change-detection audit value differs"]
```

## 4. Threat model

- **Preconditions:** network reachability to the controller's engineering port; controller in a mode that accepts remote program changes; no or known password on the CPU; access to the vendor engineering software (often via a compromised engineering workstation); firmware updates accepted without signature verification.
- **Assets at risk / impact:** integrity of control logic and setpoints, availability (CPU stop, firmware bricking), equipment and personnel safety, product quality, and long recovery times when no verified backup exists.
- **Affected environments:** PLCs and PACs (Siemens SIMATIC, Rockwell ControlLogix/CompactLogix, Schneider Modicon, Omron, CODESYS-based controllers), RTUs, communication modules, protocol gateways and drives with downloadable configuration.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Device | Physical key switch in RUN, keys held under change control | Prevent | P1 |
| Device | Vendor CPU protection: access levels, passwords, know-how and copy protection | Prevent | P1 |
| Device | Firmware only from vendor, signature/hash verified, signed firmware enforced where supported | Prevent | P1 |
| Network | Engineering protocols allowed only from designated EWS to target controllers | Prevent | P1 |
| Process | Management of change: approved, scheduled, peer-reviewed logic changes | Prevent | P1 |
| Integrity | Automated backup and compare of running logic vs golden baseline | Detect | P1 |
| Integrity | Controller change-detection features (for example Logix audit value) forwarded to SIEM | Detect | P2 |
| Monitoring | Passive NDR alerts on program download, online edit, mode change, firmware update | Detect | P1 |
| Recovery | Offline, verified backups of projects and firmware images | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every controller: vendor, model, CPU and module firmware versions, and current operating mode. Use passive NDR data and walk-downs, not active scans.
- Record key switch positions and which controllers sit in REMOTE or PROGRAM modes permanently.
- Check CPU protection settings in each project (access level, password presence, whether "full access" is open to anyone).
- Identify which hosts actually perform downloads (from passive monitoring) and compare with the approved engineering workstation list.
- Confirm offline backups exist for every controller and that they match what is running.

### Phase 2 — Implement

1. **Lock mode.** Put key switches in RUN, remove and store keys under the shift supervisor or MOC process. For controllers without a physical switch, use the vendor's software protection (for example S7-1500 access levels with a strong password for full access, CODESYS user management) and disable remote mode changes.
2. **Protect the CPU.** Set access protection and passwords for write and full access, enable know-how protection on sensitive blocks, and disable unused services (web server, FTP, SNMP write) on the CPU and communication modules.
3. **Restrict engineering conduits.** Allow S7comm, CIP programming services, CODESYS or vendor ports only from the engineering workstation zone to the target cell; deny from HMIs, historians and IT. Express this in the OT firewall the same way as the function-code policy in [Unauthenticated industrial protocol commands](../22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md).
4. **Control firmware.** Download firmware only from the vendor portal, verify the published hash or signature on an isolated host, record it, and stage through a test controller before production.

```powershell
# Verify a vendor firmware file against the published SHA-256 before staging
$file = "D:\fw-staging\cpu_fw_v3.1.bin"
$expected = "<SHA-256 published by vendor>"
$actual = (Get-FileHash -Algorithm SHA256 -Path $file).Hash
if ($actual -ne $expected.ToUpper()) {
    Write-Error "Firmware hash mismatch: do not install"; exit 1
}
Add-Content D:\fw-staging\approved.log "$(Get-Date -Format o) $file $actual"
```

5. **Baseline and compare logic.** Use the vendor's or a third-party OT asset management tool (for example Rockwell FactoryTalk AssetCentre, Siemens project compare, or the change-detection module of your OT NDR) to back up running logic on a schedule and diff it against the approved version. Where only exports are available, hash them.

```python
# Compare scheduled PLC project exports to the approved golden baseline
import hashlib, json, pathlib, sys

BASELINE = json.loads(pathlib.Path("golden_hashes.json").read_text())

def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

drift = []
for export in pathlib.Path("exports").glob("*.export"):
    expected = BASELINE.get(export.stem)
    actual = sha256(export)
    if expected != actual:
        drift.append({"controller": export.stem, "expected": expected, "actual": actual})

if drift:
    print(json.dumps(drift, indent=2))
    sys.exit(2)  # non-zero exit triggers the alerting job
```

6. **Forward controller change events.** Many controllers keep diagnostic buffers or change counters (for example the Logix controller change-detection audit value, S7 diagnostic buffer download/STOP entries). Collect them via the SCADA or asset tool and send them to the SIEM.
7. **Keep offline backups** of projects, firmware images and configuration on write-protected media, with hashes, for every controller.

### Phase 3 — Roll out

- **Pilot:** one cell. Agree with operations how engineers request key access and how emergency changes work at night.
- **Broad:** apply protection settings during planned outages; enabling passwords or know-how protection usually requires a download, so plan it as a controlled change.
- **Enforce:** MOC required for every download; NDR alert on any unscheduled download is a high-priority ticket.
- **Compatibility risks:** forgotten passwords locking out maintenance, HMI or SCADA drivers that need write access breaking under tighter access levels, firmware updates that change behaviour. **Rollback:** keep a sealed copy of protection passwords, test each firmware version on a bench controller, and keep the previous verified project ready to download.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Controller inventory and mode audit | Control systems engineer | M |
| Key management and MOC procedure | Operations / process safety | S |
| CPU protection settings | Control systems engineer / vendor | M |
| Firmware intake and verification | OT security engineer | S |
| Logic backup-and-compare tooling | OT security / automation team | M |
| NDR detections and SOC runbook | SOC / detection engineering | S |

## 7. Verification and testing

- **Mode:** monthly walk-down confirms every key switch is in RUN and keys are logged; the SCADA mode tag shows RUN for each controller.
- **Protection:** on a bench controller of the same model, confirm that a download without the password is refused and that a mode change from a non-EWS host is blocked by the conduit firewall.
- **Compare:** introduce a harmless change on a bench controller and confirm the backup-and-compare job reports drift and raises an alert.
- **Firmware:** spot-check installed firmware versions against the approved log; confirm signed-firmware enforcement is enabled where the vendor supports it.
- **Restore:** test restoring a controller from offline backup on a bench at least annually.

## 8. Detection and monitoring

**Log sources:** OT NDR alerts (program upload/download, online edit, mode change, firmware update), controller diagnostic buffers and change counters, OT asset-management compare results, EWS Windows logs, OT firewall logs.

**Key signals:**
- Program download or firmware update outside an approved MOC window or from a host other than the designated EWS.
- CPU mode change to STOP or PROGRAM, key switch position change.
- Baseline compare drift, firmware version change, unexplained controller restarts.

```kql
// Placeholder table and fields: replace OT_NDR_Alerts_CL and column names with your connector's schema
OT_NDR_Alerts_CL
| where TimeGenerated > ago(1h)
| where EventType_s in ("Program Download", "Online Edit", "Firmware Update", "Mode Change")
| join kind=leftanti (
    ChangeWindows_CL   // placeholder: approved MOC windows per controller
    | project ControllerIP_s, WindowStart_t, WindowEnd_t
  ) on ControllerIP_s
| summarize Events = count(), Types = make_set(EventType_s) by SourceIP_s, ControllerIP_s
| order by Events desc
```

**Expected false positives:** emergency changes not yet entered in MOC, legitimate commissioning work, vendor service visits, and SCADA drivers that perform uploads for diagnostics.

## 9. Incident response playbook

1. **Triage:** confirm with control engineering whether the change was planned; capture the controller's current logic and firmware version before touching it.
2. **Contain:** block engineering traffic to the affected cell at the conduit, isolate the suspected EWS, and move to manual or safe-state operation if operations judge it necessary.
3. **Scope:** compare logic and firmware for every controller reachable from the same source; check other EWSs and project repositories for tampered files.
4. **Eradicate:** rebuild affected EWSs, re-flash firmware from verified vendor images, rotate CPU passwords.
5. **Recover:** download the verified golden project, validate I/O and interlocks with operations (functional checks), and return to automatic control in stages.
6. **Lessons learned:** add the controller to change-detection if missing, tighten key and password handling, report to vendor PSIRT, sector ISAC and CISA where applicable.

## 10. Implementation checklist

- [ ] Inventory of controllers with firmware versions and operating modes
- [ ] Key switches in RUN, keys under MOC control
- [ ] CPU access protection and passwords set on every controller
- [ ] Unused CPU and module services disabled
- [ ] Engineering protocols allowed only from designated EWS
- [ ] Firmware intake process with hash/signature verification and bench testing
- [ ] Scheduled backup-and-compare of running logic against golden baseline
- [ ] Controller change events forwarded to SIEM
- [ ] NDR alerts on download, online edit, mode change and firmware update
- [ ] Offline verified backups of projects and firmware
- [ ] Annual bench restore test

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-3 (system security requirements) and 62443-4-2 (component security requirements)
- MITRE ATT&CK for ICS — T0843 Program Download, T0889 Modify Program, T0839 Module Firmware, T0858 Change Operating Mode
- CISA — Primary Mitigations to Reduce Cyber Threats to Operational Technology
- CISA alert on PIPEDREAM/INCONTROLLER APT cyber tools targeting ICS/SCADA devices (AA22-103A)
- Vendor security hardening guides (Siemens Industrial Security, Rockwell Automation System Security Design Guidelines, Schneider Electric cybersecurity guides)
- SANS — The Five ICS Cybersecurity Critical Controls
