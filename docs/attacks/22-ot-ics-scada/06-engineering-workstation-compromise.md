# Engineering workstation compromise

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [PLC logic and firmware manipulation](../22-ot-ics-scada/02-plc-logic-and-firmware-manipulation.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [Safety instrumented system attacks](../22-ot-ics-scada/05-safety-instrumented-system-attacks.md), [Baiting (USB drop)](../12-social-engineering/07-baiting-usb-drop.md), [Living-off-the-land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md)
> **Standards:** MITRE ATT&CK for ICS T0843 Program Download / T0873 Project File Infection / T0847 Replication Through Removable Media / T0886 Remote Services / IEC 62443-3-3 / NIST SP 800-82 Rev. 3

## 1. Summary

An engineering workstation (EWS) is the Windows machine that holds the vendor programming software, PLC/SIS project files and the network reach needed to download logic to controllers. Compromising it gives an attacker a trusted, legitimate path to change the physical process, which is why it was the pivot point in Stuxnet and TRITON. The control that matters most is treating the EWS as a Tier-0 OT asset: no general IT use, application allowlisting, access only through an MFA jump host, and controller writes gated by physical key switches or change windows.

## 2. How the attack works

The EWS is the single most powerful host in most control networks. It runs the vendor IDE (for example Siemens TIA Portal / STEP 7, Rockwell Studio 5000, Schneider EcoStruxure Control Expert, Triconex TriStation), stores the authoritative project files, and is permitted by firewall rules to speak the controller's programming protocol. Industrial protocols often lack strong authentication, so whatever the EWS sends, the controller generally accepts.

In depth:
- **Entry paths.** Attackers reach the EWS by pivoting from IT through flat or dual-homed networks, through vendor remote-access tools, via infected removable media used to move project files, or through phishing when the EWS also has email and web access.
- **Project file infection.** Malware can modify project files or vendor libraries so that every subsequent legitimate download carries attacker logic — the engineer unknowingly deploys it. Stuxnet replaced a STEP 7 communication library to both inject logic and hide it from the engineer's view.
- **Direct program download.** With the IDE and controller reachable, an attacker can upload logic for reconnaissance and download modified logic or change setpoints and tag values, using the same functions engineers use daily.
- **Safety system tampering.** TRITON (2017) used a compromised SIS engineering workstation to attempt to reprogram Triconex safety controllers; a fault tripped the plant instead.
- **Credential and data theft.** EWS hosts hold controller passwords, network diagrams, and process knowledge that enable later, more targeted attacks.

Why it matters: actions from the EWS look like normal engineering activity, so network monitoring that only flags "unknown hosts" misses them. Root causes are shared or dual-use workstations, local admin for engineers, missing allowlisting, always-on connectivity to controllers, and controllers left in a remote-program mode.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial access via IT pivot, USB or vendor tool"] --> B["Code runs on engineering workstation"]
    B --> C["Persistence and credential theft"]
    C --> D["Project files or vendor libraries modified"]
    D --> E["Logic download to PLC or SIS"]
    E --> F["Unsafe process state or safety trip"]
    J["IDMZ jump host with MFA and recording"] -.blocks.-> A
    M["USB control and media scanning kiosk"] -.blocks.-> A
    W["Application allowlisting in enforce mode"] -.blocks.-> B
    H["Project file hashing vs golden baseline"] -.blocks.-> D
    K["PLC key switch in RUN and change windows"] -.blocks.-> E
    B --> D1["OT EDR alerts in monitor mode"]
    E --> D2["Passive NSM alert on program download"]
```

## 4. Threat model

- **Preconditions:** the attacker can execute code on the EWS (network pivot, removable media, vendor remote access, or a phish on a dual-use machine); the EWS has standing network reach to controllers; controllers accept programming changes without a physical key position or password.
- **Assets at risk / impact:** controller logic and setpoints, SIS integrity, project files (the source of truth for recovery), controller credentials and network topology; physical outcomes range from loss of productivity to equipment damage and loss of safety.
- **Affected environments:** Windows-based EWS and laptops running vendor IDEs in manufacturing, energy, water, oil and gas, and building automation; also shared "engineering servers" and transient laptops brought by integrators.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | EWS in its own IEC 62443 zone, controllers reachable only via defined conduits | Prevent | P1 |
| Access | Interactive access only via IDMZ jump host with MFA and session recording | Prevent/Detect | P1 |
| Host | Dedicated EWS: no email, no internet browsing, no IT domain trust where feasible | Prevent | P1 |
| Host | Application allowlisting (WDAC or AppLocker), audit first then enforce | Prevent | P1 |
| Host | No standing local admin for engineers; separate admin account | Prevent | P1 |
| Media | USB device control plus a media scanning kiosk for file transfer | Prevent | P1 |
| Controller | Physical key switch in RUN, controller passwords, change windows | Prevent | P1 |
| Integrity | Hash baseline of project files and offline golden copies | Detect/Respond | P1 |
| Monitoring | OT EDR in monitor mode, passive OT NSM watching program downloads | Detect | P2 |
| Patching | Vendor-qualified patch cycle for OS and IDE | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every host with vendor programming software installed, including laptops and integrator machines; record IDE versions and which controllers each can reach.
- Check each EWS for email clients, browsers with internet access, domain membership, dual NICs, and remote-access tools (TeamViewer, AnyDesk, VNC).
- Pull firewall rules between the EWS zone and controller zones; flag any rule allowing programming ports from outside the EWS zone.
- Review controller mode: which PLCs/SIS sit in REMOTE or PROGRAM key position, and which have no project password.
- Locate project files: where the authoritative copies live, who can write them, and whether offline backups exist and were tested.

### Phase 2 — Implement

1. **Isolate the EWS.** Place it in a dedicated engineering zone (Purdue Level 2/3). Allow inbound only from the IDMZ jump host; allow outbound programming protocols only to the controllers it manages. Remove second NICs and wireless adapters.
2. **Strip dual use.** Uninstall email and office suites not needed; block internet egress at the zone firewall; disable unused remote-access tools.
3. **Application allowlisting, audit first.** Start AppLocker in audit mode (or a WDAC audit policy) so vendor tools are not broken, then build rules from observed use.

```powershell
# Build an AppLocker baseline from installed software, in audit mode
$rules = Get-AppLockerFileInformation -Directory 'C:\Program Files\', 'C:\Program Files (x86)\' -Recurse -FileType Exe, Dll, Script |
  New-AppLockerPolicy -RuleType Publisher, Hash -User Everyone -Optimize
$rules.RuleCollections | ForEach-Object { $_.EnforcementMode = 'AuditOnly' }
Set-AppLockerPolicy -PolicyObject $rules -Merge
Set-Service -Name AppIDSvc -StartupType Automatic; Start-Service AppIDSvc
# Review Microsoft-Windows-AppLocker/EXE and DLL log (event 8003 = would be blocked)
```

4. **Removable media control.** Block mass storage by default via Group Policy (Computer Configuration > Administrative Templates > System > Removable Storage Access > "All Removable Storage classes: Deny all access"). Transfer project files through a scanning kiosk and an approved, encrypted, registered USB device.
5. **Remove standing admin.** Engineers use a standard account; elevation through a separate admin account or PAM checkout. Vendor IDE license services that require admin should be documented as exceptions.
6. **Protect the controllers.** Leave key switches in RUN, set controller/project passwords supported by the vendor, and enable any vendor "write protection" or "access level" features. Define change windows when a key may be moved.
7. **Baseline project files.** Hash all project files and vendor libraries; store hashes and golden copies offline.

```powershell
# Record SHA-256 baseline of project files and vendor libraries
$paths = 'D:\Projects', 'C:\Program Files (x86)\VendorIDE\Libraries'   # placeholders
Get-ChildItem -Path $paths -Recurse -File |
  Get-FileHash -Algorithm SHA256 |
  Select-Object Hash, Path |
  Export-Csv -NoTypeInformation -Path "E:\baseline\ews-$(Get-Date -f yyyyMMdd).csv"
# E:\ is removable media that is then stored offline and write-protected
```

8. **Monitoring.** Deploy an OT-qualified EDR agent in monitor-only mode (vendor-approved for the IDE), forward Windows Security, Sysmon and AppLocker logs to the OT log collector, and point passive OT NSM at the EWS–controller conduit.
9. **Patch on a vendor-qualified cycle.** Test OS and IDE updates on a staging EWS against a lab controller before production.

### Phase 3 — Roll out

- **Pilot:** one EWS and one non-critical process area. Run allowlisting in audit for at least one full maintenance cycle so rare tools (firmware updaters, license managers, diagnostics) are captured.
- **Broad:** apply the zone firewall rules and USB policy across all EWS; migrate engineers to jump-host access with recorded sessions.
- **Enforce:** switch allowlisting to enforce, EDR stays in monitor mode unless the vendor qualifies prevention. Never roll out during a startup, shutdown or turnaround.
- **Compatibility risks:** blocked vendor DLLs or license services can stop the IDE when it is needed in an upset; EDR scanning can slow online edits. **Rollback:** keep an approved audit-mode policy ready to re-apply, a break-glass local procedure documented with operations, and a spare pre-hardened EWS image.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| EWS inventory and reachability map | OT engineering / OT security | M |
| Zone and conduit firewall rules | OT network team | M |
| Allowlisting audit and enforcement | OT security with controls engineers | L |
| USB policy and scanning kiosk | OT security / site IT | M |
| Controller key switch and password policy | Controls engineering / operations | S |
| Project file baseline and golden backups | Controls engineering | S |
| OT EDR and log forwarding | SOC / OT security | M |

## 7. Verification and testing

- **Isolation:** from an IT subnet, confirm (authorized, in scope) that no TCP connection reaches the EWS except via the jump host; review firewall hit counts on the EWS conduit.
- **Allowlisting:** check effective policy and enforcement mode; launching an unsigned test binary from a user-writable folder is blocked and logged.

```powershell
Get-AppLockerPolicy -Effective | Select-Object -ExpandProperty RuleCollections |
  Select-Object RuleCollectionType, EnforcementMode
Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 20 |
  Where-Object Id -in 8003, 8004 | Format-Table TimeCreated, Id, Message -Wrap
```

- **USB:** insert an unregistered mass-storage device; access is denied and event 6416 is logged if "Audit PNP Activity" is enabled.
- **Controllers:** walk-down confirms key switches are in RUN; an attempted download outside a change window is rejected by the controller.
- **Integrity:** re-run the hash script and diff against the offline baseline; differences must map to approved change tickets.

## 8. Detection and monitoring

**Log sources:** Windows Security (4624, 4688), Sysmon (1 process create, 11 file create), AppLocker logs, OT EDR, passive OT NSM (program upload/download, mode changes, firmware updates), jump-host session logs, change management tickets.

**Key signals:**
- Program download, online edit, controller mode change or firmware update seen on the network outside an approved change window, or from a host that is not a registered EWS.
- New executables or DLLs written into vendor IDE directories or project folders by processes other than the IDE or installer.
- Interactive logons to the EWS that did not originate from the jump host.

```yaml
title: Unexpected writer to OT vendor IDE library folder
status: experimental
logsource:
  product: windows
  category: file_event
detection:
  selection:
    TargetFilename|contains:
      - '\VendorIDE\Libraries\'   # placeholder path, set per vendor
    TargetFilename|endswith:
      - '.dll'
  filter_installer:
    Image|endswith:
      - '\msiexec.exe'
      - '\VendorIDE\bin\setup.exe'   # placeholder
  condition: selection and not filter_installer
level: high
```

**Expected false positives:** vendor patch installs, legitimate engineering changes made outside formal windows during upsets, and commissioning activity by integrators.

## 9. Incident response playbook

1. **Triage:** confirm the alert against change records; identify which controllers the EWS reached and whether any download or mode change occurred. Involve operations and process safety from the first call.
2. **Contain:** disconnect the EWS from the controller network at the zone switch (not by powering it off, to preserve memory); disable the account and jump-host access used; move controllers to RUN with keys removed.
3. **Scope:** compare running controller logic against offline golden project files using the vendor compare tool from a clean, known-good EWS; check other EWS and the historian for the same indicators.
4. **Eradicate:** reimage the EWS from a trusted build; reinstall the IDE from verified vendor media; rotate controller and project passwords.
5. **Recover:** restore verified logic only with operations sign-off and under safety procedures; increase monitoring of the affected area.
6. **Lessons learned:** close the entry path (USB, vendor tool, IT pivot), update allowlisting rules, and report as required to sector regulators and CISA.

## 10. Implementation checklist

- [ ] All EWS and engineering laptops inventoried with IDE version and reachable controllers
- [ ] EWS in a dedicated zone, inbound only from the IDMZ jump host
- [ ] No email, internet browsing or unmanaged remote-access tools on EWS
- [ ] Jump host enforces MFA and records sessions
- [ ] Allowlisting moved from audit to enforce after a full maintenance cycle
- [ ] Engineers use standard accounts; admin via separate credential or PAM
- [ ] Removable storage denied by default; scanning kiosk in use
- [ ] Controller key switches in RUN and project passwords set
- [ ] Project file hash baseline and offline golden copies, restore tested
- [ ] OT EDR in monitor mode and logs forwarded to the OT collector
- [ ] NSM alert on program download or mode change outside change windows
- [ ] IR playbook includes vendor compare against golden copies

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-3 — System security requirements and security levels
- ISA/IEC 62443-2-1 — Security program requirements for IACS asset owners
- MITRE ATT&CK for ICS — T0843 Program Download, T0873 Project File Infection, T0847 Replication Through Removable Media
- CISA and partner advisories on TRITON/TRISIS and Stuxnet
- Microsoft documentation — App Control for Business (WDAC) and AppLocker
- Vendor security hardening guides for the installed engineering software
