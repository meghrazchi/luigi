# HMI compromise

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Engineering workstation compromise](../22-ot-ics-scada/06-engineering-workstation-compromise.md), [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [Unauthenticated industrial protocol commands (Modbus, DNP3)](../22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Exposed RDP](../10-network/17-exposed-rdp.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** MITRE ATT&CK for ICS T0823 Graphical User Interface / T0832 Manipulation of View / T0822 External Remote Services / T0812 Default Credentials / IEC 62443-3-3 / NIST SP 800-82 Rev. 3

## 1. Summary

The human-machine interface (HMI) is where operators see and command the process, so whoever controls it can issue legitimate-looking commands or hide what is really happening. HMIs are usually Windows hosts or embedded panels running SCADA software that is rarely patched, often exposed through remote desktop tools, and sometimes reachable from the internet with default passwords. The control that matters most is removing every unmanaged remote path to the HMI and locking the host down as a single-purpose kiosk with application allowlisting. Role-based access in the SCADA application and passive monitoring of HMI-originated commands back this up.

## 2. How the attack works

An HMI holds trusted network paths to controllers and the authority to write to them. Compromising it does not require any industrial protocol knowledge: the attacker simply uses the operator screens.

- **Remote access hijack.** Remote desktop, VNC or commercial remote-support tools installed for convenience let an outsider take over the operator session. In the 2015 Ukrainian grid attack, operators watched their cursors move as attackers opened breakers through the HMI. In 2021 at a Florida water plant (Oldsmar), a remote-access tool was used to change a chemical setpoint, which an operator noticed and reverted.
- **Internet-exposed panel HMIs.** Embedded HMI/PLC combinations with built-in web or remote-programming interfaces and default passwords have been defaced and reconfigured; CISA warned in 2023 about attacks on internet-exposed Unitronics Vision devices at water utilities.
- **Commodity malware and ransomware.** HMIs often run old Windows versions; ransomware or wipers that reach them cause loss of view and force manual operation.
- **Manipulation of view.** Altered screens, tag mappings or alarm thresholds show operators false values so that a real deviation goes unnoticed.
- **Web and thin-client HMIs.** Browser-based SCADA clients add web vulnerabilities (authentication bypass, injection) and are easier to expose accidentally.

The impact is high because the HMI combines the operator's authority with weak endpoint hygiene: shared logins, no MFA, no allowlisting and patch cycles measured in years.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker finds remote path to HMI"] --> B["Logs in or hijacks operator session"]
    B --> C["Runs tools or changes HMI configuration"]
    C --> D["Issues commands or alters displays"]
    D --> E["Process change or loss of view"]
    RA["No direct remote tools, brokered MFA access only"] -.blocks.-> A
    DC["Unique accounts, no default passwords"] -.blocks.-> B
    AL["Application allowlisting and kiosk mode"] -.blocks.-> C
    RB["SCADA role-based access and confirmations"] -.blocks.-> D
    BK["Golden image and offline backups"] -.blocks.-> E
    B --> D1["Logon type 10 or remote tool process alert"]
    C --> D2["AppLocker or WDAC block events"]
    D --> D3["NDR alert on unusual HMI write"]
```

## 4. Threat model

- **Preconditions:** a reachable remote path (RDP, VNC, remote-support tool, web HMI, internet-exposed panel); weak, shared or default credentials; general-purpose Windows host with internet, email or USB use; no allowlisting.
- **Assets at risk / impact:** process control (operator-level writes), operator awareness (manipulated or lost view), alarm integrity, and availability when ransomware forces manual operation.
- **Affected environments:** Windows HMI stations running SCADA/HMI software (for example WinCC, FactoryTalk View, AVEVA InTouch, iFIX, Ignition clients), embedded panel HMIs, web-based HMI servers and thin clients.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Access | Remove direct remote tools; remote access only via brokered, MFA, recorded jump host | Prevent | P1 |
| Exposure | No HMI or panel reachable from internet; external exposure monitoring | Prevent | P1 |
| Identity | Unique named accounts, default passwords changed, SCADA roles (view/operate/engineer) | Prevent | P1 |
| Host | Application allowlisting (WDAC or AppLocker) and kiosk/shell lockdown | Prevent | P1 |
| Host | No email, browsing or internet egress; removable media controlled via scanning kiosk | Prevent | P1 |
| Host | Vendor-qualified patches and OT-approved endpoint protection | Prevent | P2 |
| Application | Confirmation dialogs and range limits on critical operator writes | Prevent | P2 |
| Monitoring | Windows logon and allowlisting events, NDR baseline of HMI writes | Detect | P1 |
| Recovery | Golden images, offline project backups, manual operation procedures | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every HMI and panel, OS version, SCADA software version and vendor support status.
- Inventory remote paths: installed remote-support software, RDP/VNC enabled, web HMI ports, firewall rules and any internet exposure.
- Review accounts: shared operator logins, default panel passwords, local administrators, SCADA role assignments.
- Check whether HMIs can browse the internet, receive email or mount USB storage.
- Use passive monitoring to record which controllers and function codes each HMI writes to.

### Phase 2 — Implement

1. **Remove unmanaged remote access.** Uninstall remote-support tools from HMIs; disable RDP where not needed. Route required remote access through the brokered path in [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md).
2. **Close internet exposure** for every panel HMI and web HMI; change default passwords and disable unused built-in services on panels per CISA guidance.
3. **Accounts and roles.** Use named accounts (domain accounts from the OT domain, not IT), separate operator, supervisor and engineer roles in the SCADA application, and require re-authentication or confirmation for critical actions.
4. **Application allowlisting.** Build a publisher/hash allowlist from a clean reference HMI, run it in audit mode, then enforce.

```powershell
# Build an AppLocker policy from a clean reference HMI (run as admin)
$scan = "C:\Program Files", "C:\Program Files (x86)", "C:\Windows"
$info = Get-AppLockerFileInformation -Directory $scan -Recurse -FileType Exe, Dll, Script
$info | New-AppLockerPolicy -RuleType Publisher, Hash -User Everyone -Optimize -Xml |
    Out-File C:\Baseline\hmi-applocker.xml
# Import in audit mode first (EnforcementMode="AuditOnly" in the XML), then enforce
Set-AppLockerPolicy -XmlPolicy C:\Baseline\hmi-applocker.xml
Set-Service AppIDSvc -StartupType Automatic; Start-Service AppIDSvc
```

5. **Host lockdown.** Use a kiosk shell or Shell Launcher so only the HMI runtime starts; block outbound internet at the zone firewall; disable AutoRun and restrict USB storage.

```powershell
# Disable AutoRun for all drive types and block USB mass storage
$exp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
New-Item -Path $exp -Force | Out-Null
Set-ItemProperty -Path $exp -Name NoDriveTypeAutoRun -Value 255 -Type DWord
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name Start -Value 4
# Allow inbound only from the SCADA server subnet; block everything else
New-NetFirewallRule -DisplayName "SCADA server inbound" -Direction Inbound `
    -RemoteAddress 10.20.1.0/28 -Action Allow
Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Block
```

Outbound block requires explicit allow rules for SCADA server, PLC and time/patch servers; build those from the passive baseline before switching.
6. **Patching and endpoint protection.** Apply only vendor-qualified patches via a WSUS or patch server in the OT DMZ; deploy endpoint protection the SCADA vendor has approved.
7. **Golden images and backups.** Capture a golden image per HMI type and back up HMI projects offline.

### Phase 3 — Roll out

- **Pilot:** one HMI on a non-critical line, allowlisting in audit mode for a full operating cycle including shift changes and maintenance.
- **Broad:** roll out per area during planned windows with a spare HMI ready.
- **Enforce:** allowlisting enforced, remote tools absent, outbound blocked.
- **Compatibility risks:** SCADA software that updates itself or loads unsigned DLLs, printing and reporting functions, vendor diagnostic tools. **Rollback:** switch the policy back to audit mode via GPO; keep a hot-standby HMI so operators never lose view during changes.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| HMI inventory and remote-path removal | OT security engineer | M |
| Accounts and SCADA role design | Control engineering / operations | M |
| Allowlisting and host lockdown | OT systems administrator | M |
| Patch and endpoint protection process | OT systems administrator / vendor | M |
| Golden images and backups | OT systems administrator | S |
| Detection and SOC runbook | SOC / detection engineering | S |

## 7. Verification and testing

- **Remote paths:** software inventory shows no remote-support tools on HMIs; RDP disabled or limited to the jump host; external exposure monitoring shows no HMI endpoints.
- **Allowlisting:** `Get-AppLockerPolicy -Effective -Xml` shows enforcement; on a test HMI, an unapproved executable is blocked and logs event 8004 (or WDAC event 3077).
- **Lockdown:** confirm `NoDriveTypeAutoRun` is 255, USB storage does not mount, and the HMI cannot reach an internet test address.
- **Roles:** an operator account cannot open engineering or configuration screens; critical writes prompt for confirmation.
- **Recovery:** restore a spare HMI from the golden image within the agreed recovery time.

## 8. Detection and monitoring

**Log sources:** Windows Security log (4624, 4625, 4688), AppLocker (8003 audit, 8004 block) and WDAC (3076, 3077) logs, Sysmon where approved, SCADA application audit trail, OT NDR, OT firewall logs.

**Key signals:**
- Remote interactive logons (4624 logon type 10) or remote-support processes on HMIs.
- Allowlisting blocks on an HMI, especially scripting engines or archive tools.
- HMI writes to controllers or function codes outside its baseline; configuration or tag changes on the HMI outside MOC.
- Operator actions in the SCADA audit trail at times no operator was logged on locally.

```yaml
title: Remote access tool or remote logon on OT HMI
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  hmi_hosts:
    ComputerName|startswith: 'HMI-'    # placeholder naming convention
  remote_tools:
    Image|endswith:
      - '\TeamViewer.exe'
      - '\AnyDesk.exe'
      - '\winvnc.exe'
      - '\mstsc.exe'
  condition: hmi_hosts and remote_tools
level: high
falsepositives:
  - Approved vendor session through the jump host during a maintenance window
```

**Expected false positives:** approved maintenance sessions, SCADA updates that trigger allowlisting audits, and operator mistakes in the application.

## 9. Incident response playbook

1. **Triage:** confirm with the control room whether observed actions were by on-shift operators; check process values against field instruments where view may be manipulated.
2. **Contain:** disconnect the affected HMI from the network or isolate it at the switch, switch operators to a clean standby HMI or local panels, and block the remote path used.
3. **Scope:** review SCADA audit trails and NDR data for every command the HMI sent; check other HMIs and the SCADA server for the same tools or accounts.
4. **Eradicate:** reimage from the golden image, reset all operator and admin passwords, remove the access path.
5. **Recover:** restore HMI projects from verified backups, verify tag mappings and alarm limits against engineering baselines, and confirm setpoints in controllers.
6. **Lessons learned:** close gaps in remote access, accounts and allowlisting; report to sector ISAC and CISA where required.

## 10. Implementation checklist

- [ ] HMI inventory with OS and SCADA versions
- [ ] Remote-support tools removed, RDP disabled or limited to jump host
- [ ] No HMI or panel reachable from the internet
- [ ] Default passwords changed and named accounts per operator
- [ ] SCADA roles separate view, operate and engineer functions
- [ ] Application allowlisting enforced
- [ ] AutoRun disabled, USB storage blocked, outbound internet blocked
- [ ] Vendor-qualified patching through OT DMZ
- [ ] Golden images and offline project backups tested
- [ ] Alerts on remote logons, remote tools and allowlisting blocks on HMIs
- [ ] Standby HMI and manual operation procedure available

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-3 — System security requirements and security levels
- MITRE ATT&CK for ICS — T0823 Graphical User Interface, T0832 Manipulation of View, T0822 External Remote Services, T0812 Default Credentials
- CISA advisory on exploitation of Unitronics PLCs used in water and wastewater systems (2023)
- CISA — Primary Mitigations to Reduce Cyber Threats to Operational Technology
- Microsoft documentation — AppLocker and App Control for Business (WDAC)
- Vendor hardening guides for the deployed SCADA/HMI product
