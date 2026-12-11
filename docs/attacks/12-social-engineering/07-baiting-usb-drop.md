# Baiting (USB drop)

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Medium · **Related:** [BadUSB / malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md), [Worm](../11-malware-endpoint/03-worm.md), [Keylogger](../11-malware-endpoint/05-keylogger.md), [Tailgating / impersonation](../12-social-engineering/10-tailgating-impersonation.md)
> **Standards:** MITRE ATT&CK T1091 (Replication Through Removable Media), T1200 (Hardware Additions)

## 1. Summary
Baiting leaves infected media — typically a USB stick labelled "payroll" or "confidential" — where victims will find it and plug it in, running malware or acting as a keyboard that injects keystrokes. It exploits curiosity rather than any software flaw. The control that matters most is **USB device control that blocks unapproved storage and HID devices by default**, with AutoRun disabled and sanctioned alternatives for transferring files.

## 2. How the attack works
Infected media is left for victims to pick up and plug in, running malware or acting as a keyboard.

A labelled "payroll" USB dropped in a parking lot or lobby exploits curiosity and helpfulness ("I'll find the owner"). Storage devices may carry malicious documents or shortcut files; some devices present themselves as a HID (keyboard) and inject keystrokes the instant they are connected (see BadUSB in Part I), so no file needs to be opened.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Drop labelled USB device in public area"] --> A2["Employee picks it up"]
    A2 --> A3["Plugs into corporate machine"]
    A3 --> A4["Storage payload runs or HID injects keystrokes"]
    A4 --> A5["Malware foothold"]
    C1["Awareness: never plug in found media, hand to security"] -.blocks.-> A2
    C2["Port blockers and disabled ports in sensitive areas"] -.blocks.-> A3
    C3["Device control: deny removable storage, allow by hardware ID"] -.blocks.-> A4
    C4["USBGuard implicit block for HID and storage"] -.blocks.-> A4
    C5["AutoRun and AutoPlay off"] -.blocks.-> A4
    D1["Detect: event 6416, PnP events, new HID on servers"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** USB storage and new HID devices allowed; AutoPlay enabled; no sanctioned file-transfer method; staff unaware.
- **Assets at risk / impact:** endpoint compromise, possible spread to air-gapped or OT environments, credential theft.
- **Affected environments:** Windows, Linux, and macOS endpoints; kiosks; OT engineering workstations.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint (Windows) | Defender device control or GPO "All Removable Storage classes: Deny all access"; allow by device instance/hardware ID | Prevent | P1 |
| Endpoint (Windows) | Turn off AutoPlay (`NoDriveTypeAutoRun = 0xFF`) | Prevent | P1 |
| Endpoint (Linux/macOS) | USBGuard implicit block; EDR/MDM device-control extension | Prevent | P1 |
| Process | Sanctioned transfer (managed share, encrypted company drives) | Prevent | P2 |
| Physical | Port blockers, BIOS/UEFI port disable in sensitive areas | Prevent | P3 |
| People | Never plug in found media; hand to security | Prevent | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Report USB storage and HID connections from EDR/Defender `DeviceEvents` over 30 days to see real usage.
- Identify roles that genuinely need removable media and approved device models.
- Check AutoPlay status via `gpresult` on sample machines.

### Phase 2 — Implement
1. **Windows device control.** Use Defender for Endpoint device control or GPO (System > Removable Storage Access: "All Removable Storage classes: Deny all access"). Allow approved devices by device instance or hardware ID under System > Device Installation > Device Installation Restrictions.
2. **Disable AutoRun/AutoPlay.**
```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer
  NoDriveTypeAutoRun = 0xFF (DWORD)      ; GPO: "Turn off Autoplay" = All drives
HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices
  Deny_All = 1 (DWORD)                   ; GPO: "All Removable Storage classes: Deny all access"
```
3. **Linux:** USBGuard with an implicit block policy to stop unknown HID and storage devices. **macOS:** EDR or MDM device-control extension.
```ini
# /etc/usbguard/usbguard-daemon.conf  (generate allow rules first: usbguard generate-policy)
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
InsertedDevicePolicy=apply-policy
```
```bash
sudo sh -c 'usbguard generate-policy > /etc/usbguard/rules.conf'   # baseline currently attached devices
sudo systemctl enable --now usbguard
```
4. **Alternatives and physical controls:** provide sanctioned transfer methods (managed file share, encrypted company-issued drives). In sensitive areas, fit port blockers or disable unused ports in BIOS/UEFI.
5. **Awareness:** "Found a USB? Hand it to security, never plug it in" — include a drop box at reception.

### Phase 3 — Roll out
- **Pilot:** device control in audit mode on one department; build the approved hardware ID list.
- **Broad:** block storage write, then read, fleet-wide with an exception request process.
- **Enforce:** USBGuard on Linux servers and kiosks. Rollback: GPO unlink / device-control policy to audit. Risk: blocking keyboards/mice on Linux if `generate-policy` is not run before enabling — always baseline first.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Windows device control and AutoPlay | Endpoint engineering | M |
| USBGuard and macOS device control | Linux/Mac platform teams | M |
| Sanctioned transfer service and encrypted drives | IT operations | S |
| Port blockers in sensitive areas | Facilities security | S |
| Awareness and drop-box process | Security awareness | S |

## 7. Verification and testing
- Linux: `usbguard list-devices` / `usbguard list-rules` show the expected allow list and blocked devices.
- Windows: `gpresult /h` or the Defender device-control report confirms policy.
- Test by inserting an unapproved company test stick: it must be blocked and an event logged.
- Insert an approved encrypted drive: it must work.
- Optionally run an authorized USB-drop awareness exercise with benign, tracking-only devices approved by HR/Legal.

## 8. Detection and monitoring
**Log sources:** Security 6416 (Audit PNP Activity), Kernel-PnP operational logs, Defender `DeviceEvents`, USBGuard/journald logs.
```kql
DeviceEvents
| where ActionType in ("UsbDriveMounted", "PnpDeviceConnected")
| extend Info = parse_json(AdditionalFields)
| extend ClassName = tostring(Info.ClassName), DeviceDesc = tostring(Info.DeviceDescription)
| where ActionType == "UsbDriveMounted" or ClassName in ("Keyboard", "HIDClass")
| project Timestamp, DeviceName, ActionType, ClassName, DeviceDesc, Info
```
**Key signals:** Security 6416 (new external device recognized), Kernel-PnP device-install events, Defender `DeviceEvents` actions such as `UsbDriveMounted` / `PnpDeviceConnected`, new HID keyboards enumerated on servers or kiosks, USBGuard block events.
**False positives:** new peripherals and docking stations; focus on servers, kiosks, and devices immediately followed by unusual process launches.

## 9. Incident response playbook
1. **Triage:** identify the device and host; did anything execute (EDR process tree right after insertion)?
2. **Contain:** isolate the host; secure the physical device as evidence; sweep the area for other dropped devices.
3. **Eradicate:** remove payloads; reimage if code executed.
4. **Recover:** reset credentials used on the host; return to service.
5. **Lessons learned:** review CCTV for the drop location; reinforce awareness; tighten device control exceptions.

## 10. Implementation checklist
- [ ] Removable storage denied by default on Windows
- [ ] Approved devices allowed by hardware/instance ID
- [ ] AutoPlay disabled (`NoDriveTypeAutoRun = 0xFF`)
- [ ] USBGuard with implicit block on Linux
- [ ] macOS device control via EDR/MDM
- [ ] Sanctioned transfer method and encrypted company drives available
- [ ] Port blockers/disabled ports in sensitive areas
- [ ] "Hand found media to security" process and drop box
- [ ] 6416/PnP/USB events alerting on servers and kiosks

## 11. References
- Microsoft Defender for Endpoint: Device control overview
- Microsoft: Manage device installation with Group Policy
- USBGuard project documentation
- NIST SP 800-53 Rev. 5: MP-7 (Media Use)
- CIS Microsoft Windows Benchmarks: AutoPlay Policies section
