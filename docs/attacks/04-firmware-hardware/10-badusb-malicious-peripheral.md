# BadUSB / malicious peripheral

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Baiting (USB drop)](../12-social-engineering/07-baiting-usb-drop.md), [DMA attacks](../04-firmware-hardware/05-dma-attacks.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Keylogger](../11-malware-endpoint/05-keylogger.md), [Fileless malware](../11-malware-endpoint/08-fileless-malware.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md)
> **Standards:** MITRE ATT&CK T1200 (Hardware Additions), T1091 (Replication Through Removable Media)

## 1. Summary

BadUSB is a class of attacks in which a USB device's controller firmware makes it present itself as something the host trusts by default — most often a keyboard that types commands at machine speed, or a network adapter that reroutes traffic. Because the malice lives in device firmware, scanning the device's storage finds nothing. The most important control is USB device authorization by allowlist (USBGuard, Windows Device Installation Restrictions or Defender Device Control) so that unknown devices, and especially new keyboards and network adapters, are blocked until approved.

## 2. How the attack works

USB devices declare their own capabilities, so a device that looks like a flash drive can also register as a keyboard and inject keystrokes, or as a network adapter to reroute traffic. The host trusts whatever identity the device declares.

BadUSB reprograms a device's controller firmware so it silently acts as a human-interface device (HID), typing commands at machine speed to open a shell or exfiltrate data the instant it is plugged in. Other variants emulate a network interface (for example a USB Ethernet/RNDIS adapter) that advertises itself as the preferred route or DNS server to hijack traffic. Malicious cables and implants embed the same capabilities inside an ordinary-looking cable or peripheral. Because the malice lives in the device firmware, antivirus scanning the storage sees nothing wrong.

Delivery is usually social: dropped "found" drives, gifted promotional devices, tampered peripherals in the supply chain, or an insider/visitor plugging in a device at an unattended workstation.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Malicious device delivered or dropped"] --> A2["Device plugged into host"]
    A2 --> A3["Device enumerates as HID or network adapter"]
    A3 --> A4["OS auto-installs driver and trusts device"]
    A4 --> A5["Keystrokes launch shell or traffic rerouted"]
    A5 --> A6["Payload runs, data exfiltrated"]

    C1["Awareness training and company-issued peripherals"] -.blocks.-> A2
    C2["Port blockers and firmware-disabled ports"] -.blocks.-> A2
    C3["USBGuard or Device Installation Restrictions allowlist"] -.blocks.-> A4
    C4["Reject composite storage plus HID devices"] -.blocks.-> A4
    C5["WDAC, ASR rules and constrained PowerShell"] -.blocks.-> A5
    C6["Locked screen and least privilege"] -.blocks.-> A5

    D1["Detect: event 6416 and PnP device connected"] -.detects.-> A3
    D2["Detect: new keyboard then shell within seconds"] -.detects.-> A5
```

## 4. Threat model

- **Preconditions:**
  - Ability to connect a USB device to a host (physical access, or persuading a user to do so).
  - The host auto-accepts new HID or network-class devices.
  - For keystroke injection: an unlocked session (or a lock screen that accepts input usefully) and a user with enough privilege for the injected commands.
- **Assets at risk / impact:** endpoint compromise and malware installation, credential theft, data exfiltration, network traffic interception via rogue adapter, lateral movement from a trusted workstation.
- **Affected environments:** Windows, macOS and Linux desktops/laptops; kiosks, point-of-sale and industrial HMIs; servers with accessible front-panel USB ports.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint (Linux) | USBGuard with generated allowlist, implicit block | Prevent | P1 |
| Endpoint (Windows) | Device Installation Restrictions GPO or Defender Device Control by VID/PID/serial | Prevent | P1 |
| Endpoint (macOS) | MDM removable-media restrictions, Apple silicon accessory security, agent prompting for new keyboards | Prevent | P2 |
| Firmware/physical | Disable unused USB ports in firmware; port blockers on kiosks and servers | Prevent | P2 |
| Endpoint hardening | WDAC/AppLocker, ASR rules, PowerShell Constrained Language Mode, auto-lock | Prevent | P2 |
| Procurement | Company-issued peripherals from trusted suppliers | Prevent | P2 |
| People | Training: never plug in found or gifted devices; report them | Prevent | P2 |
| Monitoring | Event 6416, Kernel-PnP events, USBGuard audit log, EDR HID-then-shell correlation | Detect | P1 |
| Process | Malicious-device playbook (collect device, isolate host) | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory current device-control posture per OS: is any allowlisting in place, is "Audit PnP Activity" enabled, does the EDR record device connections?
- Collect a baseline of connected USB devices (Defender `DeviceEvents` with `ActionType == "PnpDeviceConnected"`, `usbguard generate-policy` output, MDM reports) to build the allowlist.
- Identify high-risk hosts: kiosks, shared workstations, reception PCs, servers with exposed ports, OT HMIs.

### Phase 2 — Implement

1. **Linux: deploy USBGuard** with a generated allowlist. Set `ImplicitPolicyTarget=block` and `PresentDevicePolicy=apply-policy` in `/etc/usbguard/usbguard-daemon.conf`, and reject devices that combine mass-storage and HID interfaces.

```ini
# /etc/usbguard/usbguard-daemon.conf (excerpt)
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
PresentControllerPolicy=keep
InsertedDevicePolicy=apply-policy
AuditBackend=LinuxAudit
```

```ini
# /etc/usbguard/rules.conf (generate base with: usbguard generate-policy > rules.conf)
allow id 046d:c52b serial "" with-interface equals { 03:01:01 03:01:02 }
reject with-interface all-of { 08:*:* 03:00:* }
reject with-interface all-of { 08:*:* 03:01:* }
reject with-interface all-of { 08:*:* e0:*:* }
reject with-interface all-of { 08:*:* 02:*:* }
```

   Then `systemctl enable --now usbguard`. Note that VID/PID and serial are self-declared by the device; allowlisting raises the bar but a device can impersonate an approved ID, so combine with interface-class rules and monitoring.
2. **Windows: Device Installation Restrictions GPOs** (Computer Configuration > Administrative Templates > System > Device Installation > Device Installation Restrictions):
   - "Prevent installation of devices not described by other policy settings"
   - "Allow installation of devices that match any of these device IDs / device instance IDs"
   - Consider "Apply layered order of evaluation for Allow and Prevent device installation policies across all device match criteria" on supported Windows versions for granular allow/deny.
3. **Alternatively, Microsoft Defender for Endpoint Device Control** or Intune device-control policies, allowing only approved VID/PID/serial combinations and blocking removable storage by default.
4. **Enable auditing:** Advanced Audit Policy > Detailed Tracking > "Audit PnP Activity" = Success, so event 6416 is logged.

```bat
auditpol /set /subcategory:"Plug and Play Events" /success:enable
auditpol /get /subcategory:"Plug and Play Events"
```

5. **macOS:** use MDM to restrict removable media (and accessory security on Apple silicon, which requires user approval for new accessories), and add an endpoint agent that prompts before trusting a new keyboard.
6. **Physical:** disable unused USB ports in firmware, use physical port blockers on kiosks and servers, and give staff company-issued peripherals.
7. **Reduce what injected keystrokes can do:** auto-lock screens, standard-user accounts, WDAC/AppLocker, Attack Surface Reduction rules, and PowerShell Constrained Language Mode.
8. **Training:** teach users never to plug in found or gifted devices and to hand them to security.

### Phase 3 — Roll out

- **Pilot:** audit-only mode (Defender Device Control audit policies; USBGuard with rules applied on a small test group) to measure what would be blocked.
- **Broad:** enforce on high-risk hosts first (kiosks, servers, reception), then general workstations with a self-service request flow for new peripherals.
- **Enforce:** default-deny for unknown devices; exceptions via ticket with VID/PID/serial recorded.
- **Compatibility risks:** blocking unknown HIDs can lock users out if their keyboard is not allowlisted — always allowlist present devices first (`PresentDevicePolicy=apply-policy` with a generated policy) and keep a remote management path; docking stations and conference-room equipment present many composite devices.
- **Rollback:** USBGuard can be switched to `ImplicitPolicyTarget=allow` or stopped via remote management; GPO/Device Control policies can be reverted to audit.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Device baseline and allowlist | Endpoint engineering | M |
| USBGuard deployment (Linux) | Linux platform team | M |
| GPO / Defender Device Control (Windows) | Endpoint engineering | M |
| macOS MDM restrictions | Endpoint engineering | S |
| Port blocking and firmware port disable | IT operations / facilities | S |
| Detection rules | SOC / detection engineering | S |
| User awareness | Security awareness team | S |

## 7. Verification and testing

- `usbguard list-rules` and `usbguard list-devices` show the expected allow/block state.
- `gpresult /h report.html` shows the device-installation policies applied; Defender portal shows Device Control policy deployed.
- `auditpol /get /subcategory:"Plug and Play Events"` reports Success auditing.
- Test with a benign, unapproved USB device (for example a new standard keyboard or flash drive) and confirm it's blocked and that the block is logged.
- Test a benign composite device presenting storage plus HID in a lab and confirm the reject rules fire.
- Authorized, in-scope physical penetration test including USB-drop and HID-injection scenarios, coordinated with the SOC.

## 8. Detection and monitoring

Log sources: Windows Security event 6416 (new external device recognized, requires Audit PnP Activity), Microsoft-Windows-Kernel-PnP/Configuration log, Defender for Endpoint `DeviceEvents` (`PnpDeviceConnected`, `UsbDriveMounted`) and `DeviceProcessEvents`, USBGuard audit log (Linux audit backend), macOS unified log via EDR.

```kql
// New keyboard-class device followed within 30 s by a shell or script host launch
let newHid = DeviceEvents
  | where ActionType == "PnpDeviceConnected"
  | extend ClassName = tostring(parse_json(AdditionalFields).ClassName)
  | where ClassName in ("Keyboard", "HIDClass", "Net")
  | project DeviceId, HidTime = Timestamp, ClassName, AdditionalFields;
DeviceProcessEvents
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe")
| join kind=inner newHid on DeviceId
| where Timestamp between (HidTime .. (HidTime + 30s))
| project Timestamp, DeviceName, ClassName, FileName, ProcessCommandLine, HidTime
```

Key signals: a new keyboard or network adapter appearing on a host that already has one; a new HID immediately followed by a shell, Run dialog or script host; a new network interface changing default route or DNS; repeated USBGuard block events on one host.

Expected false positives: users connecting new keyboards, headsets, docks and YubiKey-style tokens (which enumerate as HID keyboards); IT technicians running scripts after connecting peripherals.

## 9. Incident response playbook

1. **Triage:** identify the device (VID/PID/serial, class, time) from logs; determine whether commands executed and under which account.
2. **Contain:** isolate the host via EDR; physically retrieve the device in an evidence bag and do not plug it into other machines; disable the affected user's sessions.
3. **Eradicate:** investigate and remove anything the injected commands installed (persistence, scheduled tasks, new accounts); reimage if the scope is unclear; block the device's VID/PID/serial fleet-wide.
4. **Recover:** restore the host, rotate credentials used on it, and confirm device-control policy is enforced there.
5. **Lessons learned:** trace how the device arrived (drop, gift, supply chain, insider); tighten allowlisting on the affected host class; update awareness training with the real example.

## 10. Implementation checklist

- [ ] USB device baseline collected per OS
- [ ] USBGuard deployed with `ImplicitPolicyTarget=block` and composite storage+HID reject rules
- [ ] Windows Device Installation Restrictions or Defender Device Control enforced by VID/PID/serial
- [ ] macOS MDM removable-media restrictions and new-keyboard prompting
- [ ] Audit PnP Activity enabled; event 6416 forwarded to SIEM
- [ ] HID-then-shell correlation rule live in EDR/SIEM
- [ ] Unused USB ports disabled in firmware; port blockers on kiosks and servers
- [ ] Auto-lock, standard-user accounts, WDAC/ASR and Constrained Language Mode applied
- [ ] Company-issued peripherals and peripheral request workflow
- [ ] User awareness covers found/gifted devices
- [ ] Malicious-device playbook including evidence handling

## 11. References

- NIST SP 800-53 Rev. 5 controls MP-7 (Media Use) and SC-41 (Port and I/O Device Access)
- Microsoft Learn: Manage device installation with Group Policy; Microsoft Defender for Endpoint Device Control; Audit PnP Activity (event 6416)
- USBGuard project documentation (usbguard-daemon.conf, usbguard-rules.conf)
- USB-IF Defined Class Codes (interface class 03 HID, 08 Mass Storage, 02 Communications, E0 Wireless Controller)
- Apple Platform Deployment: accessory security on Mac with Apple silicon
- CIS Microsoft Windows Benchmark — Device Installation and Advanced Audit Policy sections
- Nohl and Lell, "BadUSB — On accessories that turn evil" (Black Hat USA 2014)
