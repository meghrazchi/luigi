# DMA attacks

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Cold boot attacks](../04-firmware-hardware/06-cold-boot-attacks.md), [BadUSB / malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md), [UEFI / BIOS implants](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md)
> **Standards:** CWE-1190 (DMA Device Enabled Too Early in Boot Phase) / MITRE ATT&CK T1200 (Hardware Additions)

## 1. Summary

Direct Memory Access lets peripherals read and write system RAM without the CPU mediating; a malicious device on a Thunderbolt, USB4 or PCIe port can therefore pull disk-encryption keys and credentials from memory, or patch the kernel, in seconds — even on a locked screen. The control that matters most is **an enforced IOMMU (Intel VT-d / AMD-Vi) with pre-boot DMA protection and OS Kernel DMA Protection**, so devices can only touch memory explicitly mapped to them.

## 2. How the attack works

Direct Memory Access lets peripherals read and write system memory without CPU involvement, for speed. A malicious device plugged into a DMA-capable port (Thunderbolt, PCIe) can read memory directly — including keys and credentials — or write to it to subvert the OS.

DMA-capable interfaces let a device read and write host RAM without the CPU mediating, for performance. A malicious peripheral — or a laptop plugged into a Thunderbolt/PCIe port — can therefore scan memory for disk-encryption keys and credentials, or write into kernel structures to disable security checks, in seconds. Attacks like Thunderclap showed that even the IOMMU can be bypassed when drivers map more memory to the device than necessary.

Windows of exposure, conceptually:
- **Pre-boot / early boot:** before the OS configures the IOMMU, firmware may leave DMA open (CWE-1190).
- **Locked but running system:** keys for mounted encrypted volumes are in RAM; a hot-plugged device can reach them if the OS lets it enumerate.
- **Over-broad mappings:** even with the IOMMU on, drivers that share buffers containing sensitive data, or use permissive (lazy) IOTLB invalidation, can expose memory.
- **Internal slots:** M.2/PCIe slots reachable by opening the chassis are DMA-capable too.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker has brief physical access"] --> A2["Connect malicious device to Thunderbolt or PCIe"]
    A2 --> A3["Device enumerated by OS or firmware"]
    A3 --> A4["Device issues DMA reads and writes"]
    A4 --> A5["Extract disk keys or credentials from RAM"]
    A4 --> A6["Patch kernel to disable security checks"]

    C1["Thunderbolt security level user or secure, port disabled if unused"] -.blocks.-> A2
    C2["Kernel DMA Protection and enumeration policy block all"] -.blocks.-> A3
    C3["Pre-boot DMA protection in firmware"] -.blocks.-> A3
    C4["IOMMU enforced with strict invalidation"] -.blocks.-> A4
    C5["Hibernate or shut down instead of sleep, TPM plus PIN"] -.blocks.-> A5

    D1["Event 6416 new external device"] -.detects.-> A3
    D2["boltd new device and IOMMU fault logs"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** physical access to an exposed DMA-capable port or internal slot; the device is powered on or sleeping (keys in RAM); IOMMU disabled, not enforced for the port, or OS allows unauthorized devices to enumerate.
- **Assets at risk / impact:** full-disk encryption keys, credentials and tokens in memory, kernel integrity (security features disabled, implants loaded), data on mounted volumes.
- **Affected environments:** laptops and desktops with Thunderbolt 3/4, USB4, ExpressCard, FireWire, or accessible PCIe/M.2 slots; servers with exposed PCIe; Windows, Linux, and Intel-based macOS; Apple silicon Macs mitigate by default with a per-device IOMMU.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Firmware | VT-d / AMD-Vi enabled; Pre-boot DMA Protection on | Prevent | P1 |
| Firmware | Thunderbolt security "User Authorization"/"Secure Connect", or disabled if unused | Prevent | P1 |
| Windows | Kernel DMA Protection on; DmaGuard enumeration policy Block all | Prevent | P1 |
| Windows (legacy) | BitLocker GPO "Disable new DMA devices when this computer is locked" | Prevent | P2 |
| Linux | IOMMU forced, strict mode, early PCI DMA disabled; bolt authorization | Prevent | P1 |
| macOS | Apple silicon DART default; Intel T2 at Full Security, no external boot | Prevent | P2 |
| Disk | TPM+PIN pre-boot auth; hibernate rather than sleep for high-risk users | Prevent | P2 |
| Physical | Chassis locks, intrusion detection on desktops/servers | Prevent / Detect | P3 |
| Monitoring | Event 6416, boltd, IOMMU fault logs | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory devices with DMA-capable external ports (Thunderbolt/USB4) via MDM hardware inventory.
- Windows: collect Kernel DMA Protection status (msinfo32 "Kernel DMA Protection") across the fleet — via script or MDM reporting.
- Linux: check `dmesg` for DMAR/AMD-Vi initialization and `/sys/bus/thunderbolt/devices/domain0/security`.
- Firmware: record VT-d/AMD-Vi, Pre-boot DMA Protection and Thunderbolt security level per model (OEM BIOS tools).
- Look for: IOMMU disabled, Thunderbolt security level "none"/"No Security", Kernel DMA Protection "Off", devices without TPM+PIN that sleep with keys in RAM.

### Phase 2 — Implement

1. **Firmware:** enable VT-d / AMD-Vi (IOMMU) and "Pre-boot DMA Protection". Set Thunderbolt security level to "User Authorization" or "Secure Connect", or disable Thunderbolt/PCIe tunneling where it isn't needed. Set a firmware admin password so settings cannot be changed.
2. **Windows:** confirm that Kernel DMA Protection is on, and set "Enumeration policy for external devices incompatible with Kernel DMA Protection" to Block all (Intune `DmaGuard/DeviceEnumerationPolicy` = 0). On machines without Kernel DMA Protection, enable the BitLocker GPO "Disable new DMA devices when this computer is locked".
3. **Linux:** turn the IOMMU on in strict mode and keep early-boot DMA blocked. Authorize Thunderbolt devices explicitly with `boltctl`, and set `/sys/bus/usb/devices/*/authorized_default` or Thunderbolt policy so new devices start unauthorized.
4. **macOS:** Apple silicon uses a per-device IOMMU (DART) by default. On Intel Macs with a T2 chip, keep the Startup Security Utility at Full Security and disallow external boot.
5. **Reduce key exposure:** require TPM+PIN at startup; for high-risk travelers, configure hibernate (not sleep) on lid close.
6. **Driver hygiene (for in-house drivers):** map only the exact buffers a device needs, never share pages containing unrelated kernel data, and unmap promptly.

Linux kernel command line:

```bash
# /etc/default/grub (Intel example; use amd_iommu=on on AMD)
GRUB_CMDLINE_LINUX="intel_iommu=on iommu=force iommu.strict=1 efi=disable_early_pci_dma"
# then: grub2-mkconfig -o /boot/grub2/grub.cfg   (or update-grub)
```

Thunderbolt authorization with bolt:

```bash
boltctl list                      # show devices and their authorization status
boltctl enroll --policy manual <device-uuid>   # trust a known dock, authorize manually
boltctl forget <device-uuid>      # remove trust
cat /sys/bus/thunderbolt/devices/domain0/security   # expect: user or secure
```

Windows policy via Intune OMA-URI / registry check (PowerShell):

```powershell
# Intune custom OMA-URI:
#   ./Device/Vendor/MSFT/Policy/Config/DmaGuard/DeviceEnumerationPolicy  Integer 0
# Verify Kernel DMA Protection status on a host:
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
   -ClassName Win32_DeviceGuard).AvailableSecurityProperties
Start-Process msinfo32   # check "Kernel DMA Protection: On"
```

Enable PnP auditing to get event 6416:

```powershell
auditpol /set /subcategory:"Plug and Play Events" /success:enable
auditpol /get /subcategory:"Plug and Play Events"
```

### Phase 3 — Roll out

- **Pilot:** IT users with the full range of docks, eGPUs, and Thunderbolt storage. Validate docks authorize correctly (Windows Kernel DMA Protection requires DMA-remapping-compatible drivers; Linux requires bolt enrollment).
- **Broad:** deploy enumeration policy and firmware settings in rings; publish an approved-dock list.
- **Enforce:** set Block all, Thunderbolt "User Authorization" minimum, compliance rule for Kernel DMA Protection on capable hardware.
- **Compatibility risks:** older Thunderbolt peripherals with non-DMA-remapping-compatible drivers stop working under Block all; `iommu.strict=1` can reduce I/O throughput on high-speed NICs/storage; some eGPUs misbehave with forced IOMMU.
- **Rollback:** relax the DmaGuard policy to "Only after log in" (value 1) for affected groups, or set `iommu.strict=0` on specific performance-critical servers with documented risk acceptance.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Fleet inventory of ports and DMA protection status | Endpoint engineering | S |
| Firmware settings (IOMMU, Pre-boot DMA, Thunderbolt) | Endpoint engineering | M |
| Windows DmaGuard and BitLocker policies | Endpoint engineering (Windows) | S |
| Linux kernel parameters and bolt policy | Linux platform team | S |
| Dock/peripheral compatibility testing | IT support / desktop engineering | M |
| Detections for 6416, boltd, IOMMU faults | SOC / detection engineering | S |

## 7. Verification and testing

- Windows: msinfo32 shows "Kernel DMA Protection: On"; MDM reports DmaGuard policy applied.
- Linux: `dmesg | grep -i -e DMAR -e IOMMU` shows the IOMMU enabled; `cat /sys/bus/thunderbolt/devices/domain0/security` returns `user` or `secure`; `cat /proc/cmdline` contains the intended parameters.
- Firmware settings report (OEM tool) shows VT-d/AMD-Vi and Pre-boot DMA Protection enabled.
- Plug an unenrolled (benign) Thunderbolt device into a locked test machine and confirm it is not enumerated until the user logs in/authorizes.
- In an authorized, in-scope lab assessment, use a DMA test device against a hardened test unit and confirm reads of protected memory fail and IOMMU faults are logged.

## 8. Detection and monitoring

**Log sources:** Windows Security log (event 6416 with "Audit PnP Activity" enabled), Kernel-PnP operational logs, Linux journald (boltd), kernel ring buffer (IOMMU faults), MDM compliance, chassis intrusion events.

**Key signals:**
- New external PCIe/Thunderbolt device while the session is locked or outside business hours.
- IOMMU fault messages ("DMAR: DRHD: handling fault status" / AMD-Vi IO_PAGE_FAULT) — device tried to access unmapped memory.
- boltd "new device" for a device not on the approved list.
- Kernel DMA Protection turning off (compliance drift).

Example Sigma rule:

```yaml
title: External PCI or Thunderbolt device recognized
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 6416
  pci:
    - DeviceDescription|contains: 'Thunderbolt'
    - DeviceId|startswith: 'PCI\'
  condition: selection and pci
falsepositives:
  - Users connecting approved docks and eGPUs
level: medium
```

**Expected false positives:** docking stations at hot desks, new approved peripherals, internal device re-enumeration after driver updates or resume from sleep.

## 9. Incident response playbook

1. **Triage:** correlate the device-recognized event with the user's session state (locked?), location, and badge records; identify the device ID and vendor.
2. **Contain:** isolate the host; assume memory contents were exposed — revoke the user's sessions, tokens and Kerberos tickets.
3. **Investigate:** check for kernel tampering (EDR integrity alerts, unexpected drivers), review IOMMU fault logs, and examine whether DMA protections were actually on at the time.
4. **Eradicate:** reimage if kernel modification is suspected; rotate the BitLocker/LUKS recovery key and re-key the volume if disk keys may have been read.
5. **Recover:** rotate user credentials and any secrets used on the host; restore with protections verified.
6. **Lessons learned:** close the gap (enumeration policy, firmware setting, sleep vs hibernate), extend to all similar hardware.

## 10. Implementation checklist

- [ ] VT-d / AMD-Vi enabled on all models
- [ ] Pre-boot DMA Protection enabled where firmware supports it
- [ ] Thunderbolt security "User Authorization" or "Secure Connect" (or disabled)
- [ ] Firmware admin password prevents settings changes
- [ ] Windows Kernel DMA Protection on; DmaGuard DeviceEnumerationPolicy = 0
- [ ] BitLocker "Disable new DMA devices when locked" on legacy hardware
- [ ] Linux `intel_iommu=on`/`amd_iommu=on`, `iommu=force`, `iommu.strict=1`, `efi=disable_early_pci_dma`
- [ ] Thunderbolt devices authorized via bolt with approved-dock list
- [ ] TPM+PIN and hibernate policy for high-risk users
- [ ] "Audit PnP Activity" enabled and event 6416 forwarded to SIEM
- [ ] IOMMU fault and boltd alerts in place
- [ ] Compliance report for Kernel DMA Protection reviewed monthly

## 11. References

- Microsoft Learn: Kernel DMA Protection
- Microsoft Learn: Policy CSP — DmaGuard (DeviceEnumerationPolicy)
- Microsoft Learn: BitLocker countermeasures (DMA attacks)
- Linux kernel documentation: kernel-parameters (intel_iommu, amd_iommu, iommu, iommu.strict, efi=disable_early_pci_dma)
- Linux kernel documentation: Thunderbolt / USB4 security levels; bolt project documentation
- Apple Platform Security Guide: Direct memory access protections
- Intel Virtualization Technology for Directed I/O Architecture Specification
- Thunderclap research paper (NDSS 2019)
- MITRE CWE-1190; MITRE ATT&CK T1200 Hardware Additions
