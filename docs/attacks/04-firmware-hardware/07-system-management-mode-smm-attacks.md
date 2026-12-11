# System Management Mode (SMM) attacks

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [UEFI / BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Bootloader attacks (defeating secure boot)](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [DMA attacks](../04-firmware-hardware/05-dma-attacks.md), [Rootkit](../11-malware-endpoint/04-rootkit.md), [Driver vulnerabilities](../05-os-kernel/04-driver-vulnerabilities.md)
> **Standards:** CWE-822 (Untrusted Pointer Dereference) / CWE-1233 (Security-Sensitive Hardware Controls with Missing Lock Bit Protection) / MITRE ATT&CK T1542.001 (Pre-OS Boot: System Firmware)

## 1. Summary

System Management Mode is an x86 CPU mode more privileged than the kernel or hypervisor ("ring -2"), running firmware code from protected SMRAM that the OS cannot inspect. A flaw in SMI handlers or an unlocked SMRAM gives an attacker who already has kernel privileges an invisible, persistent foothold that can rewrite firmware and switch off platform protections. The most important control is up-to-date, vendor-signed firmware with all SMM hardening locks enabled (SMRAM D_LCK, SMRR, SMM_Code_Chk) and OS-side SMM isolation via System Guard Secure Launch on Secured-core hardware.

## 2. How the attack works

System Management Mode is entered via a System Management Interrupt (SMI) to run firmware housekeeping code from a protected memory region (SMRAM). Code there is invisible to the OS, so a flaw in it hands the attacker the most privileged foothold on the machine.

Attackers reach SMM through:

- **Unlocked SMRAM** — firmware fails to set the lock bits (D_LCK, SMRR configuration), so privileged OS code can write into SMRAM.
- **Insecure SMI handlers that trust OS-supplied pointers** — a handler dereferences a pointer in the communication buffer that points into SMRAM itself, letting the caller trick SMM into overwriting its own memory (a "confused deputy").
- **Callouts** — SMM code calling functions or reading function pointers located in OS-controlled memory.
- **Double-fetch / TOCTOU** — the handler reads the same buffer field twice while the OS changes it in between.

The result is ring -2 execution that can rewrite SPI flash firmware, switch off protections (flash write protection, Secure Boot variables), and persist completely invisibly. Because the OS cannot inspect SMRAM, SMM implants are exceptionally stealthy and hard to detect. The usual precondition is kernel-level code execution (often via a vulnerable signed driver).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains kernel privilege"] --> A2["Triggers SMI with crafted comm buffer"]
    A2 --> A3["SMI handler trusts pointer or calls out"]
    A3 --> A4["Code execution in SMRAM"]
    A4 --> A5["SPI flash rewritten, protections disabled"]
    A5 --> A6["Persistent invisible implant"]

    C1["HVCI and vulnerable driver blocklist"] -.blocks.-> A1
    C2["Secure Launch and SMM isolation policy"] -.blocks.-> A2
    C3["Buffer validation, single fetch, no callouts"] -.blocks.-> A3
    C4["SMRR, D_LCK and SMM_Code_Chk_En"] -.blocks.-> A4
    C5["BIOS Guard or BIOS write protection locks"] -.blocks.-> A5
    C6["Hardware root of trust and measured boot"] -.blocks.-> A6

    D1["Detect: PCR0 and PCR2 attestation drift"] -.detects.-> A6
    D2["Detect: EDR firmware scanner alerts"] -.detects.-> A5
```

## 4. Threat model

- **Preconditions:**
  - Ring-0 code execution on the host (malicious or vulnerable kernel driver, kernel exploit), or physical access with debug/flash tools.
  - A vulnerable SMI handler or missing SMM lock configuration in the platform firmware.
- **Assets at risk / impact:** total platform compromise below the OS and hypervisor; firmware persistence surviving reinstall and disk replacement; ability to disable Secure Boot, flash protection and VBS; theft of any memory content, including hypervisor and VM memory.
- **Affected environments:** x86 PCs, laptops and servers using UEFI firmware (Intel and AMD), including EDK2-derived firmware from IBVs and OEMs. ARM has an analogous secure-world (TrustZone/EL3) surface with different controls.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Firmware | Keep BIOS/UEFI current via signed capsule updates | Prevent | P1 |
| Firmware | SMRR, TSEG/SMRAM lock (D_LCK), SMM_Code_Chk_En enabled | Prevent | P1 |
| Firmware | BIOS write protection (BIOSWE/BLE/SMM_BWP), Intel BIOS Guard or AMD equivalents | Prevent | P1 |
| Firmware | WSMT published; AMD SMM Supervisor / Intel PPAM where available | Prevent | P2 |
| OS | System Guard Secure Launch (DRTM) and SMM protection on Secured-core PCs | Prevent | P1 |
| OS | HVCI and Microsoft vulnerable driver blocklist to stop the ring-0 precondition | Prevent | P1 |
| Firmware dev | Validate comm buffers, copy-then-use, no callouts, Standalone MM | Prevent | P1 |
| Firmware dev | SMM-focused static analysis in release pipeline | Detect | P2 |
| Attestation | Measured boot with remote attestation of PCR0/PCR2 | Detect | P2 |
| EDR | Firmware scanning and integrity telemetry | Detect | P2 |
| Process | Firmware compromise playbook (reflash/replace) | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory model, BIOS version and release date per device; compare against OEM security advisories (Intel-SA, AMD-SB, OEM PSIRT bulletins).
- Run CHIPSEC read-only modules on a representative sample of each model to identify missing locks (`common.smm`, `common.smrr`, `smm_code_chk`, `common.bios_wp`, `common.spi_lock`).
- Check Windows device security status: msinfo32 "Virtualization-based security Services Running", Secured-core capability, and whether HVCI is on.
- If you build firmware: inventory SMI handlers and SMM drivers, flag any using Traditional MM and any that dereference comm-buffer pointers.

### Phase 2 — Implement

1. **Patch firmware.** Deploy OEM BIOS updates through signed capsule delivery (Windows Update firmware drivers, LVFS/`fwupdmgr` on Linux, OEM tools). Block downgrade where the OEM supports it.

```bash
# Linux: refresh metadata and apply signed firmware updates via LVFS
fwupdmgr refresh
fwupdmgr get-updates
fwupdmgr update
fwupdmgr security    # Host Security ID summary, includes SMM and flash lock checks
```

2. **Enable every SMM hardening option** the platform offers in firmware setup or OEM config tooling:
   - SMRR and TSEG/SMRAM lock (D_LCK)
   - SMM_Code_Chk_En
   - Intel Runtime BIOS Resilience / Intel BIOS Guard, or the AMD SMM Supervisor on AMD platforms
   - The Windows SMM Security Mitigations Table (WSMT)
3. **Windows OS side.** Enable System Guard Secure Launch: GPO Computer Configuration > Administrative Templates > System > Device Guard > "Turn On Virtualization Based Security" with "Secure Launch Configuration: Enabled", and "Virtualization Based Protection of Code Integrity" = "Enabled with UEFI lock". Buy Secured-core PCs for high-value users.

```powershell
# Verify VBS services: 2 = HVCI, 3 = System Guard Secure Launch
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$dg.SecurityServicesRunning
$dg.VirtualizationBasedSecurityStatus   # 2 = running
```

4. **Close the ring-0 precondition.** Enable HVCI and the Microsoft vulnerable driver blocklist (Windows Security > Device security > Core isolation > "Microsoft Vulnerable Driver Blocklist"), and deploy WDAC driver policies.
5. **Firmware developers: secure SMI handler code.** Validate every SMI communication buffer using EDK2 `SmmIsBufferOutsideSmmValid()` on the buffer and every pointer inside it. Copy inputs into SMRAM before using them, so nothing is read twice. Never call code outside SMRAM. Prefer Standalone MM over Traditional MM.

```c
// EDK2 SMI handler: reject buffers that overlap SMRAM before touching them
if (CommBuffer == NULL || CommBufferSize == NULL ||
    !SmmIsBufferOutsideSmmValid((UINTN)CommBuffer, *CommBufferSize)) {
  return EFI_SUCCESS;              // ignore malformed request
}
CopyMem(&Local, CommBuffer, sizeof(Local));   // single fetch into SMRAM
if (!SmmIsBufferOutsideSmmValid(Local.DataAddr, Local.DataSize)) {
  return EFI_SUCCESS;
}
```

6. **Firmware vendors: release pipeline.** Run SMM-focused static analysis (efiXplorer, or commercial firmware scanners such as Binarly) on every release, gate on no new SMM callout or unchecked-pointer findings, and publish fixes through signed capsule updates.
7. **Attestation.** Enable measured boot and send TPM PCR0/PCR2 evidence to an attestation service (Microsoft Azure Attestation / Intune Device Health Attestation, or Keylime on Linux).

### Phase 3 — Roll out

- **Pilot:** one model family; apply firmware update and Secure Launch, check for boot regressions, docking/Thunderbolt issues and driver load failures under HVCI.
- **Broad:** roll per hardware model in rings; keep OEM firmware recovery media at hand.
- **Enforce:** Intune compliance requiring Secure Boot, code integrity and current BIOS; conditional access blocks non-compliant devices.
- **Compatibility risks:** HVCI can block incompatible legacy drivers; Secure Launch requires supported CPUs and firmware; enabling UEFI lock makes VBS hard to disable remotely.
- **Rollback:** firmware downgrade is often blocked by design — test thoroughly before broad deployment; VBS settings without UEFI lock can be reverted by GPO.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Firmware inventory and CHIPSEC assessment | Platform security engineering | M |
| BIOS update deployment | Endpoint engineering | M |
| Secure Launch, HVCI, driver blocklist | Endpoint engineering | M |
| SMI handler hardening and static analysis | Firmware development (OEM/IBV) | L |
| Attestation and compliance policies | Identity / endpoint security | M |
| Firmware compromise playbook | Incident response | S |

## 7. Verification and testing

- Run CHIPSEC's read-only checks on each model: `chipsec_main -m common.smm`, `-m common.smrr`, `-m smm_code_chk`, plus `common.bios_wp` and `common.spi_lock`; all should report PASSED.
- `fwupdmgr security` on Linux shows the Host Security ID level and flags unlocked SMM or SPI regions.
- msinfo32 lists Secure Launch (and Hypervisor enforced Code Integrity) under "Virtualization-based security Services Running"; `Win32_DeviceGuard.SecurityServicesRunning` includes 3.
- Firmware CI: static-analysis job passes; unit tests for each SMI handler feed buffers overlapping SMRAM, null pointers and oversized lengths and assert rejection.
- Authorized, in-scope SMM fuzzing of your own firmware builds in a lab, under the firmware team's test plan.

## 8. Detection and monitoring

SMRAM can't be inspected from the OS, so detection relies on measurements and side effects. Log sources: attestation service results (PCR0/PCR2 drift), Intune Device Health Attestation, EDR firmware scanner alerts, Windows System Guard runtime attestation, Windows code-integrity and driver-load events (vulnerable driver loads are the common precursor).

```kql
// Defender for Endpoint: loads of known-vulnerable drivers (ring-0 precursor to SMM abuse)
// VulnerableDriverHashes = your watchlist of blocklisted driver SHA256 values
DeviceEvents
| where ActionType == "DriverLoad"
| join kind=inner (VulnerableDriverHashes) on $left.SHA256 == $right.SHA256
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessAccountName
```

Alert conditions:

- Attestation reports PCR0/PCR2 values that don't match the golden value for that model and BIOS version.
- BIOS version changes outside a sanctioned update window, or a downgrade.
- EDR firmware scan flags modified SPI contents or unknown SMM modules.
- Secure Boot or VBS reported disabled on a previously compliant device.

Expected false positives: legitimate BIOS updates not yet added to the golden-measurement list, firmware setting changes by IT, BIOS configuration resets after CMOS battery replacement.

## 9. Incident response playbook

1. **Triage:** confirm the attestation drift or scanner hit against the approved firmware baseline for that model; collect the TPM event log and, if tooling permits, an SPI flash image for offline analysis.
2. **Contain:** isolate the device from the network; revoke its device certificates and conditional-access trust; treat all credentials used on it as compromised.
3. **Eradicate:** reflash SPI firmware with a known-good OEM image using an external programmer or OEM recovery mechanism that does not depend on the running firmware; if integrity cannot be assured, replace the mainboard.
4. **Recover:** reimage the OS, re-enable all SMM/flash locks, re-enroll in attestation, and verify with CHIPSEC before returning to service.
5. **Lessons learned:** identify the ring-0 entry vector (often a vulnerable driver), patch fleet-wide, report the SMM flaw to the OEM/IBV PSIRT, and update golden measurements.

## 10. Implementation checklist

- [ ] Firmware inventory with BIOS version per model, mapped to OEM advisories
- [ ] Latest signed BIOS deployed; downgrade protection on where supported
- [ ] SMRR, D_LCK and SMM_Code_Chk_En verified by CHIPSEC per model
- [ ] BIOS/SPI write protection and Intel BIOS Guard / AMD equivalents enabled
- [ ] WSMT present (firmware reports WSMT protections)
- [ ] System Guard Secure Launch and HVCI enabled on capable devices
- [ ] Microsoft vulnerable driver blocklist / WDAC driver policy enforced
- [ ] SMI handlers validate buffers with `SmmIsBufferOutsideSmmValid()`, single-fetch, no callouts
- [ ] SMM static analysis gates firmware releases
- [ ] Measured boot attestation of PCR0/PCR2 with alerts on drift
- [ ] Firmware compromise playbook with reflash/board-replacement path

## 11. References

- NIST SP 800-193, Platform Firmware Resiliency Guidelines
- NIST SP 800-147, BIOS Protection Guidelines
- Microsoft Learn: Windows SMM Security Mitigations Table (WSMT) specification; System Guard Secure Launch and SMM protection; Secured-core PC requirements
- TianoCore EDK2 documentation: Standalone MM, SmmMemLib
- CHIPSEC project documentation
- LVFS / fwupd Host Security ID (HSI) specification
- Intel and AMD platform security white papers (BIOS Guard, SMM Supervisor)
