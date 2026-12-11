# UEFI / BIOS implants and firmware rootkits

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Bootloader attacks](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [SMM attacks](../04-firmware-hardware/07-system-management-mode-smm-attacks.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Rootkit](../11-malware-endpoint/04-rootkit.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)
> **Standards:** CWE-1233 (Security-Sensitive Hardware Controls with Missing Lock Bit Protection), CWE-1326 (Missing Immutable Root of Trust in Hardware) / MITRE ATT&CK T1542.001 (Pre-OS Boot: System Firmware), T1495 (Firmware Corruption)

## 1. Summary

A firmware implant is malicious code written into the SPI flash that holds a machine's UEFI/BIOS. It runs before the OS with the highest privilege, survives OS reinstalls and even disk replacement, and is invisible to most endpoint tooling. The control that matters most is a **hardware root of trust that verifies firmware before it runs (Intel Boot Guard / AMD Platform Secure Boot, or OEM self-healing BIOS), combined with locked SPI flash and measured boot with remote attestation**.

## 2. How the attack works

The firmware that initializes the machine runs before the OS and with high privilege. An attacker who writes malicious code into the firmware flash gains control that survives OS reinstalls and disk wipes, and that most endpoint tools cannot see.

The implant lives in the SPI flash chip that holds the platform firmware, so it executes in the earliest, most privileged phase and can re-infect the OS on every boot — some implants even rewrite themselves into a fresh OS install from firmware. Real-world examples (LoJax, MoonBounce, BlackLotus) survive disk replacement and, in the case of bootkits that target the boot chain, can disable OS security features before they load. Firmware persistence is prized precisely because most endpoint tooling never inspects below the OS.

Typical ways the flash gets written, conceptually:
- From the running OS with kernel privileges, when the platform has left flash write protection unlocked (BIOS_CNTL / Protected Range / FLOCKDN not set).
- Through a vulnerable or unsigned firmware update path.
- Through SMM vulnerabilities that let code write flash from the most privileged CPU mode.
- Physically, by reprogramming the SPI chip with a clip during transit or an unattended moment (supply chain or evil maid).

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker gains kernel or physical access"] --> A2["Attempt write to SPI flash BIOS region"]
    A2 --> A3["Malicious DXE driver or modified firmware volume stored"]
    A3 --> A4["Implant runs at next boot before OS"]
    A4 --> A5["Implant drops or re-infects OS payload"]
    A5 --> A6["Persistence across reinstall and disk swap"]

    C1["SPI lock bits: BLE, SMM_BWP, PR0-PR4, FLOCKDN"] -.blocks.-> A2
    C2["Signed-only firmware update channel"] -.blocks.-> A2
    C3["Boot Guard / AMD PSB / self-healing BIOS verifies firmware"] -.blocks.-> A4
    C4["Secure Boot plus OS code integrity"] -.blocks.-> A5
    C5["Physical access control and tamper-evident seals"] -.blocks.-> A1

    D1["Measured boot: PCR0 and PCR2 change"] -.detects.-> A4
    D2["Remote attestation: Keylime or Intune DHA"] -.detects.-> D1
    D3["EDR UEFI scanner and firmware hash compare"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Either (a) kernel/administrator code execution on a platform where flash write protection is not locked or the update path is unsigned or vulnerable, (b) an exploitable SMM handler, or (c) physical access to the board to reflash the SPI chip. Absence of a hardware-verified boot root of trust makes the implant execute undetected.
- **Assets at risk / impact:** Complete, persistent control of the host below the OS; ability to disable Secure Boot, EDR, and OS security features; credential and disk-key theft; re-infection after remediation; potential bricking (T1495).
- **Affected environments:** x86 laptops, desktops and servers with UEFI firmware (Intel and AMD); server BMC firmware is a related surface; virtual machines with emulated UEFI (OVMF) are affected at the hypervisor-controlled NVRAM level.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware | Intel Boot Guard / AMD Platform Secure Boot (OEM-fused) | Prevent | P1 |
| Firmware | SPI flash lock bits set (BLE, SMM_BWP, PRx, FLOCKDN) | Prevent | P1 |
| Firmware | OEM self-healing/verification (HP Sure Start, Dell SafeBIOS BIOS Verification, Lenovo ThinkShield) | Prevent / Detect | P1 |
| Firmware | Supervisor/admin password; Secure Boot in User Mode | Prevent | P1 |
| Process | Signed vendor update channels only (LVFS, Windows Update, OEM tools) | Prevent | P1 |
| Boot | Measured boot + remote attestation of PCRs 0–7 | Detect | P1 |
| Endpoint | Defender for Endpoint UEFI scanner or firmware-integrity product | Detect | P2 |
| Inventory | Golden hashes of vendor firmware images per model/version | Detect | P2 |
| Physical | Supply-chain controls, tamper-evident seals, chassis intrusion | Prevent / Detect | P2 |
| Response | Reflash-from-known-good / hardware replacement playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every model and firmware version (`fwupdmgr get-devices`, `dmidecode -t bios`, Intune/ConfigMgr hardware inventory, OEM management consoles).
- For each model, record whether Boot Guard / AMD PSB is fused, which OEM self-healing feature exists, and whether it is enabled.
- Run read-only CHIPSEC checks on one representative unit per model to confirm flash lock state.
- Record Secure Boot state, Setup/User Mode, and whether an admin password is set (OEM BIOS management tools can report this).
- Identify devices that are out of vendor firmware support; these cannot be fully protected and need a replacement plan.
- Look for: BIOS_CNTL BIOSWE settable, FLOCKDN clear, Protected Ranges not covering the BIOS region, Secure Boot off or in Setup Mode, firmware older than the latest vendor security advisory.

### Phase 2 — Implement

1. **Firmware settings (per model, ideally via OEM management tool):** set the supervisor/admin password, keep Secure Boot enabled in User Mode, disable boot from external media, and enable the vendor's flash-protection and self-healing features (Intel Boot Guard / AMD Platform Secure Boot where OEM-fused; HP Sure Start, Dell SafeBIOS / BIOS Verification, Lenovo ThinkShield self-healing BIOS).
2. **Confirm SPI flash locks** are set by the platform: BIOS_CNTL BLE/SMM_BWP (BIOSWE cleared), SPI Protected Range registers (PR0–PR4) covering the BIOS region, and FLOCKDN set. If a model fails, update firmware; if still failing, escalate to the OEM.
3. **Signed update delivery only:** `fwupdmgr refresh && fwupdmgr update` (LVFS) on Linux; Windows Update / vendor tools (Dell Command | Update, HP Image Assistant, Lenovo System Update) on Windows.
4. **Measured boot plus remote attestation:** on Windows, Intune compliance with Device Health Attestation (require Secure Boot, BitLocker, code integrity) and System Guard Secure Launch; on Linux, Keylime or equivalent verifying TPM PCRs 0–7 against a golden baseline.
5. **Firmware scanning:** turn on Microsoft Defender for Endpoint's built-in UEFI scanner (or a dedicated firmware-integrity product) and keep a known-good hash of each model's vendor firmware image.

Read-only platform checks with CHIPSEC (run as root on a test unit first):

```bash
chipsec_main -m common.bios_wp      # BIOS region write protection
chipsec_main -m common.spi_lock     # SPI controller configuration lock (FLOCKDN)
chipsec_main -m common.secureboot.variables
fwupdmgr security                    # Linux Host Security ID (HSI) report
```

Capture a PCR baseline on a known-good unit for attestation policy (Linux, tpm2-tools):

```bash
# Record SHA-256 PCRs 0-7 from a freshly provisioned golden unit
tpm2_pcrread sha256:0,1,2,3,4,5,6,7 -o golden-pcrs.bin
tpm2_pcrread sha256:0,1,2,3,4,5,6,7 > golden-pcrs.txt
# Store per model + firmware version; feed into Keylime/attestation policy
```

Windows compliance checks to wire into a configuration baseline (PowerShell):

```powershell
Confirm-SecureBootUEFI                       # True when Secure Boot is on
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
  -ClassName Win32_DeviceGuard |
  Select-Object SecurityServicesRunning, VirtualizationBasedSecurityStatus
Get-Tpm | Select-Object TpmPresent, TpmReady
```

Intune: create a compliance policy under Device Health requiring "Secure Boot enabled", "BitLocker", and "Code integrity", and use Conditional Access to block non-compliant devices from corporate resources.

### Phase 3 — Roll out

- **Pilot:** one or two units per model in IT. Apply firmware update, settings, and attestation enrollment. Confirm no boot failures, docking/peripheral regressions, or BitLocker recovery storms (suspend BitLocker for one reboot before firmware updates: `Suspend-BitLocker -RebootCount 1`).
- **Broad:** staged rings (10% → 50% → 100%) per model; monitor help-desk tickets and attestation failure rates.
- **Enforce:** turn Conditional Access / attestation-based access gating from report-only to enforce once failure rates are explained.
- **Compatibility risks:** firmware updates can reset settings or change PCR values (expected attestation drift); admin passwords complicate repair workflows (escrow them in the OEM tool or a vault); old models may lack Boot Guard.
- **Rollback:** OEM tools allow firmware rollback only if rollback protection permits; keep previous firmware approved only until the new version is validated. Never roll back past a security fix.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Model/firmware inventory and CHIPSEC assessment | Endpoint engineering | M |
| Firmware settings and admin password via OEM tooling | Endpoint engineering | M |
| Firmware update pipeline (LVFS / OEM tools) | Endpoint engineering | M |
| Attestation (Intune DHA / Keylime) and PCR baselines | Security engineering | L |
| SIEM detections and alert routing | SOC / detection engineering | S |
| Procurement and supply-chain requirements | Procurement + security architecture | S |

## 7. Verification and testing

- CHIPSEC `common.bios_wp` and `common.spi_lock` report PASSED on every model.
- `fwupdmgr security` reaches the target HSI level (for example HSI:2 or higher) on Linux.
- `mokutil --sb-state` (Linux) or `Confirm-SecureBootUEFI` / msinfo32 "Secure Boot State: On" (Windows) are true across the fleet; report coverage percentage from MDM.
- Intune Device Health Attestation shows compliant; Keylime agents show "Get Quote" success with no policy failures.
- Firmware versions in inventory match the approved list and vendor hashes.
- Defender for Endpoint shows the UEFI scanner active (device health / security recommendations).
- In an authorized, in-scope lab test, simulate unexpected firmware change (e.g., flash a different signed vendor version on a test unit) and confirm attestation flags the PCR change and the alert reaches the SOC.

## 8. Detection and monitoring

**Log sources:** Keylime verifier logs, Intune Device Health Attestation/compliance reports, Defender for Endpoint alerts, fwupd/LVFS logs, OEM management consoles (HP Sure Start events, Dell BIOS Verification events), Windows System log (firmware/Secure Boot events), MDM firmware version inventory.

**Key signals:**
- PCR0 (firmware code) or PCR2 (option ROMs) changes without a matching planned update.
- Secure Boot turned off, or switched into Setup Mode.
- Firmware version change outside a change window or not on the approved list.
- OEM self-healing event (firmware recovered from golden copy) — always investigate.
- EDR UEFI scanner detection.

Example alert (Splunk SPL, field names illustrative — map to your attestation feed):

```spl
index=attestation sourcetype=keylime:verifier
  (failure_type="pcr_mismatch" AND (pcr=0 OR pcr=2))
| lookup approved_firmware_changes host OUTPUT change_id
| where isnull(change_id)
| stats latest(_time) as last_seen values(pcr) as pcrs by host
| eval severity="critical"
```

**Expected false positives:** planned firmware updates not registered in the change lookup, option ROM changes from swapped GPUs/NICs (PCR2), CMOS resets, motherboard replacements by repair vendors.

## 9. Incident response playbook

1. **Triage:** confirm the signal (attestation failure, scanner detection, self-healing event). Correlate with change records and repair tickets. Pull firmware version, PCR log (`tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements` on Linux or the Windows measured-boot logs) and compare to baseline.
2. **Contain:** isolate the host from the network via EDR; revoke its device certificates and tokens; block it via Conditional Access. Do not just reimage — OS reinstall does not remove firmware implants.
3. **Preserve evidence:** where possible, dump the SPI flash (with an authorized hardware programmer or CHIPSEC read-only dump) and hash it; preserve the TPM event log.
4. **Eradicate:** reflash firmware from the vendor's signed image using an out-of-band method (hardware programmer or OEM recovery), or replace the motherboard. Treat the device as untrusted if the platform lacks a hardware root of trust; prefer replacement.
5. **Recover:** reprovision OS from trusted media, re-enroll attestation baselines, rotate credentials and disk-encryption keys used on the device.
6. **Lessons learned:** determine the write path (unlocked flash, update tool, SMM bug, physical); check the same model fleet-wide for that condition; update procurement requirements and detection coverage.

## 10. Implementation checklist

- [ ] Inventory of models, firmware versions, and root-of-trust capability completed
- [ ] CHIPSEC `bios_wp` and `spi_lock` PASS on every model
- [ ] Firmware admin password set and escrowed for all devices
- [ ] Secure Boot enabled in User Mode; external boot disabled
- [ ] OEM self-healing / BIOS verification enabled where available
- [ ] Firmware updates delivered only via signed vendor channels
- [ ] Golden firmware hashes and PCR baselines stored per model/version
- [ ] Intune DHA or Keylime attestation enforced via access policy
- [ ] EDR UEFI scanner enabled and reporting
- [ ] SIEM alert for unplanned PCR0/PCR2 changes and self-healing events live
- [ ] IR playbook includes out-of-band reflash/replacement, not just reimage
- [ ] Procurement requires Boot Guard/PSB and vendor firmware support lifetime

## 11. References

- NIST SP 800-147, BIOS Protection Guidelines
- NIST SP 800-193, Platform Firmware Resiliency Guidelines
- NIST SP 800-155 (draft), BIOS Integrity Measurement Guidelines
- NSA Cybersecurity Information: UEFI Secure Boot Customization; Mitigating the BlackLotus bootkit
- CHIPSEC project documentation
- LVFS / fwupd documentation, Host Security ID (HSI) specification
- Microsoft Learn: Device Health Attestation; System Guard Secure Launch; Microsoft Defender for Endpoint UEFI scanner
- Keylime project documentation
- TCG PC Client Platform Firmware Profile Specification (PCR usage)
- MITRE ATT&CK T1542.001 System Firmware
