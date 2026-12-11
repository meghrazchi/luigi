# Evil maid attack

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Bootloader attacks (defeating secure boot)](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [UEFI / BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Cold boot attacks](../04-firmware-hardware/06-cold-boot-attacks.md), [DMA attacks](../04-firmware-hardware/05-dma-attacks.md), [BadUSB / malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md), [Keylogger](../11-malware-endpoint/05-keylogger.md)
> **Standards:** CWE-1263 (Improper Physical Access Control) / MITRE ATT&CK T1542.003 (Pre-OS Boot: Bootkit), T1200 (Hardware Additions), T1056.001 (Input Capture: Keylogging)

## 1. Summary

An evil maid attack uses brief, unsupervised physical access to an unattended device — classically a laptop left in a hotel room — to tamper with its boot chain or hardware so the disk-encryption secret is captured the next time the owner unlocks it. It defeats full-disk encryption without breaking the cryptography. The most important control is TPM-sealed disk keys bound to Secure Boot measurements plus a PIN, so a tampered boot chain cannot unseal the key and a fake prompt cannot capture a usable secret, reinforced by locked firmware and attestation.

## 2. How the attack works

An attacker with brief, unsupervised physical access to an unattended device tampers with it, for instance by altering the bootloader or installing a hardware keylogger, to capture the disk-encryption passphrase or keys the next time the owner uses it.

A classic evil-maid attack modifies the pre-boot environment so a trojaned prompt records the passphrase, and the attacker returns later to collect it (or the implant exfiltrates it once the OS is online). Hardware variants add an interposer or an inline keylogger between keyboard and mainboard. Related variants include booting external media to modify the unencrypted boot partition, and swapping the device for a look-alike that relays the entered passphrase.

The attack defeats full-disk encryption not by breaking the crypto but by capturing the secret at the moment of entry. Its two visits (tamper, then collect) give defenders two chances: detect tampering before the owner types anything, and ensure that whatever is typed is useless without an untampered boot chain.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Device left unattended"] --> A2["Attacker opens or boots device"]
    A2 --> A3["Bootloader modified or keylogger implanted"]
    A3 --> A4["Owner returns and enters PIN or passphrase"]
    A4 --> A5["Secret captured by implant"]
    A5 --> A6["Attacker returns or implant exfiltrates, disk decrypted"]

    C1["Physical custody and tamper-evident seals"] -.blocks.-> A2
    C2["Firmware password, no external boot, Secure Boot"] -.blocks.-> A3
    C3["TPM sealing to PCR 7 and 11 with PIN"] -.blocks.-> A6
    C4["tpm2-totp or attestation check before typing"] -.blocks.-> A4
    C5["Device Health Attestation and conditional access"] -.blocks.-> A6

    D1["Detect: BitLocker recovery or TPM unseal failure"] -.detects.-> A3
    D2["Detect: chassis intrusion and new HID event 6416"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:**
  - Unsupervised physical access to the device for minutes, typically while it is powered off or asleep.
  - A writable pre-boot environment (unsigned or unmeasured bootloader, external boot permitted, no firmware password) or an opportunity to fit a hardware implant.
  - The owner later enters the disk secret on the tampered device without verifying its integrity.
- **Assets at risk / impact:** disk-encryption passphrase/PIN and key, everything on the disk, credentials typed after boot (via keylogger), and a persistent foothold on the device.
- **Affected environments:** laptops of travelling staff and executives, devices in hotels, border crossings, shared offices, kiosks; Windows (BitLocker), Linux (LUKS), macOS (FileVault on Intel; Apple silicon has stronger boot integrity).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Disk encryption | TPM-sealed key bound to PCR 7/11 (Windows) or PCR 7 (Linux) plus PIN | Prevent | P1 |
| Firmware | Supervisor password, USB/external/network boot disabled, Secure Boot in User Mode | Prevent | P1 |
| Firmware | Chassis-intrusion detection enabled | Detect | P2 |
| User verification | tpm2-totp or System Guard attestation shown before PIN entry | Detect | P2 |
| MDM | Device Health Attestation + conditional access on Secure Boot, BitLocker, code integrity | Prevent/Detect | P1 |
| Hardware | Secured-core PCs; Kernel DMA Protection | Prevent | P2 |
| Physical/operational | Custody rules, tamper-evident seals photographed, loaner travel laptops | Prevent/Detect | P2 |
| Monitoring | BitLocker recovery, TPM unseal failures, chassis intrusion, new HID devices | Detect | P1 |
| Process | Suspected-tamper playbook (quarantine, reimage, reflash) | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory protector type and PCR binding on each device (`manage-bde -protectors -get C:`, `systemd-cryptenroll <device>`); flag passphrase-only or TPM-only setups.
- Check Secure Boot state (`Confirm-SecureBootUEFI` on Windows, `mokutil --sb-state` on Linux).
- Export firmware settings with Dell Command | Configure, HP BCU or Lenovo Think BIOS Config; confirm password, boot-device restrictions, intrusion detection.
- Identify high-risk user groups (frequent travellers, executives, staff visiting high-risk countries).

### Phase 2 — Implement

1. **Seal disk keys to boot measurements and require a PIN.** Windows: BitLocker TPM+PIN with PCR 7/11 validation (GPO "Require additional authentication at startup"; on UEFI with Secure Boot, BitLocker uses PCR 7 and 11 by default). Linux: LUKS2 with a TPM2+PIN token. A modified bootloader then can't unseal the key, and a fake prompt can't capture a key the TPM still holds.

```bash
# Linux: enroll a TPM2 + PIN unlock bound to Secure Boot policy (PCR 7)
systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 --tpm2-with-pin=yes /dev/nvme0n1p3
systemd-cryptenroll /dev/nvme0n1p3     # list enrolled tokens to confirm
```

```ini
# /etc/crypttab entry using the TPM2 token
cryptroot  UUID=<luks-uuid>  none  tpm2-device=auto,discard
```

2. **Let the user check the machine is genuine before typing anything:** tpm2-totp displays a TOTP code at boot that only an unmodified, measured boot chain can unseal; the user compares it with their authenticator app. On Windows, Secured-core / System Guard attestation provides fleet-side assurance.
3. **Lock the firmware:** set a supervisor password, disable USB, external and network boot, enable chassis-intrusion detection, and turn on Secure Boot in User Mode. Script with the OEM tool, for example:

```bat
REM Dell Command | Configure (cctk) sketch; confirm option names with
REM "cctk -h" for your model and version. Disable USB/external boot with
REM the boot-device options your model exposes.
cctk --setuppwd=<from-vault>
cctk --chasintrusion=SilentEnable --valsetuppwd=<from-vault>
cctk --secureboot=Enabled --valsetuppwd=<from-vault>
```

   Retrieve firmware passwords from a secrets vault at run time; never store them in scripts.
4. **Enforce posture with MDM:** Intune compliance policy requiring BitLocker, Secure Boot and code integrity through Device Health Attestation, plus a conditional access policy that blocks non-compliant devices from corporate resources.
5. **Enable Kernel DMA Protection** and prefer Secured-core hardware for high-risk users to close DMA-based variants.
6. **Operational controls:** issue travel laptops with tamper-evident seals over screws and ports, photograph the seal pattern, and inspect the seals on return. Users keep devices on their person or in a safe; for high-risk travel, issue loaner devices that are reimaged on return.

### Phase 3 — Roll out

- **Pilot:** executives and frequent travellers; validate PIN entry, tpm2-totp usability and recovery-key escrow.
- **Broad:** all laptops via Intune/GPO and OEM tooling; firmware passwords rolled out per model.
- **Enforce:** conditional access blocks devices failing attestation; travel policy mandates seals and inspection.
- **Compatibility risks:** firmware updates change PCR values and trigger BitLocker recovery unless BitLocker is suspended for the update; Linux kernel/bootloader updates require re-sealing if PCRs other than 7 are bound; disabled USB boot complicates reimaging (use network boot from a controlled server or temporary unlock with the supervisor password).
- **Rollback:** recovery keys escrowed in Entra ID/AD or a secrets vault; PIN protector removable after confirming other protectors.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| TPM+PIN with PCR binding | Endpoint engineering | M |
| Firmware lock scripts per OEM | Endpoint engineering | M |
| tpm2-totp / attestation user workflow | Endpoint engineering, security awareness | M |
| Intune compliance and conditional access | Identity / endpoint security | S |
| Travel policy, seals and inspection | Physical security / IT operations | S |
| Monitoring and playbook | SOC / incident response | S |

## 7. Verification and testing

- `manage-bde -protectors -get C:` shows a TPM And PIN protector with PCR validation profile 7, 11; `systemd-cryptenroll <device>` lists a tpm2 token with PIN.
- `Confirm-SecureBootUEFI` returns True; `mokutil --sb-state` reports SecureBoot enabled.
- Export BIOS settings with the vendor tool and confirm the password, boot-order lock and intrusion detection are set.
- Intune compliance reports show Device Health Attestation passing for BitLocker, Secure Boot and code integrity.
- Lab test: on a pilot device, change a boot component (for example toggle Secure Boot or alter the boot order with authorization) and confirm the TPM refuses to unseal and BitLocker/LUKS falls back to recovery; confirm tpm2-totp stops displaying the expected code.
- Authorized, in-scope physical red-team exercise against a seeded travel laptop to test seals, inspection and detection.

## 8. Detection and monitoring

Log sources: BitLocker-API and BitLocker management event logs (recovery-mode entries), Linux journal from systemd-cryptsetup (TPM unseal failures), firmware log / BMC SEL (chassis intrusion), Windows Security log (event 6416 new external device recognized, requires "Audit PnP Activity"), Intune attestation results.

```kql
// New keyboard-class devices on laptops shortly after a BitLocker recovery boot
let recovery = Event
  | where Source has "BitLocker" and RenderedDescription has "recovery"
  | project RecoveryTime = TimeGenerated, Computer;
SecurityEvent
| where EventID == 6416
| where EventData has "Keyboard" or EventData has "HIDClass"
| join kind=inner recovery on Computer
| where TimeGenerated between (RecoveryTime .. (RecoveryTime + 7d))
| project TimeGenerated, Computer, RecoveryTime, EventData
```

Key signals: BitLocker recovery or LUKS TPM unseal failure after travel; chassis-intrusion entries; new USB HID devices (event 6416); attestation failure on a previously compliant device; firmware setting changes outside change windows.

Expected false positives: firmware/BIOS updates without BitLocker suspension, docking stations and new peripherals, hardware repairs, CMOS resets.

## 9. Incident response playbook

1. **Triage:** interview the user (where the device was, seal state, unexpected prompts or reboots); pull attestation, recovery and intrusion logs; photograph and compare seals.
2. **Contain:** do not unlock the device; isolate it and revoke its certificates and conditional-access trust; reset the user's credentials and disk PIN from a known-good device.
3. **Eradicate:** forensically image the disk and capture firmware (SPI) for analysis; inspect for hardware implants (keyboard cable interposers, added modules); reflash firmware from a known-good image or replace the device.
4. **Recover:** reimage, re-enroll new TPM+PIN protectors and new recovery keys, rotate any credentials entered on the device since the suspected tamper.
5. **Lessons learned:** review travel custody rules, seal procedures and whether attestation or tpm2-totp would have warned the user earlier; update training.

## 10. Implementation checklist

- [ ] TPM+PIN protectors on all laptops, bound to PCR 7/11 (Windows) or PCR 7 (Linux)
- [ ] Recovery keys escrowed and access-audited
- [ ] Secure Boot enabled in User Mode on all devices
- [ ] Firmware supervisor password set from a vault; external/network boot disabled
- [ ] Chassis-intrusion detection enabled where hardware supports it
- [ ] tpm2-totp or attestation-based integrity check for high-risk users
- [ ] Intune Device Health Attestation compliance + conditional access enforced
- [ ] Kernel DMA Protection on / Secured-core hardware for high-risk users
- [ ] Travel policy: custody, tamper-evident seals, photo record, inspection on return
- [ ] Alerts on BitLocker recovery, TPM unseal failures, chassis intrusion, event 6416 HID
- [ ] Suspected-tamper playbook tested

## 11. References

- Microsoft Learn: BitLocker countermeasures; BitLocker Group Policy settings; Device Health Attestation; Secured-core PCs
- systemd-cryptenroll, crypttab and tpm2-totp project documentation
- NIST SP 800-147, BIOS Protection Guidelines; NIST SP 800-155 (draft), BIOS Integrity Measurement Guidelines
- NIST SP 800-111, Guide to Storage Encryption Technologies for End User Devices
- TCG PC Client Platform Firmware Profile Specification (PCR usage)
- OEM BIOS configuration tool guides (Dell Command | Configure, HP BIOS Configuration Utility, Lenovo Think BIOS Config)
