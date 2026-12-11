# Bootloader attacks (defeating secure boot)

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [UEFI / BIOS implants](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Cold boot attacks](../04-firmware-hardware/06-cold-boot-attacks.md), [Rootkit](../11-malware-endpoint/04-rootkit.md)
> **Standards:** CWE-347 (Improper Verification of Cryptographic Signature) / MITRE ATT&CK T1542.003 (Pre-OS Boot: Bootkit)

## 1. Summary

Bootloader attacks subvert the Secure Boot chain — via a vulnerable but still-trusted signed bootloader, a verification flaw, or abused signing keys — to run unsigned code before the OS and defeat every protection above it. BlackLotus (CVE-2023-24932) showed this works against fully patched Windows if revocations are not applied. The most important control is **keeping the UEFI revocation list (dbx/SBAT) current and binding disk encryption to boot measurements with a pre-boot PIN**, so a tampered chain cannot unlock data.

## 2. How the attack works

The attacker targets the chain that verifies each boot stage — exploiting a signature-check flaw, a vulnerable signed component, or misconfiguration — to load unsigned code early in boot and undermine every protection layered above it.

Secure Boot verifies each stage's signature before handing off, so attackers look for the weakest link: a vulnerability in a signed bootloader or shim, a flaw in the signature-verification logic, or a leaked/abused signing key. Once unsigned code runs early, it can patch later stages in memory and present a clean appearance to anything that checks afterward. Vulnerable-but-signed bootloaders are a recurring problem because revoking them risks bricking legitimate systems.

Common weak links, conceptually:
- **Rollback to a vulnerable signed binary:** an older, signed boot manager or shim that has a known bug is placed on the EFI System Partition; it still validates against db unless revoked in dbx/SBAT.
- **Boot configuration tampering:** editable kernel command line or boot menu (e.g. no GRUB password) lets an attacker drop to a shell or disable security modules.
- **Key mismanagement:** leaked OEM/platform keys or a permissive MOK enrollment.
- **Unprotected initrd/command line:** components outside the signature scope modified on disk.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker gains admin or physical access"] --> A2["Place vulnerable signed bootloader on ESP"]
    A2 --> A3["Firmware validates it against db"]
    A3 --> A4["Exploit flaw to run unsigned code"]
    A4 --> A5["Patch kernel or disable OS protections"]
    A5 --> A6["Unlock disk and persist"]

    C1["dbx and SBAT revocation current"] -.blocks.-> A3
    C2["Firmware password and locked boot order"] -.blocks.-> A1
    C3["Signed UKI covering kernel initrd cmdline"] -.blocks.-> A5
    C4["TPM plus PIN bound to PCR 7 and 11"] -.blocks.-> A6
    C5["HSM-held signing keys and rotation"] -.blocks.-> A4

    D1["PCR 7 attestation drift"] -.detects.-> A4
    D2["Unexpected BitLocker recovery or LUKS unseal failure"] -.detects.-> A6
    D3["Secure Boot update status errors"] -.detects.-> C1
```

## 4. Threat model

- **Preconditions:** Write access to the EFI System Partition (local admin) or physical access to boot alternate media; a trusted-but-vulnerable boot component not yet revoked on the target; or an unprotected boot configuration. TPM-only disk encryption without PIN makes data unlock automatic once boot is subverted.
- **Assets at risk / impact:** OS integrity (kernel code integrity, HVCI, EDR, LSA protection can be disabled), disk-encryption keys, credentials, stealthy persistence across OS reinstall if the ESP is not wiped.
- **Affected environments:** Windows (Boot Manager), Linux (shim, GRUB2, systemd-boot), dual-boot systems, VMs with UEFI Secure Boot, servers using PXE/HTTP boot.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Firmware | Secure Boot enabled; dbx up to date | Prevent | P1 |
| OS (Windows) | CVE-2023-24932 / KB5025885 mitigations applied in staged order | Prevent | P1 |
| OS (Linux) | shim/GRUB with current SBAT generation; dbx via fwupd | Prevent | P1 |
| Boot config | GRUB superuser password; locked boot order; external/network boot disabled | Prevent | P1 |
| Disk | BitLocker TPM+PIN / LUKS2 TPM2 bound to PCR 7 (+11) | Prevent | P1 |
| Boot image | Signed Unified Kernel Images with PCR 11 policy | Prevent | P2 |
| Keys | db/KEK/MOK signing keys in HSM, rotation/revocation procedure | Prevent | P2 |
| Monitoring | Attestation of PCR 7, BitLocker recovery events, Secure Boot update status | Detect | P1 |
| Response | ESP rebuild, key rotation, reimage playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Report Secure Boot state fleet-wide (`Confirm-SecureBootUEFI`, `mokutil --sb-state`).
- Check dbx/SBAT currency: fwupd reports dbx version (`fwupdmgr get-devices` lists "UEFI dbx"); on Linux check SBAT with `mokutil --list-sbat-revocations` where supported.
- On Windows, record the status of the KB5025885 mitigation stages (registry `HKLM\SYSTEM\CurrentControlSet\Control\Secureboot`).
- Identify devices with TPM-only BitLocker/LUKS (no PIN) and unprotected GRUB.
- Find who holds any custom Secure Boot keys and how they are stored.
- Look for: Secure Boot off, Setup Mode, outdated dbx, external boot allowed, missing GRUB password, TPM-only protectors on high-risk devices.

### Phase 2 — Implement

1. **Keep revocation current.** Linux: apply the UEFI dbx through `fwupdmgr update` and use a shim/GRUB with current SBAT generation numbers. Windows: apply the BlackLotus (CVE-2023-24932) Secure Boot mitigations in Microsoft's staged order (KB5025885; controlled via the `AvailableUpdates` value under `HKLM\SYSTEM\CurrentControlSet\Control\Secureboot`). Follow Microsoft's published bit values and sequence exactly; update bootable recovery media before applying revocations.
2. **Protect boot configuration.** Set a GRUB superuser password (`grub2-setpassword` / `password_pbkdf2` in GRUB config) so the kernel command line cannot be edited. Lock boot order and disable external/network boot in firmware; set a firmware admin password.
3. **Use signed Unified Kernel Images** (systemd-stub plus `systemd-measure`/`ukify` for PCR 11 policies) so the kernel, initrd and command line are covered by one signature and one measurement.
4. **Bind disk encryption to boot measurements with a pre-boot PIN.** BitLocker: GPO "Require additional authentication at startup" (TPM + PIN) and the PCR 7/11 validation profile. Linux: LUKS2 enrolled via `systemd-cryptenroll` against PCR 7 (plus PCR 11 for UKIs).
5. **Protect signing keys.** If you sign your own boot components, keep db/KEK/MOK signing keys in an HSM, and rotate and revoke them through a documented procedure.

Add a TPM+PIN protector (after enabling the GPO above):

```powershell
manage-bde -protectors -add C: -TPMAndPIN
manage-bde -protectors -get C:
```

GRUB password (RHEL/Fedora style):

```bash
sudo grub2-setpassword            # writes /boot/grub2/user.cfg with a PBKDF2 hash
sudo grub2-mkconfig -o /boot/grub2/grub.cfg
# Debian/Ubuntu: add to /etc/grub.d/40_custom
#   set superusers="bootadmin"
#   password_pbkdf2 bootadmin grub.pbkdf2.sha512.10000.<hash from grub-mkpasswd-pbkdf2>
```

LUKS2 TPM2 enrollment with PIN:

```bash
sudo systemd-cryptenroll /dev/nvme0n1p3 \
  --tpm2-device=auto --tpm2-pcrs=7 --tpm2-with-pin=yes
# /etc/crypttab entry: luks-root UUID=<uuid> none tpm2-device=auto
sudo systemd-cryptenroll /dev/nvme0n1p3     # list enrolled tokens
```

Build a signed UKI (example):

```bash
ukify build --linux=/boot/vmlinuz --initrd=/boot/initrd.img \
  --cmdline="root=UUID=<uuid> ro lockdown=integrity" \
  --secureboot-private-key=db.key --secureboot-certificate=db.crt \
  --pcr-private-key=pcr.key --pcr-public-key=pcr.pub \
  --output=/efi/EFI/Linux/os.efi
```

(In production, the private keys referenced above should be HSM-backed via the signing tool's PKCS#11/engine support, not files on disk.)

### Phase 3 — Roll out

- **Pilot:** IT ring per hardware model. Validate boot, recovery media, PXE imaging, dual-boot, and vendor diagnostics after dbx/SBAT and KB5025885 stages.
- **Broad:** expand in rings; KB5025885 revocations are hard to reverse — do not advance a stage until the previous ring is clean.
- **Enforce:** require TPM+PIN via GPO/Intune on laptops; enforce attestation-based Conditional Access.
- **Compatibility risks:** old boot media and recovery USBs stop booting after revocation; some option ROMs or third-party bootloaders signed by revoked certs fail; PIN adds user friction and needs help-desk recovery key escrow.
- **Rollback:** dbx entries cannot normally be removed without clearing Secure Boot keys to defaults; plan for re-imaging affected units rather than rolling back. Escrow BitLocker recovery keys (Entra ID/AD) and LUKS recovery keys before changing protectors.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| dbx/SBAT and KB5025885 staged deployment | Endpoint engineering | L |
| GRUB password, boot order lock, firmware password | Endpoint / Linux platform team | M |
| TPM+PIN / LUKS TPM2 enrollment and key escrow | Endpoint engineering | M |
| UKI signing pipeline and HSM key custody | Platform security / PKI | L |
| Detections and attestation | SOC / security engineering | M |

## 7. Verification and testing

- `mokutil --sb-state` and `bootctl status` (Linux), or `Confirm-SecureBootUEFI` and `manage-bde -status` (Windows), show Secure Boot enabled and the intended protectors.
- fwupd or Windows reports the dbx/SBAT update as installed; Windows Secureboot registry shows expected mitigation stage.
- `manage-bde -protectors -get C:` lists "TPM And PIN"; `systemd-cryptenroll <dev>` lists a tpm2 token with PIN.
- Attempting to edit the GRUB entry on a test unit prompts for credentials.
- In an authorized, in-scope lab, boot a test unit with a known-revoked bootloader and confirm firmware refuses it; change PCR-relevant config on a test unit and confirm BitLocker/LUKS demands recovery.
- CI for UKI builds: verify signature (`sbverify --cert db.crt os.efi`) before publishing.

## 8. Detection and monitoring

**Log sources:** Microsoft-Windows-BitLocker/BitLocker-Management log, Windows System log (Secure Boot update status from the TPM/Secure Boot servicing components), Intune DHA, Keylime, systemd journal (cryptsetup/systemd-cryptsetup unseal failures), MDM recovery-key retrieval audit.

**Key signals:**
- Unexpected BitLocker recovery events or LUKS TPM unseal failures — both mean boot measurements changed.
- PCR 7 attestation drift (Secure Boot policy changed).
- Secure Boot update-status errors in the Windows System log.
- Recovery key retrieval by help desk without a ticket.
- New or modified files in the EFI System Partition outside servicing.

Example Sigma rule (recovery-key retrieval spikes / boot tampering indicators, adapt log source to your BitLocker channel):

```yaml
title: Unexpected BitLocker recovery on endpoint
logsource:
  product: windows
  service: bitlocker-management   # Microsoft-Windows-BitLocker/BitLocker-Management
detection:
  keywords:
    - 'recovery'
  condition: keywords
fields: [ComputerName, Message]
falsepositives:
  - Planned firmware or BIOS updates without BitLocker suspension
  - Hardware repair (motherboard/TPM replacement)
level: high
```

**Expected false positives:** firmware updates applied without `Suspend-BitLocker`, docking-station boot order changes, TPM clears during repair, new kernels with changed PCR 11 policy.

## 9. Incident response playbook

1. **Triage:** confirm recovery/unseal/attestation event; check change and repair tickets; collect the TPM measured-boot log and ESP file listing with hashes.
2. **Contain:** isolate the host; block it via Conditional Access; do not release the recovery key to the user until integrity is assessed.
3. **Investigate:** compare ESP binaries to known-good vendor hashes; check for revoked or unknown bootloaders, modified BCD/GRUB config, new MOK enrollments (`mokutil --list-enrolled`).
4. **Eradicate:** rebuild the ESP from trusted media; reapply dbx/SBAT; if firmware compromise is suspected, follow the firmware implant playbook (out-of-band reflash).
5. **Recover:** reimage the OS, rotate the disk-encryption recovery key and user credentials, re-enroll attestation.
6. **Lessons learned:** determine why the vulnerable component was trusted (stage not applied, missing PIN, external boot allowed); close the fleet-wide gap.

## 10. Implementation checklist

- [ ] Secure Boot enabled fleet-wide and reported by MDM
- [ ] UEFI dbx current on all devices (fwupd / Windows)
- [ ] KB5025885 / CVE-2023-24932 stages applied and recovery media updated
- [ ] shim/GRUB at current SBAT generation
- [ ] GRUB superuser password set; firmware password set
- [ ] External and network boot disabled except on imaging stations
- [ ] BitLocker TPM+PIN (or LUKS2 TPM2+PIN) on laptops; recovery keys escrowed
- [ ] UKIs signed in CI with HSM-held keys; signature verified before release
- [ ] Attestation alert on PCR 7 drift active
- [ ] SIEM alert on unexpected BitLocker recovery / LUKS unseal failure active
- [ ] IR playbook covers ESP rebuild and key rotation

## 11. References

- Microsoft KB5025885: How to manage the Windows Boot Manager revocations for Secure Boot changes associated with CVE-2023-24932
- NSA Cybersecurity Information Sheet: BlackLotus Mitigation Guide
- NSA: UEFI Secure Boot Customization
- shim SBAT documentation (rhboot/shim "SBAT.md")
- systemd documentation: systemd-cryptenroll, ukify, systemd-measure, systemd-stub
- Microsoft Learn: BitLocker Group Policy settings; BitLocker countermeasures
- UAPI Group: Unified Kernel Image specification
- NIST SP 800-193, Platform Firmware Resiliency Guidelines
- MITRE ATT&CK T1542.003 Bootkit
