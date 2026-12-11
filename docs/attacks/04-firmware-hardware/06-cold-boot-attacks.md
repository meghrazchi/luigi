# Cold boot attacks

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [DMA attacks](../04-firmware-hardware/05-dma-attacks.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Bootloader attacks (defeating secure boot)](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-316 (Cleartext Storage of Sensitive Information in Memory) / CWE-226 (Sensitive Information in Resource Not Removed Before Reuse)

## 1. Summary

A cold boot attack recovers secrets, most importantly full-disk-encryption keys, from DRAM after the machine loses power, because memory contents persist for seconds to minutes (longer when chilled). It turns a stolen running or sleeping laptop into a decrypted one without breaking any cryptography. The single most important control is to make sure keys are not in RAM when the device is unattended: pre-boot authentication (TPM+PIN) combined with hibernate/shutdown instead of sleep, backed by memory encryption and firmware RAM scrubbing.

## 2. How the attack works

DRAM retains its contents for seconds to minutes after power loss, longer when chilled. An attacker who cuts power and quickly reboots into a tiny tool — or transplants the chips — can recover encryption keys and other secrets still sitting in memory.

DRAM does not lose its contents instantly at power-off; remanence lasts seconds, extending to minutes if the chips are chilled with canned-air coolant. The attacker cuts power and immediately reboots into a minimal memory-imaging environment, or physically moves the chilled modules into a machine they control, then scans the captured image for encryption keys (whose structured key schedules are easy to recognize). This defeats full-disk encryption whose keys were sitting in RAM on a running or suspended machine.

Key points for defenders:

- The target is a device that is **powered on, locked, or in sleep (S3/modern standby)** — not one that is fully shut down or hibernated with keys removed.
- The attack needs either the ability to **boot external media** or the ability to **remove memory modules**. Soldered memory and boot locks raise the bar; memory encryption removes the value of the captured image.
- Firmware that **scrubs RAM on reset** (TCG Memory Overwrite Request) defeats the warm/cold-reboot variant but not module transplant.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Device left running, locked or asleep"] --> A2["Attacker gains physical access"]
    A2 --> A3["Power cut and fast reboot or module transplant"]
    A3 --> A4["Memory image captured"]
    A4 --> A5["Key schedule located in image"]
    A5 --> A6["Disk decrypted offline"]

    C1["Hibernate or shutdown policy, no S3 sleep"] -.blocks.-> A1
    C2["Pre-boot TPM plus PIN, keys absent until unlock"] -.blocks.-> A1
    C3["Firmware password, no USB or external boot"] -.blocks.-> A3
    C4["TCG MOR RAM scrub on unclean reset"] -.blocks.-> A4
    C5["TME or SME memory encryption"] -.blocks.-> A5
    C6["App secrets mlocked and zeroized"] -.blocks.-> A5

    D1["Detect: Kernel-Power 41 and EventLog 6008"] -.detects.-> A3
    D2["Detect: boot order change and BMC chassis intrusion"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:**
  - Physical access to a device that is running, screen-locked or suspended to RAM.
  - Disk-encryption keys (or other secrets) resident in DRAM at that moment.
  - Either a bootable external device is allowed, or memory modules are removable, and RAM is not encrypted.
- **Assets at risk / impact:** full-disk-encryption master keys (BitLocker FVEK/VMK, LUKS master key), cached credentials, SSH/TLS private keys, password-manager vaults, session tokens. Impact is full data disclosure of a lost or stolen device.
- **Affected environments:** laptops and desktops with DDR3/DDR4/DDR5 DIMMs/SO-DIMMs; servers in poorly secured locations; any OS (Windows, Linux, macOS on Intel). Apple silicon and devices with inline memory encryption are substantially more resistant.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint policy | BitLocker TPM+PIN / LUKS2 TPM2+PIN pre-boot authentication | Prevent | P1 |
| Power management | Disable S1–S3 sleep, enable hibernate or shutdown on lid close for sensitive devices | Prevent | P1 |
| Firmware | Supervisor password, disable USB/external/network boot | Prevent | P1 |
| Firmware | Intel TME / AMD SME/TSME memory encryption | Prevent | P2 |
| Firmware/OS | TCG Memory Overwrite Request (MOR) enabled | Prevent | P2 |
| Application | `mlock()` + explicit zeroization of secrets | Prevent | P2 |
| Hardware procurement | Prefer soldered memory or platforms with inline memory encryption | Prevent | P3 |
| Monitoring | Unexpected power-loss reboots, boot-order changes, chassis intrusion | Detect | P2 |
| Process | Lost/stolen device playbook with key rotation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory endpoints and their FDE protector type: on Windows, `manage-bde -protectors -get C:`; on Linux, `systemd-cryptenroll <device>` or `cryptsetup luksDump <device>`. Flag TPM-only protectors.
- Report sleep capability with `powercfg /a` and current lid/idle actions per device.
- Export firmware settings (Dell Command | Configure, HP BCU, Lenovo Think BIOS Config) and check: admin password set, external boot disabled, TME/SME setting.
- Identify which application components handle long-lived secrets in memory (agents, password managers, crypto services).

### Phase 2 — Implement

1. **Pre-boot authentication (Windows).** GPO: Computer Configuration > Administrative Templates > Windows Components > BitLocker Drive Encryption > Operating System Drives > "Require additional authentication at startup" = Enabled, "Configure TPM startup PIN" = "Require startup PIN with TPM". Then add the protector:

```powershell
# Add a TPM+PIN protector to the OS volume (prompts for PIN)
$pin = Read-Host -AsSecureString "Startup PIN"
Add-BitLockerKeyProtector -MountPoint "C:" -TpmAndPinProtector -Pin $pin
manage-bde -protectors -get C:
```

2. **Pre-boot authentication (Linux).** LUKS2 with a passphrase, or a TPM2 token with PIN:

```bash
systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 --tpm2-with-pin=yes /dev/nvme0n1p3
systemd-cryptenroll /dev/nvme0n1p3   # confirm tpm2 token listed
```

3. **Sleep policy.** GPO: Computer Configuration > Administrative Templates > System > Power Management > Sleep Settings > "Allow standby states (S1-S3) when sleeping (plugged in)" and "(on battery)" = Disabled. Enable hibernate:

```powershell
powercfg /hibernate on
powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 2   # 2 = hibernate
powercfg /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 2
powercfg /setactive SCHEME_CURRENT
```

   On Linux use suspend-to-disk with encrypted swap, or a setup that runs `cryptsetup luksSuspend` to wipe the key on suspend:

```ini
# /etc/systemd/logind.conf.d/50-hibernate.conf
[Login]
HandleLidSwitch=hibernate
HandleLidSwitchExternalPower=hibernate
```

4. **Memory encryption.** Enable Intel Total Memory Encryption or AMD SME/TSME in firmware. On Linux with AMD, add `mem_encrypt=on` to the kernel command line (for example via `GRUB_CMDLINE_LINUX` then regenerate the GRUB config).
5. **Memory Overwrite Request.** Ensure firmware supports TCG MOR; Windows sets MOR when BitLocker or Credential Guard is active. Keep Credential Guard on where supported.
6. **Firmware lock.** Set a supervisor password; disable USB, external and network boot; enable chassis-intrusion detection where present. Push these with the vendor configuration tool.
7. **Application hygiene.** Keep secrets in locked memory and wipe them explicitly: `mlock()` with `explicit_bzero()`/`memset_s()` on POSIX, `SecureZeroMemory()` on Windows, or libsodium `sodium_mlock`/`sodium_memzero`.

```c
#include <string.h>
#include <sys/mman.h>
unsigned char key[32];
mlock(key, sizeof key);            /* keep the key out of swap */
/* ... use key ... */
explicit_bzero(key, sizeof key);   /* not optimised away, unlike plain memset */
munlock(key, sizeof key);
```

```c
// Windows equivalent
#include <windows.h>
BYTE key[32];
VirtualLock(key, sizeof key);
/* ... use key ... */
SecureZeroMemory(key, sizeof key);
VirtualUnlock(key, sizeof key);
```

### Phase 3 — Roll out

- **Pilot:** IT and security staff laptops plus travel devices; collect PIN-entry friction and helpdesk volume.
- **Broad:** roll to all laptops via Intune/GPO; servers in secured datacenters may remain TPM-only with documented risk acceptance.
- **Enforce:** make TPM+PIN and hibernate settings a compliance requirement (non-compliant devices lose conditional access).
- **Compatibility risks:** PIN breaks unattended reboots (patching) — use BitLocker Network Unlock or `manage-bde -protectors -disable C: -RebootCount 1` for maintenance windows; hibernate increases resume time; TME/SME may conflict with some older drivers or hypervisors.
- **Rollback:** remove the PIN protector only after confirming a TPM protector and recovery key are escrowed; re-enable S3 via GPO.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| BitLocker/LUKS TPM+PIN policy and rollout | Endpoint engineering | M |
| Power/sleep policy | Endpoint engineering | S |
| Firmware password, boot lock, TME/SME | Endpoint engineering with hardware vendor | M |
| Secret zeroization in code | Application developers | M |
| Monitoring and alerting | SOC / detection engineering | S |
| Lost-device playbook | Incident response | S |

## 7. Verification and testing

- `manage-bde -protectors -get C:` lists a **TPMAndPIN** protector; `Get-BitLockerVolume` shows `ProtectionStatus On`.
- `powercfg /a` shows standby (S3) as unavailable or "disabled by policy" and hibernate available.
- Linux: `systemd-cryptenroll <device>` lists a tpm2 token; `dmesg | grep -i "memory encryption"` shows "AMD Memory Encryption Features active" on AMD, or a TME-enabled message on Intel.
- Firmware export from the vendor tool confirms admin password set, external boot disabled.
- Code: add a unit test or static rule (for example a lint for `memset` on key buffers) requiring `explicit_bzero`/`SecureZeroMemory`; review that secret buffers are `mlock`ed.
- Authorized, in-scope physical test: a red team or lab attempt on a pilot device to confirm that, in hibernate/shutdown state, no keys are recoverable and external boot is refused.

## 8. Detection and monitoring

Log sources: Windows System log (Kernel-Power event 41, EventLog event 6008 "previous system shutdown was unexpected"), BitLocker management logs, firmware/BMC System Event Log (chassis intrusion, boot device changes), MDM compliance data.

```kql
// Unexpected power-loss reboots on laptops tagged sensitive
// SensitiveDevices = your watchlist/table of high-risk device names (column: Computer)
Event
| where EventLog == "System"
| where (Source == "Microsoft-Windows-Kernel-Power" and EventID == 41)
     or (Source == "EventLog" and EventID == 6008)
| summarize Count = count(), LastSeen = max(TimeGenerated) by Computer
| join kind=inner (SensitiveDevices) on Computer
| where Count >= 1
```

Key signals: unexpected power loss followed by a boot from a non-standard device; firmware boot-order changes; chassis-intrusion entries; device reported lost/stolen shortly after an unclean shutdown.

Expected false positives: battery depletion, hard power-off by users when the system hangs, docking-station glitches.

## 9. Incident response playbook

1. **Triage:** confirm whether the device was lost/stolen or accessed while running/asleep; check last known power state and protector type from MDM.
2. **Contain:** revoke the device in MDM/Entra ID, disable its certificates and VPN profile, and force sign-out of the user's sessions.
3. **Eradicate:** rotate every credential that may have been in memory (user passwords, SSH keys, API tokens, Wi-Fi/VPN secrets); rotate the BitLocker recovery key if the device is recovered.
4. **Recover:** if the device is returned, reimage it, re-check firmware settings, and re-enroll protectors with new keys.
5. **Lessons learned:** determine why keys were in RAM (sleep allowed? TPM-only?) and close the policy gap across the fleet.

## 10. Implementation checklist

- [ ] All laptops use BitLocker TPM+PIN or LUKS2 TPM2+PIN / passphrase
- [ ] S1–S3 standby disabled by GPO/MDM on sensitive devices; lid close hibernates
- [ ] Linux sensitive hosts use encrypted swap and hibernate or `luksSuspend` on suspend
- [ ] Firmware supervisor password set; USB/external/network boot disabled
- [ ] Intel TME or AMD SME/TSME enabled where supported (`mem_encrypt=on` on Linux AMD)
- [ ] TCG MOR active (BitLocker or Credential Guard enabled)
- [ ] Application secrets `mlock`ed and zeroized with non-elidable functions
- [ ] Maintenance-reboot procedure documented (Network Unlock or reboot-count suspend)
- [ ] Alerts on Kernel-Power 41 / EventLog 6008 for sensitive devices
- [ ] BMC/firmware chassis-intrusion and boot-order changes forwarded to SIEM
- [ ] Lost-device playbook includes in-memory credential rotation

## 11. References

- NIST SP 800-111, Guide to Storage Encryption Technologies for End User Devices
- Microsoft Learn: BitLocker countermeasures; BitLocker Group Policy settings
- TCG Platform Reset Attack Mitigation Specification (Memory Overwrite Request)
- Intel Total Memory Encryption documentation; AMD Memory Encryption white paper (SME/SEV)
- systemd-cryptenroll and cryptsetup man pages
- Halderman et al., "Lest We Remember: Cold Boot Attacks on Encryption Keys" (USENIX Security 2008)
- CIS Microsoft Windows Benchmark — BitLocker and Power Management sections
