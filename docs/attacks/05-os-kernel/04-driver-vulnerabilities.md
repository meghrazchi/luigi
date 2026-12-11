# Driver vulnerabilities

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Syscall / IOCTL fuzzing and abuse](03-syscall-ioctl-fuzzing-and-abuse.md), [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md), [Rootkit](../11-malware-endpoint/04-rootkit.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [BadUSB / malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md)
> **Standards:** CWE-782 (Exposed IOCTL with Insufficient Access Control) / MITRE ATT&CK T1068 (Exploitation for Privilege Escalation), T1562.001 (Impair Defenses: Disable or Modify Tools), T1543.003 (Create or Modify System Process: Windows Service)

## 1. Summary

Device drivers run in the kernel yet are written by many vendors and reviewed far less than core kernel code. Attackers exploit them directly or use "Bring Your Own Vulnerable Driver" (BYOVD): with admin rights they load a legitimately signed but buggy driver and use its flaw as a sanctioned path into the kernel, most often to kill EDR before deploying ransomware. The control that matters most is **driver load control**: the Microsoft Vulnerable Driver Blocklist with HVCI (Memory integrity) and, ideally, an App Control for Business (WDAC) driver allowlist on Windows; module signature enforcement and lockdown on Linux.

## 2. How the attack works

Device drivers run in the kernel but are often less scrutinized than core kernel code. A vulnerable (or maliciously signed) driver gives an attacker a kernel-level bug — the "bring your own vulnerable driver" technique loads a legitimately signed but buggy driver specifically to exploit it.

Drivers are kernel code written by many vendors and often less reviewed, so they are a rich source of memory bugs and missing permission checks (for example ioctls that expose arbitrary physical memory, MSR or port I/O access to any caller). The BYOVD technique exploits this even on locked-down systems: the attacker loads a legitimately signed but buggy driver and uses its flaw as a sanctioned path into the kernel — a common precursor to disabling endpoint protection. GPU, antivirus and overclocking drivers have all been abused this way.

Typical BYOVD chain: an attacker with local admin drops a known-vulnerable signed `.sys` file, registers it as a kernel service, starts it, then uses its exposed functionality to tamper with kernel callbacks or terminate protected security processes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker gains local admin"] --> A2["Drops signed vulnerable driver"]
  A2 --> A3["Registers kernel service and loads driver"]
  A3 --> A4["Abuses driver ioctl for kernel read or write"]
  A4 --> A5["Kills EDR or removes kernel callbacks"]
  A5 --> A6["Ransomware or rootkit deployment"]

  C0["Least privilege, no standing local admin"] -.blocks.-> A1
  C1["ASR rule - block abuse of vulnerable signed drivers"] -.blocks.-> A2
  C2["Vulnerable Driver Blocklist and WDAC driver allowlist"] -.blocks.-> A3
  C3["Linux module.sig_enforce and lockdown"] -.blocks.-> A3
  C4["HVCI - Memory integrity"] -.blocks.-> A4
  C5["Patch and remove unneeded vendor drivers"] -.blocks.-> A4

  D1["Detect: Sysmon 6, Event 7045 kernel service"] -.observes.-> A3
  D2["Detect: CI events 3076 3077, ASR 1121 1122"] -.observes.-> A3
  D3["Detect: EDR tamper and sensor heartbeat loss"] -.observes.-> A5
```

## 4. Threat model

- **Preconditions:** For BYOVD, administrative rights (to install a kernel service) and the absence of a driver blocklist/allowlist; for exploitation of an already-installed driver, any user able to open its device object when the driver's ACL is weak.
- **Assets at risk / impact:** Kernel code execution, disabling EDR/AV, credential theft (LSASS protection bypass), persistent rootkits, ransomware deployment at scale.
- **Affected environments:** Windows endpoints and servers (primary BYOVD target), Linux hosts with out-of-tree modules, hosts with vendor utilities (hardware monitoring, RGB, overclocking, firmware update tools) that ship kernel drivers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Windows CI | Microsoft Vulnerable Driver Blocklist enabled | Prevent | P1 |
| Windows VBS | Memory integrity (HVCI), UEFI lock | Prevent | P1 |
| Windows Defender | ASR rule `56a863a9-875e-4185-98a7-b882c64b5ce5` in Block | Prevent | P1 |
| Windows CI | WDAC / App Control driver allowlist merged with recommended block rules | Prevent | P2 |
| Linux | `module.sig_enforce=1` / `CONFIG_MODULE_SIG_FORCE`, `lockdown=integrity` | Prevent | P1 |
| Linux | Blacklist unneeded modules, `kernel.modules_disabled=1` | Prevent | P2 |
| Inventory | Driver inventory compared with LOLDrivers hash list; remove unused vendor utilities | Prevent | P1 |
| Identity | Remove standing local admin (LAPS, PAM) | Prevent | P1 |
| Monitoring | Sysmon 6, 7045, CI 3076/3077, ASR 1121/1122; auditd `init_module`/`finit_module` | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory installed drivers: `driverquery /v /si`, `Get-WindowsDriver -Online`, and on Linux `lsmod` plus `modinfo -F signer <module>`.
- Hash all third-party `.sys` files and compare against the LOLDrivers hash list and the Microsoft recommended driver block rules.
- Report current VBS/HVCI state per device (`Win32_DeviceGuard`), ASR rule state, and blocklist registry value.
- Identify vendor utilities that ship kernel drivers (hardware monitoring, RGB, overclocking, legacy backup/AV) and whether they are needed.
- Check HVCI hardware/driver compatibility (Windows Security "Core isolation" shows incompatible drivers).

### Phase 2 — Implement

1. **Windows baseline:** turn on the Microsoft Vulnerable Driver Blocklist and Memory integrity (HVCI). In GPO: Computer Configuration > Administrative Templates > System > Device Guard > "Turn On Virtualization Based Security" > "Virtualization Based Protection of Code Integrity: Enabled with UEFI lock".

```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 1 /f
```

2. **ASR rule:** enable "Block abuse of exploited vulnerable signed drivers".

```powershell
# Start in Audit (2), then move to Block (1) after review
Add-MpPreference -AttackSurfaceReductionRules_Ids 56a863a9-875e-4185-98a7-b882c64b5ce5 `
                 -AttackSurfaceReductionRules_Actions AuditMode
# Later:
Add-MpPreference -AttackSurfaceReductionRules_Ids 56a863a9-875e-4185-98a7-b882c64b5ce5 `
                 -AttackSurfaceReductionRules_Actions Enabled
```

3. **Stricter control:** deploy an App Control for Business (WDAC) policy that merges Microsoft's recommended driver block rules with an allowlist of drivers you actually use. Build from a reference machine scan (`New-CIPolicy -Level FilePublisher -Fallback Hash -ScanPath ... -UserPEs:$false`), merge with `Merge-CIPolicy`, deploy in audit mode first, then enforce.
4. **Linux:** enforce module signatures (`CONFIG_MODULE_SIG_FORCE` or `module.sig_enforce=1`) and kernel lockdown (`lockdown=integrity`); with Secure Boot many distros enable lockdown automatically. Sign in-house modules with your own key enrolled via MOK.

```text
# /etc/modprobe.d/91-drivers.conf  (examples; tailor per role)
install firewire-core /bin/false
install thunderbolt /bin/false
install bluetooth /bin/false
# After boot on fixed-function hosts:
#   sysctl -w kernel.modules_disabled=1
```

5. **Remove and patch:** uninstall unused vendor utilities that ship kernel drivers; keep remaining third-party drivers on current versions through your patch tooling.
6. **Reduce admin:** BYOVD needs admin — use LAPS for local admin passwords and remove users from local Administrators.

### Phase 3 — Roll out

- **Pilot:** enable HVCI and the ASR rule (audit mode) on a representative hardware set; check Code Integrity Operational log for incompatible drivers.
- **Broad:** enable via Intune/GPO by hardware model as drivers are confirmed compatible; move the ASR rule to Block.
- **Enforce:** move WDAC from audit to enforced; on Linux add `module.sig_enforce=1` to the kernel command line in golden images.
- **Compatibility risks:** HVCI blocks older drivers (some anti-cheat, legacy VPN, older printer/scanner drivers) and may affect performance on old CPUs; "UEFI lock" means turning HVCI off later requires physical presence; WDAC can block driver updates signed by a new certificate.
- **Rollback:** use the GPO without UEFI lock during pilot; keep a signed WDAC policy update path; on Linux remove the kernel argument and reboot.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Driver inventory and LOLDrivers matching | Endpoint engineering | M |
| HVCI, blocklist, ASR rollout | Endpoint engineering / Intune admins | M |
| WDAC driver allowlist | Endpoint security engineering | L |
| Linux module signing and lockdown | OS engineering | M |
| Detection content | Detection engineering | S |

## 7. Verification and testing

- `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard` includes `2` (HVCI) in `SecurityServicesRunning`.
- `Get-MpPreference` shows the ASR rule ID with action `1` (Block).
- `reg query HKLM\SYSTEM\CurrentControlSet\Control\CI\Config /v VulnerableDriverBlocklistEnable` returns `0x1`.
- WDAC: `citool --list-policies` (Windows 11) shows the policy as enforced.
- Linux: `cat /sys/kernel/security/lockdown` shows `[integrity]` or `[confidentiality]`; `cat /proc/sys/kernel/modules_disabled` is `1` where intended; loading an unsigned test module on a lab machine fails.
- Authorized, in-scope: in a lab VM, attempt to load a known-blocklisted driver (from your own test corpus) and confirm it is blocked and logged.

## 8. Detection and monitoring

**Log sources:** Sysmon Event ID 6 (driver loaded), System Event 7045 (new service installed), Microsoft-Windows-CodeIntegrity/Operational 3076/3077 (WDAC audit/block), Defender ASR events 1121/1122, EDR; Linux auditd and dmesg.

```kql
// Microsoft Defender for Endpoint: driver loads matched to a LOLDrivers hash watchlist
let vuln = _GetWatchlist('LOLDrivers') | project SHA256 = tostring(SearchKey);
DeviceEvents
| where ActionType == "DriverLoad"
| where SHA256 in (vuln)
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessAccountName
```

On Linux, audit module loads and alert on signature failures or kernel taint:

```text
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
# Alert on dmesg "module verification failed" or a non-zero /proc/sys/kernel/tainted change
```

**Expected false positives:** legitimate hardware vendor driver updates, admins installing diagnostic tools, VPN/endpoint agents updating their kernel components. Maintain an allowlist of approved driver hashes/signers.

## 9. Incident response playbook

1. **Triage:** identify the driver (hash, signer, path), the account that created the service, and whether EDR telemetry stopped afterward.
2. **Contain:** isolate the host via network controls (EDR isolation may already be disabled); disable the account used; block the driver hash fleet-wide via WDAC/EDR indicators.
3. **Eradicate:** treat as kernel compromise — reimage; hunt for the same driver hash or service name across the fleet; investigate the initial admin compromise.
4. **Recover:** restore from known-good image with HVCI, blocklist and ASR enforced; rotate credentials exposed on the host.
5. **Lessons learned:** add the driver to your custom block policy; close the admin-access path; review why the blocklist did not stop it (stale blocklist, HVCI off, unlisted driver).

## 10. Implementation checklist

- [ ] Driver inventory collected and matched to LOLDrivers / Microsoft block rules
- [ ] Unused vendor utilities with kernel drivers removed
- [ ] Vulnerable Driver Blocklist enabled
- [ ] HVCI (Memory integrity) enabled, UEFI lock after pilot
- [ ] ASR rule `56a863a9-875e-4185-98a7-b882c64b5ce5` in Block
- [ ] WDAC driver allowlist deployed (audit then enforce)
- [ ] Local admin rights reduced; LAPS deployed
- [ ] Linux `module.sig_enforce=1` and `lockdown=integrity`
- [ ] Unneeded Linux modules blacklisted; `kernel.modules_disabled=1` on fixed-function hosts
- [ ] Sysmon 6 / 7045 / CI 3076-3077 / ASR 1121-1122 collected and alerting
- [ ] auditd module-load rules on Linux
- [ ] BYOVD IR runbook tested

## 11. References

- Microsoft Learn: "Microsoft recommended driver block rules"
- Microsoft Learn: "Enable memory integrity" (HVCI) and "Virtualization-based security"
- Microsoft Learn: "Attack surface reduction rules reference"
- Microsoft Learn: "Application Control for Windows" (WDAC) deployment guide
- LOLDrivers project (Living Off The Land Drivers)
- Linux kernel documentation: "Kernel module signing facility", kernel_lockdown(7)
- MITRE ATT&CK T1068, T1562.001
