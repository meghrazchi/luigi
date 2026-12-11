# Writable service binaries and unquoted service paths

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Scheduled task and cron abuse](../05-os-kernel/12-scheduled-task-and-cron-abuse.md), [DLL search-order hijacking and side-loading](../05-os-kernel/08-dll-search-order-hijacking-and-side-loading.md), [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Linux capabilities misconfiguration](../05-os-kernel/13-linux-capabilities-misconfiguration.md)
> **Standards:** CWE-428 Unquoted Search Path or Element / CWE-732 Incorrect Permission Assignment for Critical Resource / MITRE ATT&CK T1574.009 Path Interception by Unquoted Path (also T1574.010 Service File Permissions Weakness, T1574.005 Service Executable) / CAPEC-471

## 1. Summary

Services on Windows run under privileged accounts (often SYSTEM) and start automatically. Two classic misconfigurations let a low-privileged user hijack them: a *writable service binary or its directory*, where the user can replace or modify the executable the service runs, and an *unquoted service path* containing spaces, where Windows may execute an attacker-planted file earlier in the path. Both yield code execution as the service account on the next start or reboot. The controls that matter most are correct NTFS permissions so service executables and their directories are not writable by non-administrators, and quoting every service `ImagePath`. Weak service-ACL rights (allowing a user to reconfigure the service) are a third, equivalent path.

## 2. How the attack works

A Windows service is defined by an `ImagePath` (the command line Windows runs) and an account it runs as. The Service Control Manager launches that command at boot or on demand with the service account's privileges.

In depth:
- **Writable service binary / directory.** If a non-privileged user can overwrite the service executable, or write into the directory it lives in (and replace the file), the next service start runs the attacker's binary as the service account. Even `WRITE_DAC`/`WRITE_OWNER` on the file is enough to grant oneself write.
- **Unquoted service path.** When `ImagePath` is `C:\Program Files\My App\service.exe` without quotes, Windows tokenizes on spaces and tries candidates in order: `C:\Program.exe`, `C:\Program Files\My.exe`, and so on. If a writable location earlier in that sequence exists (for example the user can create `C:\Program Files\My.exe` where `Program Files` is unusually writable, or the service lives under a user-writable path), the planted binary runs first as the service account.
- **Weak service ACLs.** If a user holds `SERVICE_CHANGE_CONFIG` on a service, they can repoint `ImagePath` to any binary; this is functionally the same outcome.
- **Why it matters.** These are durable, reboot-surviving local-privilege-escalation vectors that require no exploit — only a filesystem write or a configuration right. Third-party software installers frequently create services under world-writable directories or with unquoted paths, making this common on real fleets.

Common root causes: services installed under directories with loose ACLs, unquoted `ImagePath` values with spaces, installers that grant `Users` write to the program directory, and over-broad service-configuration rights.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Low-privileged user on host"] --> B["Writable service binary, directory, or unquoted path"]
    B --> C["Replace executable or plant binary earlier in path"]
    C --> D["Service restarts or host reboots"]
    D --> E["SCM runs attacker binary as service account"]
    E --> F["SYSTEM code execution and persistence"]
    P1["Correct NTFS ACLs on binaries and directories"] -.blocks.-> B
    P2["Quote every service ImagePath"] -.blocks.-> C
    P3["Remove SERVICE_CHANGE_CONFIG from non-admins"] -.blocks.-> C
    D1["FIM on service binaries"] -.detects.-> C
    D2["Audit service install and config change 7045 7040"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** a non-privileged user can write to a service's executable, its directory, or a directory earlier in an unquoted path; or holds rights to reconfigure the service; the service runs as a more privileged account and will start/restart.
- **Assets at risk / impact:** code execution as the service account (frequently SYSTEM), reboot-persistent persistence, defense-tool tampering, and a foothold for credential theft and lateral movement.
- **Affected environments:** Windows workstations and servers, especially those with third-party or line-of-business software that installs services under non-standard, loosely permissioned directories.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| File system | Service binaries/dirs writable only by administrators/SYSTEM | Prevent | P1 |
| Configuration | Quote every service `ImagePath` with spaces | Prevent | P1 |
| Authorization | Remove `SERVICE_CHANGE_CONFIG` from non-admins | Prevent | P1 |
| Install hygiene | Deploy software under `%ProgramFiles%` with correct ACLs | Prevent | P2 |
| App control | WDAC/AppLocker blocks unsigned service binaries | Prevent | P2 |
| Integrity | File-integrity monitoring on service executables | Detect | P1 |
| Monitoring | Audit service creation/config changes (7045, 7040) | Detect | P1 |
| Response | Restore binary and rebuild on confirmed abuse | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate services and their `ImagePath`, run-as account, and binary location (`Get-CimInstance Win32_Service`), then flag unquoted paths that contain spaces and start outside quotes.
- Check NTFS permissions on each service executable and its parent directory for write/modify by `Users`, `Authenticated Users`, or `Everyone`.
- Review service ACLs (`sc.exe sdshow <svc>`) for `SERVICE_CHANGE_CONFIG` (`RP`/`WD` style rights) granted to non-admin principals.

### Phase 2 — Implement

1. **Find unquoted service paths.** Report services whose auto-start command has a space and no surrounding quotes.

```powershell
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -and $_.PathName[0] -ne '"' -and
                 $_.PathName -match '^[^"].* .*\\' -and $_.StartMode -ne 'Disabled' } |
  Select-Object Name, StartName, PathName
```

2. **Quote the ImagePath.** Correct the registry value so the executable is unambiguous.

```powershell
$svc = 'MyAppSvc'
$img = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc").ImagePath
if ($img -notmatch '^"') {
  $fixed = '"' + ($img -replace '^(.*\.exe)(.*)$','$1') + '"' + $Matches[2]
  Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" ImagePath $fixed
}
```

3. **Fix binary and directory ACLs.** Ensure only administrators/SYSTEM can modify the executable and its folder; remove write from standard users.

```powershell
$path = 'C:\Program Files\MyApp'
icacls $path /inheritance:r
icacls $path /grant 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'Users:(OI)(CI)RX'
icacls $path /remove 'Authenticated Users' 'Everyone'
```

4. **Tighten service ACLs.** Remove `SERVICE_CHANGE_CONFIG` and related write rights from non-admin principals using `sc sdset` with a reviewed SDDL that grants configuration only to administrators and SYSTEM.

5. **Enforce application control.** Use WDAC/AppLocker so only signed, approved binaries can run as services, blocking a planted replacement even if an ACL slips.

6. **Fix install hygiene.** Require software to install under `%ProgramFiles%`/`%ProgramFiles(x86)%` with inherited secure ACLs; reject installers that grant `Users` write to program directories.

### Phase 3 — Roll out

- **Pilot:** remediate a canary set of hosts (quote paths, fix ACLs); confirm services start and function.
- **Broad:** push a configuration-management policy that scans for and fixes unquoted paths and weak ACLs fleet-wide; deploy WDAC/AppLocker in audit then enforce.
- **Enforce:** block drift with GPO/DSC; re-scan after each software deployment. **Compatibility risks:** quoting a path or tightening ACLs can break poorly written installers/updaters that rewrite their own files as a user — fix the installer or run its update under an admin context rather than reopening write access. **Rollback:** keep the prior `ImagePath` and ACL snapshot per service.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Service/path/ACL inventory and scan | Windows platform team | M |
| Quote unquoted paths fleet-wide | Endpoint engineering | S |
| ACL remediation on binaries/dirs | Endpoint engineering | M |
| Service-ACL hardening | Platform security | M |
| WDAC/AppLocker + FIM | Endpoint security | L |

## 7. Verification and testing

- Re-run the unquoted-path scan and confirm zero auto-start services have an unquoted path with spaces.
- Verify `icacls` on each service directory shows no write/modify for `Users`, `Authenticated Users`, or `Everyone`.
- Confirm `sc.exe sdshow` for sensitive services grants configuration rights only to administrators/SYSTEM.
- Validate WDAC/AppLocker denies execution of an unsigned test binary from a service directory.
- In an authorized test only, confirm a standard user can no longer replace a service binary or plant one earlier in a path.

## 8. Detection and monitoring

**Log sources:** Windows System log (Service Control Manager event 7045 service installed, 7040 start-type changed, 7000/7009 start failures), Security log 4697 (service installed), Sysmon (file create, image load), file-integrity monitoring.

**Key signals:**
- New service installation (7045/4697) referencing a binary in a user-writable or unusual path.
- Modification of an existing service binary (FIM) or a change to `ImagePath` (7040 / registry audit).
- Service start failures followed by execution of an unexpected binary from an early path segment.

```
// Service created with binary in a suspicious path (SIEM pseudo-query)
EventID in (7045, 4697)
AND ImagePath matches_any ("C:\\Users\\*", "C:\\ProgramData\\*", "*\\Temp\\*")
// also alert when ImagePath lacks surrounding quotes but contains a space
```

**Expected false positives:** legitimate software installs create services and occasionally use non-standard paths; correlate with change management and signing status.

## 9. Incident response playbook

1. **Triage:** identify the affected service, its binary and path, and whether a replacement or planted binary ran as the service account.
2. **Contain:** stop and disable the service; isolate the host; preserve the suspect binary, System/Security logs, and registry `ImagePath`.
3. **Eradicate:** restore the legitimate signed binary from a known-good source, quote the path, fix the ACL/service-ACL that allowed the write, and remove any persistence.
4. **Recover:** rebuild the host if SYSTEM execution occurred; restore hardened service configuration from version control.
5. **Rotate secrets:** reset the service account and any credentials cached or usable from the host.
6. **Lessons learned:** add the binary to FIM, flag the installer that created the weak configuration, and extend the fleet scan to catch siblings.

## 10. Implementation checklist

- [ ] Inventory of all services with `ImagePath`, run-as account, and binary location
- [ ] No auto-start service has an unquoted path containing spaces
- [ ] Service executables and directories are not writable by non-administrators
- [ ] `SERVICE_CHANGE_CONFIG` removed from non-admin principals
- [ ] Software installed under `%ProgramFiles%` with inherited secure ACLs
- [ ] WDAC/AppLocker blocks unsigned service binaries
- [ ] File-integrity monitoring on service executables
- [ ] Alerts on service creation/config change (7045, 7040, 4697)
- [ ] Alerts on service binaries in user-writable paths
- [ ] Post-deployment re-scan for new weak services
- [ ] IR playbook includes binary restore and service-account rotation

## 11. References

- Microsoft Docs — Service security and access rights; Services registry (`ImagePath`)
- Microsoft Docs — `sc.exe sdshow` / `sdset` and the SDDL for services
- MITRE ATT&CK — T1574.009 Path Interception by Unquoted Path; T1574.010 Service File Permissions Weakness
- CWE-428 — Unquoted Search Path or Element
- CIS Microsoft Windows Benchmark — service and file-permission sections
- Microsoft Windows Defender Application Control (WDAC) design guide
- NIST SP 800-53 Rev. 5 — CM-6 Configuration Settings, AC-6 Least Privilege
