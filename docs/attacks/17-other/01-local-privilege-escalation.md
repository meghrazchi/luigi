# Local privilege escalation

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [SUID / sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Kernel buffer overflows and use-after-free](../05-os-kernel/01-kernel-buffer-overflows-and-use-after-free.md), [Driver vulnerabilities](../05-os-kernel/04-driver-vulnerabilities.md), [Container escape](../05-os-kernel/07-container-escape.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md)
> **Standards:** CWE-269 (Improper Privilege Management) / CWE-428 (Unquoted Search Path or Element) / CWE-732 (Incorrect Permission Assignment for Critical Resource) / MITRE ATT&CK TA0004 (Privilege Escalation), T1068, T1574.009, T1548

## 1. Summary

Local privilege escalation is how a low-privilege foothold becomes admin or root: the attacker abuses a kernel bug, a misconfiguration, or a weak permission on something that runs with higher privilege. It is the standard step between initial access and full control of a host, credential theft and lateral movement. The control that matters most is a hardened, consistently patched baseline with least privilege — no standing local admin, no writable privileged paths — monitored by EDR with tamper protection.

## 2. How the attack works

A low-privilege user or process exploits a kernel bug, misconfiguration or weak permission to gain admin/root. Common vectors include writable service binaries or service registry keys, weak file/registry ACLs, unquoted service paths with spaces, scheduled tasks running privileged scripts that users can modify, SUID/SGID binaries and permissive sudo rules, and kernel or driver exploits. On Windows, token privileges such as SeImpersonatePrivilege held by service accounts are also abused. Escalation is the standard step after initial foothold to full control, credential dumping and persistence (see Part I for kernel mechanics).

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Low-privilege foothold"] --> A2["Enumerates host for weak points"]
    A2 --> A3["Writable service binary or registry key"]
    A2 --> A4["Unquoted service path"]
    A2 --> A5["SUID binary or permissive sudo rule"]
    A2 --> A6["Unpatched kernel or driver bug"]
    A3 --> A7["Code runs as SYSTEM or root"]
    A4 --> A7
    A5 --> A7
    A6 --> A7
    A7 --> A8["Credential dumping and lateral movement"]
    C1["Restricted ACLs on services and registry"] -.blocks.-> A3
    C2["Quoted ImagePath values"] -.blocks.-> A4
    C3["Minimal SUID set and audited sudoers"] -.blocks.-> A5
    C4["Rapid kernel patching and sysctl hardening"] -.blocks.-> A6
    C5["Credential Guard, LSA RunAsPPL, Windows LAPS"] -.blocks.-> A8
    D1["Detect: EDR privilege-escalation behaviour"] -.monitors.-> A7
    D2["Detect: 4697 and 7045 service installs, auditd euid 0"] -.monitors.-> A7
```

## 4. Threat model

- **Preconditions:** code execution as a standard user or service account; one exploitable weakness (missing patch, weak ACL, misconfigured sudo/SUID, privileged task).
- **Assets at risk / impact:** full host control, credentials cached on the host (domain admin sessions), EDR tampering, persistence, lateral movement.
- **Affected environments:** Windows workstations and servers, Linux servers and containers hosts, macOS endpoints, VDI and shared multi-user systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patching | Rapid OS/kernel patching; live patching where available | Prevent | P1 |
| Identity | Remove users from local Administrators; Windows LAPS for local admin | Prevent | P1 |
| Windows config | Quoted service `ImagePath`; ACLs on service binaries and `HKLM\SYSTEM\CurrentControlSet\Services` limited to Administrators/SYSTEM | Prevent | P1 |
| Windows config | Microsoft security baselines; Credential Guard; LSA protection (`RunAsPPL`) | Prevent | P1 |
| Linux config | Minimal SUID/SGID; sudoers without `NOPASSWD` and wildcard rules; sysctl hardening | Prevent | P1 |
| Application control | WDAC/AppLocker or fapolicyd to block unapproved binaries | Prevent | P2 |
| Detection | EDR with tamper protection; Sysmon; auditd | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Patch compliance per host class (kernel and OS), with age of oldest missing critical patch.
- Windows: enumerate services with unquoted paths containing spaces, service binaries writable by non-admins, local Administrators group membership.
- Linux: list SUID/SGID files (`find / -xdev -perm -4000 -o -perm -2000 -type f`), review `/etc/sudoers` and `/etc/sudoers.d/` for `NOPASSWD`, wildcards and shell-capable commands.
- Run baseline scans (CIS-CAT, Lynis, Microsoft Security Compliance Toolkit) to establish the gap.

### Phase 2 — Implement

1. **Windows services.** Quote all service `ImagePath` values and restrict ACLs on service binaries and registry keys to Administrators/SYSTEM.

```powershell
# Report services with unquoted paths containing spaces
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -and $_.PathName -notmatch '^\s*"' -and
                 ($_.PathName -split '\.exe')[0] -match ' ' } |
  Select-Object Name, StartName, PathName
```

2. **Windows identity.** Remove users from local Administrators (Restricted Groups / Intune Account Protection), deploy Windows LAPS, apply Microsoft security baselines via GPO/Intune, enable Credential Guard and LSA protection.

```text
; LSA protection (Windows Registry Editor format)
[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa]
"RunAsPPL"=dword:00000001
```

3. **Linux hardening.** Minimize SUID/SGID binaries, review `/etc/sudoers` for `NOPASSWD` and wildcard rules, and harden kernel tunables.

```bash
# /etc/sysctl.d/90-hardening.conf
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
```

```text
# /etc/sudoers.d/webops — explicit commands, no wildcards, no NOPASSWD for shells
Cmnd_Alias WEB_RESTART = /usr/bin/systemctl restart nginx.service
%webops ALL=(root) WEB_RESTART
Defaults use_pty, logfile="/var/log/sudo.log"
```

4. **Patching.** Patch kernels and OS quickly (target critical within days); use live patching (kpatch, Livepatch) where available.
5. **Application control.** Enforce WDAC or AppLocker on Windows and fapolicyd on RHEL-family servers so dropped tools cannot execute.
6. **EDR.** Run EDR on all endpoints and servers with tamper protection enabled.

### Phase 3 — Roll out

- **Pilot:** baselines and admin removal on IT devices and a server tier; collect application breakage.
- **Broad:** deploy by ring (workstations, then servers) with exception process.
- **Enforce:** compliance policies and CI checks for golden images; exceptions time-limited.
- **Compatibility risks:** legacy apps requiring admin rights; LSA protection blocking unsigned LSA plugins; `ptrace_scope=2` breaking debuggers. Rollback: GPO/Intune ring reversion; sysctl drop-in removal.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Patch SLAs and live patching | Infrastructure / vulnerability management | M |
| Local admin removal and LAPS | Endpoint management / IAM | M |
| Service ACL and path remediation | Windows server team | M |
| Linux SUID/sudo/sysctl hardening | Linux platform team | M |
| EDR coverage and tamper protection | Security operations | S |

## 7. Verification and testing

- Run Lynis or CIS-CAT on Linux and the Microsoft Security Compliance Toolkit / Intune security baseline report on Windows.
- `find / -xdev -perm -4000 -type f` output matches an approved list (diff in CI for golden images).
- Re-run the unquoted-path and writable-binary checks; results must be empty.
- `sudo -l -U <user>` for each role shows only intended commands; `visudo -c` passes.
- Authorized, in-scope penetration test or purple-team exercise validates EDR detection of escalation techniques.

```bash
# CI check for golden images: SUID set must match the approved list
find / -xdev -perm -4000 -type f 2>/dev/null | sort > /tmp/suid.now
diff -u approved-suid.txt /tmp/suid.now || { echo "Unapproved SUID binaries"; exit 1; }
```

## 8. Detection and monitoring

- **Log sources:** Windows Security log, System log, Sysmon, EDR telemetry, Linux auditd and journald, sudo logs.
- **Key signals:** events 4697 / 7045 (service installed), 4672 (special privileges assigned) for unexpected accounts, Sysmon event 1 where a medium/low-integrity parent spawns a SYSTEM child, Linux `execve` with `euid=0` by an interactive user, EDR privilege-escalation behaviours.

```text
# /etc/audit/rules.d/50-privesc.rules
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privesc
-w /etc/sudoers -p wa -k sudoers_change
-w /etc/sudoers.d/ -p wa -k sudoers_change
```

- **Expected false positives:** legitimate `sudo` and installer activity, software deployment agents installing services, admin maintenance windows.

## 9. Incident response playbook

1. **Triage:** confirm the escalation (process tree, user, technique); determine whether privileged credentials were present on the host.
2. **Contain:** isolate the host via EDR; disable the compromised account; reset local admin via LAPS.
3. **Eradicate:** remove persistence (services, tasks, SUID drops); patch or fix the exploited weakness across all hosts with the same configuration.
4. **Recover:** reimage if kernel-level compromise is suspected; rotate any credentials cached on the host (including domain accounts that logged on).
5. **Lessons learned:** add the vector to baseline checks; shorten patch SLA if a known vulnerability was used.

## 10. Implementation checklist

- [ ] Patch SLA defined and met for OS/kernel; live patching where available
- [ ] Users removed from local Administrators; Windows LAPS deployed
- [ ] All service `ImagePath` values quoted
- [ ] Service binary and registry ACLs restricted to Administrators/SYSTEM
- [ ] Microsoft security baselines applied; Credential Guard and `RunAsPPL` enabled
- [ ] SUID/SGID set minimized and matched to approved list
- [ ] sudoers reviewed: no `NOPASSWD` shells, no wildcards
- [ ] sysctl hardening drop-in deployed
- [ ] Application control (WDAC/AppLocker/fapolicyd) enforced on servers
- [ ] EDR with tamper protection on all endpoints and servers
- [ ] Alerts on 4697/7045, unexpected 4672 and auditd `privesc` key

## 11. References

- Microsoft Security Compliance Toolkit and Windows security baselines
- Microsoft documentation: Windows LAPS; Credential Guard; Configuring additional LSA protection
- CIS Benchmarks for Microsoft Windows and Linux distributions
- MITRE ATT&CK Privilege Escalation tactic (TA0004)
- NIST SP 800-123, Guide to General Server Security
- NIST SP 800-40 Rev. 4, Guide to Enterprise Patch Management Planning
