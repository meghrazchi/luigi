# UAC bypass

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Token impersonation (Potato-class)](../05-os-kernel/10-token-impersonation-potato-class.md), [DLL search-order hijacking and side-loading](../05-os-kernel/08-dll-search-order-hijacking-and-side-loading.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Living off the land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md), [Scheduled task and cron abuse](../05-os-kernel/12-scheduled-task-and-cron-abuse.md)
> **Standards:** CWE-250 Execution with Unnecessary Privileges / CWE-269 Improper Privilege Management / MITRE ATT&CK T1548.002 Bypass User Account Control / CAPEC-233

## 1. Summary

A UAC bypass lets an attacker running as a member of the local Administrators group silently elevate from the default medium-integrity token to a high-integrity (full administrator) token without the consent prompt the user would normally see. It abuses auto-elevating Windows binaries, hijacked registry or file paths, and trusted-directory logic. Because UAC is a convenience boundary rather than a hard security boundary, the strongest control is not to grant interactive users local administrator rights at all; where admin rights are unavoidable, set UAC to always prompt on the secure desktop and remove the auto-elevation conditions attackers rely on.

## 2. How the attack works

User Account Control runs most processes with a filtered (medium-integrity) token even when the user is an administrator, requiring an explicit consent prompt to obtain the full token. To keep common admin tasks smooth, Microsoft marks some signed system binaries to "auto-elevate" without a prompt. Bypasses exploit the gap between that convenience and the integrity boundary.

In depth:
- **Registry hijack of an auto-elevating process.** Some trusted binaries read a per-user registry key (under `HKCU`) to decide what to run. A medium-integrity process can write that key, so when the auto-elevating binary launches it executes attacker-chosen code at high integrity. The classic examples are `fodhelper.exe` and `eventvwr.exe` reading user-writable keys.
- **Trusted-directory / DLL issues.** Copying or redirecting into directories Windows treats as trusted, or an auto-elevating process loading a DLL from a writable path, yields elevation (see DLL search-order hijacking).
- **Token and COM elevation abuse.** Some auto-elevated COM objects (the "elevation moniker") can be invoked from medium integrity to perform privileged actions.
- **Why it matters.** Many endpoints still run day-to-day users as local admins, and malware loaders use UAC bypass to move from a user double-click to full admin for persistence and defense evasion. Microsoft explicitly states UAC is not a security boundary, so these techniques are "won't fix" by design and must be managed operationally.

Common root causes: interactive accounts that are local administrators, UAC configured below "always notify", and user-writable registry/file locations consulted by auto-elevating binaries.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker code runs at medium integrity as admin user"] --> B["Write user-writable registry or file path"]
    B --> C["Launch auto-elevating signed binary"]
    C --> D["Binary reads hijacked path and runs payload"]
    D --> E["Process runs at high integrity full admin"]
    P1["Remove local admin from interactive users"] -.blocks.-> A
    P2["UAC Always Notify on secure desktop"] -.blocks.-> C
    P3["App control blocks unsigned child processes"] -.blocks.-> D
    E --> X["Persistence and defense evasion"]
    D --> D1["Detect auto-elevator spawning odd child"]
    B --> D2["Detect writes to known hijack keys"]
```

## 4. Threat model

- **Preconditions:** the attacker already runs code as a user who is a member of the local Administrators group but holds only a filtered medium-integrity token; UAC is not set to always prompt, or an auto-elevation path is reachable.
- **Assets at risk / impact:** full local administrator rights, enabling persistence, driver/service installation, security-tool tampering, credential theft from LSASS, and a platform for lateral movement.
- **Affected environments:** Windows workstations and servers where interactive users are local admins; common on developer machines, SMB fleets, and unmanaged endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Remove local admin from standard interactive users | Prevent | P1 |
| UAC policy | Set UAC to "Always notify" on the secure desktop | Prevent | P1 |
| App control | WDAC / AppLocker to block unapproved child processes and DLLs | Prevent | P1 |
| Hardening | Enforce admin approval mode and deny elevation for standard users | Prevent | P2 |
| Attack surface | Monitor/lock user-writable keys read by auto-elevators | Prevent/Detect | P2 |
| Monitoring | Alert on auto-elevating binaries with anomalous children | Detect | P2 |
| Response | Reimage and rotate secrets on confirmed admin compromise | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory which users and groups are members of local Administrators across the fleet; this is the single biggest exposure.
- Review UAC settings (`EnableLUA`, `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop`) via GPO/MDM baseline and find machines that deviate.
- Confirm whether an application-control solution (WDAC or AppLocker) is deployed and in enforce mode.

### Phase 2 — Implement

1. **Eliminate standing local admin.** Move users to standard accounts and provide just-in-time elevation (LAPS for the local admin password, PAM/MDM-driven temporary elevation). This removes the precondition for every bypass.

2. **Set UAC to the strongest prompt.** Configure via GPO/MDM so consent is required on the secure desktop and standard users cannot elevate silently.

```reg
[HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]
"EnableLUA"=dword:00000001
"ConsentPromptBehaviorAdmin"=dword:00000002   ; prompt for consent on secure desktop
"ConsentPromptBehaviorUser"=dword:00000000    ; auto-deny for standard users
"PromptOnSecureDesktop"=dword:00000001
```

3. **Deploy application control.** Use WDAC (preferred) or AppLocker to allow only signed, approved binaries and to block execution/DLL loads from user-writable paths — this stops the payload even if a hijack key is set.

```powershell
# AppLocker: block executables and scripts from user-writable temp dirs (illustrative rule intent)
Get-AppLockerPolicy -Effective -Xml | Out-File C:\temp\applocker.xml
# Author deny rules for %OSDRIVE%\Users\*\AppData\Local\Temp\* in the console/GPO
```

4. **Reduce auto-elevation surface.** Where business need allows, monitor and lock down the specific user-writable registry keys consulted by auto-elevating binaries and keep Windows patched so newly reported variants are mitigated.

5. **Harden with attack-surface reduction.** Enable Microsoft Defender ASR rules that block credential theft and suspicious child-process creation, complementing UAC.

### Phase 3 — Roll out

- **Pilot:** remove local admin from a canary ring and provide the JIT elevation path; verify users can still perform sanctioned admin tasks.
- **Broad:** apply the UAC baseline and WDAC/AppLocker in audit mode fleet-wide, tune, then enforce.
- **Enforce:** block drift via GPO/MDM; review local-admin membership monthly. **Compatibility risks:** legacy apps that assume admin rights or write to protected paths may break — remediate with app fixes or per-app elevation, not by re-granting standing admin. **Rollback:** keep the prior baseline to restore quickly, but prefer per-app exceptions over disabling UAC.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Local-admin removal + JIT elevation | IAM / endpoint team | L |
| UAC baseline via GPO/MDM | Endpoint engineering | S |
| WDAC / AppLocker rollout | Endpoint security | L |
| ASR rules and tuning | Security operations | M |
| Detection engineering | SOC | M |

## 7. Verification and testing

- Query the effective UAC registry values across the fleet and confirm `EnableLUA=1`, `ConsentPromptBehaviorAdmin=2`, `PromptOnSecureDesktop=1`.
- Confirm local Administrators membership contains only approved break-glass and management identities.
- Verify WDAC/AppLocker is in enforce mode and that execution from user temp paths is denied in a test.
- In an authorized test only, confirm that known public bypass techniques no longer yield a high-integrity process; log any success as a gap.
- Regression-test sanctioned admin workflows (installers, management consoles) under the new policy.

## 8. Detection and monitoring

**Log sources:** Sysmon process creation (Event ID 1) and registry events (Event ID 12/13), Windows Security 4688 with command line, WDAC/AppLocker audit logs.

**Key signals:**
- Known auto-elevating binaries (for example `fodhelper.exe`, `eventvwr.exe`, `sdclt.exe`, `computerdefaults.exe`) spawning unexpected children such as script hosts or `cmd.exe`.
- Writes to the specific user-writable registry keys those binaries consult.
- A medium-to-high integrity transition without a corresponding consent prompt.

```
// Sysmon-based detection (Event ID 1): auto-elevator spawning a shell
Event.System.EventID == 1
AND ParentImage endswith_any ("\\fodhelper.exe", "\\eventvwr.exe", "\\sdclt.exe")
AND Image endswith_any ("\\cmd.exe", "\\powershell.exe", "\\wscript.exe")
// 'Event' fields are placeholder names for your SIEM schema
```

**Expected false positives:** legitimate administration and some installers invoke these binaries; tune by the child-process type and signing status.

## 9. Incident response playbook

1. **Triage:** confirm the elevation by correlating the auto-elevator parent, the child process, and any registry write to a known hijack key.
2. **Contain:** isolate the host; terminate the elevated process tree; preserve Sysmon and registry logs.
3. **Eradicate:** remove payloads and persistence (services, scheduled tasks, run keys, WMI subscriptions); clear the hijacked registry/file paths.
4. **Recover:** reimage if full admin was obtained; restore the UAC and app-control baseline.
5. **Rotate secrets:** reset credentials cached or entered on the host, including local admin (via LAPS) and any domain accounts used there.
6. **Lessons learned:** remove standing local admin from the affected user, add the technique's child-process pattern to detection, and verify app-control enforcement.

## 10. Implementation checklist

- [ ] Standard interactive users are not local administrators
- [ ] Just-in-time elevation / LAPS deployed for admin tasks
- [ ] UAC set to Always Notify on the secure desktop via GPO/MDM
- [ ] `ConsentPromptBehaviorUser` denies elevation for standard users
- [ ] WDAC or AppLocker in enforce mode, blocking user-writable path execution
- [ ] Defender ASR suspicious child-process rules enabled
- [ ] Windows cumulative updates current on all endpoints
- [ ] Detection for auto-elevators spawning shells/script hosts
- [ ] Detection for writes to known UAC-bypass registry keys
- [ ] Local Administrators membership reviewed monthly
- [ ] IR playbook includes reimage and credential rotation

## 11. References

- Microsoft Docs — How User Account Control works (and UAC is not a security boundary)
- Microsoft Docs — UAC Group Policy and registry settings reference
- MITRE ATT&CK — T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control
- Microsoft Windows Defender Application Control (WDAC) design guide
- Microsoft AppLocker documentation
- CIS Microsoft Windows Benchmark — User Account Control settings section
