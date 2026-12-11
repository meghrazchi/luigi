# Pass-the-hash

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [NTLM relay](../10-network/15-ntlm-relay.md), [SMB relay](../10-network/14-smb-relay.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md)
> **Standards:** CWE-836 / MITRE ATT&CK T1550.002, T1003.001 / CAPEC-644

## 1. Summary

Pass-the-hash (PtH) reuses a stolen NTLM password hash to authenticate as a user without ever cracking it, because NTLM accepts the hash as proof of identity. After dumping hashes from one compromised Windows host, an attacker moves laterally to every system where that account — often a shared local administrator — is valid. The most important controls are unique local admin passwords (Windows LAPS), Credential Guard/LSA protection to keep hashes out of reach, and admin tiering so privileged hashes never land on workstations.

## 2. How the attack works

A stolen NTLM password hash is used to authenticate directly, with no need to crack it. Windows NTLM accepts the hash as proof, so an attacker who dumps hashes from one machine (from LSASS memory or the local SAM) reuses them to authenticate to others as that user.

It is a core lateral-movement technique in Active Directory environments: a shared local Administrator password across workstations, or a domain admin who has logged on to a compromised workstation, turns one foothold into domain-wide access.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains admin on one host"] --> A2["Dumps NTLM hashes from LSASS or SAM"]
    A2 --> A3["Authenticates to other hosts with the hash over SMB, WMI or RDP"]
    A3 --> A4["Reaches host where privileged account is cached"]
    A4 --> A5["Domain compromise"]
    C1["Credential Guard and LSA protection RunAsPPL"] -.blocks.-> A2
    C2["Windows LAPS unique local admin passwords"] -.blocks.-> A3
    C3["Deny network logon for local admins and host firewall"] -.blocks.-> A3
    C4["Admin tiering and Protected Users"] -.blocks.-> A4
    C5["Restrict NTLM"] -.blocks.-> A3
    D1["Detect: Sysmon 10 lsass access, 4624 type 3 NTLM fan-out, 4624 type 9 seclogo"] -.monitors.-> A2
    D2["Detect: Defender for Identity pass-the-hash alert"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** Local admin on at least one Windows host; reusable credentials (shared local admin password, privileged accounts logging on to lower-tier machines); NTLM allowed; SMB/RDP reachable between hosts.
- **Assets at risk / impact:** Every host sharing the credential, domain controllers if Tier 0 hashes are exposed, data and backups; ransomware staging.
- **Affected environments:** Windows / Active Directory networks, hybrid environments, also Samba and other NTLM-accepting services.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Credential Guard (VBS, UEFI lock) | Prevent | P1 |
| Endpoint | LSA protection (`RunAsPPL`) | Prevent | P1 |
| Identity | Windows LAPS on all workstations and servers | Prevent | P1 |
| Identity | Admin tiering; Tier 0 admins in Protected Users | Prevent | P1 |
| Endpoint | Deny network/RDP logon for local admin accounts on workstations | Prevent | P1 |
| Endpoint | `LocalAccountTokenFilterPolicy = 0` (UAC remote restrictions) | Prevent | P2 |
| Domain | Audit then restrict NTLM | Prevent | P2 |
| Network | Block workstation-to-workstation SMB/RDP | Prevent | P2 |
| Monitoring | LSASS access, NTLM fan-out, MDI alerts | Detect | P1 |
| Process | Credential reset and host isolation runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Check whether local Administrator passwords are shared (LAPS coverage report; hosts without `msLAPS-PasswordExpirationTime`).
- Identify where privileged accounts log on (4624 events for Domain Admins on non-Tier-0 hosts).
- Query Credential Guard and RunAsPPL status fleet-wide.
- Enable NTLM auditing to find dependencies before restricting.

### Phase 2 — Implement

1. **Credential Guard and LSA protection.** Enable Credential Guard (VBS + Secure Boot) via GPO `Computer Configuration\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security` → Credential Guard "Enabled with UEFI lock", or the Intune settings catalog; enable LSA protection (`RunAsPPL`).

```powershell
# LSA protection for lsass.exe
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL `
  -Value 1 -PropertyType DWord -Force
# Keep UAC remote restrictions on: local admin accounts get filtered tokens over the network
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
  -Name LocalAccountTokenFilterPolicy -Value 0 -PropertyType DWord -Force
```

2. **Windows LAPS.** Deploy via GPO `System\LAPS` or Intune so every local admin password is unique and rotated.

```powershell
Update-LapsADSchema
Set-LapsADComputerSelfPermission -Identity "OU=Workstations,DC=corp,DC=example"
# then configure GPO: Configure password backup directory = Active Directory,
# Password Settings (length 20+, age 30 days)
```

3. **Tiering.** Put Tier 0 admins in Protected Users (no NTLM, no cached credentials, no delegation) and apply "Deny access to this computer from the network" and "Deny log on through Remote Desktop Services" for the `Local account and member of Administrators group` principal on workstations. Use dedicated admin workstations (PAWs) for Tier 0.
4. **NTLM.** Audit then restrict: `Network security: Restrict NTLM: Audit NTLM authentication in this domain`, review Operational log events, then move to Deny with exceptions.
5. **Network.** Block workstation-to-workstation SMB (445) and RDP (3389) with Windows Defender Firewall GPO rules; allow only from management hosts.

```powershell
New-NetFirewallRule -DisplayName "Block inbound SMB from workstations" -Direction Inbound `
  -Protocol TCP -LocalPort 445 -RemoteAddress 10.20.0.0/16 -Action Block -Profile Domain
```

### Phase 3 — Roll out

- **Pilot:** LAPS and RunAsPPL on an IT pilot group; Credential Guard on new hardware; check for incompatible LSA plug-ins (smart card/SSO providers) via audit-mode event logs.
- **Broad:** Roll by OU; add Tier 0 accounts to Protected Users after testing their workflows.
- **Enforce:** NTLM restriction after audit shows dependencies addressed; firewall rules enforced.
- **Compatibility risks:** Legacy apps requiring NTLM or unconstrained delegation; third-party LSA modules blocked by RunAsPPL; Credential Guard breaking NTLMv1/MS-CHAPv2-based Wi-Fi/VPN; UEFI lock requires physical presence to disable.
- **Rollback:** Remove registry values / GPO (UEFI-locked Credential Guard needs the documented opt-out tool); move accounts out of Protected Users.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Windows LAPS deployment | Windows / endpoint team | M |
| Credential Guard and RunAsPPL | Endpoint engineering | M |
| Admin tiering and PAWs | Identity / AD team | L |
| NTLM audit and restriction | AD team | L |
| Lateral-movement detections | SOC | M |

## 7. Verification and testing

- `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard` lists `1` (Credential Guard) in `SecurityServicesRunning`.
- `Get-LapsADPassword -Identity <host>` confirms LAPS is managing the machine (do not print the password in shared output).
- `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL` returns 1; System event confirms LSASS started as protected process.
- `Get-ADGroupMember "Protected Users"` contains all Tier 0 admins.
- AD assessment tools (PingCastle, Purple Knight) report LAPS coverage and privileged logon hygiene.

## 8. Detection and monitoring

**Log sources:** Windows Security log, Sysmon, Defender for Endpoint/Identity, NTLM Operational log.

**Key signals:** Windows event 4624 Logon Type 3 with NTLM from workstations to many hosts for admin accounts; 4624 Logon Type 9 (NewCredentials, logon process `seclogo`); Sysmon Event ID 10 (process access) targeting `lsass.exe`; Defender for Identity "Suspected identity theft (pass-the-hash)".

```kusto
SecurityEvent
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName == "NTLM"
| where TargetUserName !endswith "$"
| summarize Hosts = dcount(Computer) by TargetUserName, IpAddress, bin(TimeGenerated, 30m)
| where Hosts > 5
```

**Expected false positives:** vulnerability scanners and management tools using NTLM, backup agents, IT admins performing legitimate mass operations (document and allowlist).

## 9. Incident response playbook

1. **Triage:** Identify the source host of hash use, accounts involved, and destination hosts reached.
2. **Contain:** Isolate the source host (EDR network isolation); disable or reset affected accounts; rotate LAPS passwords on reached hosts.
3. **Eradicate:** Reimage compromised hosts; reset passwords of all accounts that logged on to them; if Tier 0 exposure is suspected, reset `krbtgt` twice (with replication interval between).
4. **Recover:** Restore services, confirm no persistence (new accounts, services, scheduled tasks).
5. **Lessons learned:** Close the tiering gap that exposed the privileged hash; expand Credential Guard coverage.

## 10. Implementation checklist

- [ ] Windows LAPS deployed and verified on all hosts
- [ ] Credential Guard enabled on supported hardware
- [ ] LSA protection `RunAsPPL` enabled
- [ ] `LocalAccountTokenFilterPolicy` = 0
- [ ] Deny network and RDP logon for local admins on workstations
- [ ] Tier 0 admins in Protected Users; PAWs in use
- [ ] NTLM audited, then restricted
- [ ] Workstation-to-workstation SMB/RDP blocked
- [ ] Sysmon Event ID 10 on `lsass.exe` collected and alerted
- [ ] NTLM fan-out detection deployed
- [ ] Defender for Identity alerts routed to SOC
- [ ] IR runbook including credential and `krbtgt` reset

## 11. References

- Microsoft: Mitigating Pass-the-Hash and Other Credential Theft (v1 and v2 whitepapers)
- Microsoft Learn: Credential Guard overview and configuration
- Microsoft Learn: Configure added LSA protection
- Microsoft Learn: Windows LAPS overview
- Microsoft Learn: Enterprise access model (admin tiering)
- CIS Microsoft Windows 11 / Windows Server Benchmarks — User Rights Assignment
- MITRE ATT&CK T1550.002 Pass the Hash
