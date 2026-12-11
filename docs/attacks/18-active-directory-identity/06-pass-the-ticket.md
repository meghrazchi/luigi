# Pass-the-ticket

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Golden ticket forgery](../18-active-directory-identity/04-golden-ticket-forgery.md), [Silver ticket forgery](../18-active-directory-identity/05-silver-ticket-forgery.md), [Kerberos delegation abuse](../18-active-directory-identity/09-kerberos-delegation-abuse.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** MITRE ATT&CK T1550.003 (Use Alternate Authentication Material: Pass the Ticket) / MITRE ATT&CK T1558 (Steal or Forge Kerberos Tickets)

## 1. Summary

Pass-the-ticket means stealing a valid Kerberos ticket (a TGT or a service ticket) and its session key from one machine's memory, then reusing it from another logon session or host to act as the victim, with no password and no hash needed. It matters because tickets of privileged users left on workstations and servers let an attacker move laterally until the ticket expires or is renewed. The controls that matter most are keeping privileged credentials off lower-tier machines (an admin tiering model) and protecting LSA secrets with Windows Defender Credential Guard, backed by short ticket lifetimes and the Protected Users group.

## 2. How the attack works

When a user logs on interactively, Windows caches Kerberos tickets and their session keys in the LSA (the `lsass.exe` process) so that single sign-on works. Anyone who gains local administrator or SYSTEM rights on that machine can read those cached tickets. A ticket is a bearer credential: with the ticket plus its session key, a client can present it to the KDC or to a service and is treated as the original user.

In depth:
- **TGT theft.** A stolen ticket-granting ticket lets the holder request service tickets for any service the victim can reach, for as long as the TGT is valid (10 hours by default) and renewable (7 days by default).
- **Service ticket theft.** A stolen service ticket (TGS) grants access to one service only, such as CIFS on a file server, but does not touch the KDC again, so it is quieter.
- **Ticket injection.** The stolen ticket is loaded into a different logon session, often on a different host, so the victim's identity appears to come from an unexpected source.
- **Relation to forged tickets.** Golden and silver tickets are forged rather than stolen; pass-the-ticket reuses real tickets. Detection overlaps, but the root cause differs (key compromise versus credential exposure on endpoints).

Real-world intrusions commonly chain this after initial host compromise: an attacker lands on a workstation or jump server where a helpdesk or domain admin has logged on, harvests their tickets, and pivots to servers and domain controllers. The underlying weakness is privileged identities logging on to machines that are less trusted than the identity itself.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains admin on a host"] --> B["Privileged user tickets cached in LSA"]
    B --> C["Tickets and session keys extracted from memory"]
    C --> D["Ticket injected into another logon session"]
    D --> E["Access to file shares, servers or DCs as victim"]
    E --> F["Lateral movement and privilege escalation"]
    T["Admin tiering and logon restrictions"] -.blocks.-> B
    CG["Credential Guard and LSA protection"] -.blocks.-> C
    PU["Protected Users and short TGT lifetime"] -.blocks.-> D
    LAPS["Unique local admin passwords and EDR"] -.blocks.-> A
    D --> M1["Ticket used from unexpected IP or host"]
    C --> M2["LSASS access alerts from EDR or Sysmon"]
```

## 4. Threat model

- **Preconditions:** attacker has local administrator or SYSTEM on a host where a target user has an active or recent logon session; tickets remain valid; the target services accept Kerberos from the attacker's network position.
- **Assets at risk / impact:** every resource the victim identity can reach; with a domain admin TGT, the whole domain (DCSync, GPO changes, persistence).
- **Affected environments:** Windows Active Directory domains, including hybrid environments; Linux hosts joined to AD that cache tickets in ccache files or keytabs (for example under `/tmp` or the kernel keyring).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Tiered admin model; Tier 0 accounts never log on to Tier 1/2 hosts | Prevent | P1 |
| Endpoint | Windows Defender Credential Guard on workstations and servers | Prevent | P1 |
| Endpoint | LSA protection (`RunAsPPL`) | Prevent | P1 |
| Identity | Privileged users in Protected Users group (4-hour TGT, no delegation, no RC4/DES) | Prevent | P1 |
| Remote access | Restricted Admin mode / Remote Credential Guard for RDP | Prevent | P2 |
| Endpoint | Windows LAPS for unique local admin passwords | Prevent | P1 |
| Policy | "Deny log on" user rights for privileged groups on lower tiers | Prevent | P2 |
| Monitoring | Ticket-use anomaly detection (4768/4769 IP mismatch), EDR LSASS-access alerts | Detect | P1 |
| Response | Force logoff, ticket purge, password reset, krbtgt rotation when TGTs or keys are at risk | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory privileged accounts (Domain Admins, Enterprise Admins, Administrators, Account Operators, server admins) and where they log on: query 4624 events by account and target host over 30 days.
- Report Credential Guard and LSA protection coverage across the fleet.
- Check Protected Users membership and confirm the domain functional level is Windows Server 2012 R2 or later (required for the DC-side protections).
- Review RDP usage by admins to jump hosts and whether Restricted Admin or Remote Credential Guard is used.
- Identify Linux hosts with AD integration and where ticket caches are stored.

### Phase 2 — Implement

1. **Enforce tiering.** Create Tier 0/1/2 admin accounts and apply "Deny log on locally", "Deny log on through Remote Desktop Services", "Deny access to this computer from the network" and "Deny log on as a batch job/service" for higher-tier groups on lower-tier OUs via GPO. Authentication policies and silos (Windows Server 2012 R2+) can restrict where Tier 0 accounts obtain TGTs.
2. **Enable Credential Guard** via GPO: Computer Configuration > Administrative Templates > System > Device Guard > Turn On Virtualization Based Security, with Credential Guard set to "Enabled with UEFI lock" (or without lock during pilot).
3. **Enable LSA protection.**

```powershell
# LSA protection (Protected Process Light) - reboot required
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
  -Name 'RunAsPPL' -PropertyType DWord -Value 1 -Force
# Confirm Credential Guard is running (SecurityServicesRunning contains 1)
(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
  -ClassName Win32_DeviceGuard).SecurityServicesRunning
```

4. **Add privileged users to Protected Users** (not service accounts or computer accounts, which can break).

```powershell
$admins = Get-ADGroupMember 'Domain Admins' -Recursive |
  Where-Object objectClass -eq 'user'
Add-ADGroupMember -Identity 'Protected Users' -Members $admins
Get-ADGroupMember 'Protected Users' | Select-Object Name, SamAccountName
```

5. **Shorten ticket lifetimes** where operationally acceptable: Default Domain Policy > Computer Configuration > Windows Settings > Security Settings > Account Policies > Kerberos Policy ("Maximum lifetime for user ticket", "Maximum lifetime for user ticket renewal").
6. **Protect RDP sessions** with Remote Credential Guard or Restricted Admin mode ("Restrict delegation of credentials to remote servers" policy) so admin credentials are not left on the target.
7. **Deploy Windows LAPS** so one compromised local admin password does not open every host.
8. **Linux AD hosts:** keep ccache files per-user with mode 0600, prefer kernel keyring caches, and protect keytabs (root-only, 0600).

### Phase 3 — Roll out

- **Pilot:** Credential Guard on IT admin workstations first; Protected Users for a handful of admin accounts; monitor for failures (NTLM-dependent tools, CredSSP, apps requiring delegation or RC4).
- **Broad:** expand Credential Guard to all supported hardware; apply tiering deny-logon GPOs OU by OU.
- **Enforce:** switch Credential Guard to UEFI lock; make Protected Users mandatory for all human admin accounts.
- **Compatibility risks:** Protected Users breaks NTLM, cached credential logons and delegation for members; Credential Guard blocks unconstrained delegation and some legacy VPN/Wi-Fi auth (MS-CHAPv2). **Rollback:** remove accounts from Protected Users; disable Credential Guard via GPO (UEFI-locked deployments need the documented opt-out procedure).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Admin tiering and deny-logon GPOs | Identity / AD team | L |
| Credential Guard and LSA protection rollout | Endpoint engineering | M |
| Protected Users and ticket lifetime policy | Identity / AD team | S |
| Remote Credential Guard for admin RDP | Endpoint / IT operations | S |
| Ticket-anomaly detections | SOC / detection engineering | M |

## 7. Verification and testing

- **Credential Guard / LSA:** `Win32_DeviceGuard` reports Credential Guard running; `msinfo32` shows "Credential Guard" under Virtualization-based security services running; System log event 12 from Wininit indicates LSA started as a protected process.
- **Tiering:** attempt (as a test Tier 0 account) to log on to a Tier 2 workstation and confirm it is denied; confirm via 4625 with the expected failure reason.
- **Protected Users:** `klist` on a member's session shows TGT lifetime of 4 hours and AES encryption types only.
- **Authorized purple-team test:** in scope and with written approval, a red team attempts ticket reuse from a hardened pilot host; confirm extraction fails and that the detection in section 8 fires on unhardened control hosts.

## 8. Detection and monitoring

**Log sources:** DC Security logs (4768 TGT requested, 4769 service ticket requested, 4770 service ticket renewed), host 4624/4634 logons, EDR telemetry (LSASS access), Sysmon Event ID 10 (ProcessAccess on `lsass.exe`), Microsoft Defender for Identity if deployed.

**Key signals:**
- A 4769 for an account from an IP address that has no matching 4768 for that account (ticket issued to one host, used from another).
- The same account's tickets used from several hosts in a short window.
- Non-system processes opening `lsass.exe` with memory-read access.
- 4624 logon type 3 using Kerberos for a privileged account on a host it does not normally access.

```kql
// SecurityEvent is the Microsoft Sentinel table; field names may vary by connector
let tgt = SecurityEvent
  | where EventID == 4768
  | project TargetUserName, TgtIp = IpAddress, TimeGenerated;
SecurityEvent
| where EventID == 4769 and TargetUserName !endswith "$"
| join kind=leftanti (tgt) on $left.TargetUserName == $right.TargetUserName, $left.IpAddress == $right.TgtIp
| summarize Services = make_set(ServiceName), Count = count()
    by TargetUserName, IpAddress, bin(TimeGenerated, 1h)
| where Count > 3
```

**Expected false positives:** NAT, VPN concentrators and load balancers that change source IPs; DHCP address changes; hosts that roam between wired and wireless; long-running sessions whose TGT was issued before the lookback window.

## 9. Incident response playbook

1. **Triage:** identify the account whose ticket was reused, the source host where it was cached and the hosts where it was used; check whether the account is privileged.
2. **Contain:** isolate the source host with EDR; disable the affected account or reset its password twice (to invalidate keys for new tickets); purge tickets on affected hosts (`klist purge`) and force logoff.
3. **Scope:** review 4769/4624 for all services accessed with the ticket; look for persistence (new accounts, GPO changes, scheduled tasks, replication rights).
4. **Eradicate:** if a TGT for a Tier 0 account or the krbtgt key may be compromised, reset krbtgt twice with an interval longer than the maximum ticket lifetime; rebuild compromised hosts.
5. **Recover:** restore normal access, re-enable accounts with new credentials, confirm no anomalous ticket use persists.
6. **Lessons learned:** find why a privileged credential was on that host; close the tiering gap and extend Credential Guard coverage.

## 10. Implementation checklist

- [ ] Admin accounts split by tier with deny-logon GPOs on lower tiers
- [ ] Credential Guard enabled and reporting on all supported endpoints and servers
- [ ] LSA protection (`RunAsPPL`) enabled
- [ ] All human privileged accounts in Protected Users
- [ ] Kerberos ticket lifetimes reviewed and documented
- [ ] Remote Credential Guard or Restricted Admin for admin RDP
- [ ] Windows LAPS deployed for local administrator accounts
- [ ] Linux ccache and keytab permissions hardened
- [ ] Detection for 4769 without matching 4768 source IP
- [ ] EDR/Sysmon alert on LSASS memory access
- [ ] IR runbook covers ticket purge, password reset and krbtgt rotation

## 11. References

- MITRE ATT&CK T1550.003 — Use Alternate Authentication Material: Pass the Ticket
- Microsoft: Protected Users Security Group
- Microsoft: Configure Credential Guard
- Microsoft: Configuring Additional LSA Protection
- Microsoft: Securing privileged access — enterprise access model
- Microsoft: Remote Credential Guard
- CIS Microsoft Windows Server Benchmark — Kerberos Policy and User Rights Assignment sections
