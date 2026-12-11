# LDAP and SMB null sessions

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Account enumeration](../09-authentication-session/16-account-enumeration.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [SMB relay](../10-network/14-smb-relay.md), [Port scanning and recon](../10-network/06-port-scanning-recon.md), [AS-REP roasting](../18-active-directory-identity/01-as-rep-roasting.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-306 / MITRE ATT&CK T1087.002, T1069.002, T1135, T1201

## 1. Summary

A null session is an unauthenticated (anonymous) connection to a directory or file service. When domain controllers, file servers or LDAP directories allow anonymous SMB/RPC enumeration or anonymous LDAP binds with read access, anyone on the network can list users, groups, shares and the password policy without a credential. That reconnaissance feeds password spraying, targeted phishing and roasting attacks. The control that matters most is restricting anonymous access: enforce the Windows "Network access" security options that block anonymous enumeration, keep Anonymous Logon out of permissive groups, and require authentication for LDAP reads.

## 2. How the attack works

Older Windows versions allowed an anonymous user to connect to the `IPC$` share and query named pipes (such as SAMR and LSARPC) to enumerate accounts and shares; this was needed for legacy domain trusts and Windows NT interoperability. Modern defaults are much stricter, but upgrades, compatibility settings and directory permissions often re-enable it.

In depth:
- **SMB/RPC null sessions.** An unauthenticated SMB session to `IPC$` that is allowed to bind to SAMR or LSARPC can return lists of users, groups, group membership, SIDs and the domain password policy (lockout threshold, minimum length).
- **Anonymous SID/name translation.** If anonymous SID-to-name lookups are allowed, an unauthenticated client can enumerate accounts by walking relative IDs.
- **Pre-Windows 2000 Compatible Access.** Domains upgraded from old versions may still have "Anonymous Logon" or "Everyone" in this group, which grants broad read access to user and group objects.
- **Anonymous LDAP.** Active Directory allows anonymous reads of the rootDSE by design (server capabilities, naming contexts). Beyond that, anonymous LDAP operations are blocked unless the forest `dsHeuristics` attribute enables them. Non-AD directories (OpenLDAP and appliances) frequently allow anonymous binds with read access to the whole tree by default.
- **Samba and NAS devices.** Samba servers or storage appliances configured with guest access or permissive `restrict anonymous` values expose share lists and sometimes file contents.

Why it matters: enumeration is quiet and fast. A full user list plus the lockout policy lets an attacker tune password spraying to stay under thresholds, find service accounts to roast, and map privileged groups before any credential is compromised.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Unauthenticated host on network"] --> B["Anonymous SMB session or LDAP bind"]
    B --> C["Enumerates users, groups, shares, policy"]
    C --> D["Targeted spraying and roasting"]
    D --> E["Initial credential compromise"]
    F["Firewall limits 139, 445, 389 to needed clients"] -.blocks.-> A
    G["RestrictAnonymous and RestrictAnonymousSAM"] -.blocks.-> B
    H["RestrictNullSessAccess and empty null pipes"] -.blocks.-> B
    I["Anonymous removed from Pre-Windows 2000 group"] -.blocks.-> C
    J["LDAP requires authenticated bind"] -.blocks.-> C
    K["Lockout policy and MFA"] -.blocks.-> E
    B --> D1["ANONYMOUS LOGON 4624 alert"]
    D --> D2["Spraying pattern alert"]
```

## 4. Threat model

- **Preconditions:** network reachability to SMB (TCP 139/445) or LDAP (TCP/UDP 389, 636, 3268) on a server permitting anonymous access; legacy compatibility settings or permissive directory ACLs.
- **Assets at risk / impact:** confidentiality of directory data (usernames, group membership, descriptions that sometimes contain passwords), password policy, share names and possibly share contents; indirect impact through enabling credential attacks.
- **Affected environments:** Active Directory domain controllers (especially upgraded domains), Windows file servers, Samba servers, NAS appliances, OpenLDAP and other LDAP directories, legacy applications that require anonymous lookup.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Windows policy | Do not allow anonymous enumeration of SAM accounts and shares | Prevent | P1 |
| Windows policy | Restrict anonymous access to Named Pipes and Shares; empty null-session pipes/shares | Prevent | P1 |
| Windows policy | Allow anonymous SID/Name translation: Disabled | Prevent | P1 |
| AD | Remove Anonymous Logon and Everyone from Pre-Windows 2000 Compatible Access | Prevent | P1 |
| AD | `dsHeuristics` does not enable anonymous LDAP operations | Prevent | P1 |
| LDAP (non-AD) | Disable anonymous bind; ACLs require authentication | Prevent | P1 |
| Samba / NAS | `restrict anonymous = 2`, no guest shares | Prevent | P2 |
| Network | Limit SMB/LDAP to clients that need them; never expose externally | Prevent | P1 |
| Monitoring | Alert on anonymous logons and enumeration bursts | Detect | P2 |
| Response | Exposure review and credential-attack watch playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List DCs, file servers, NAS and LDAP directories, and where SMB/LDAP is reachable from (user VLANs, guest, VPN, internet).
- Read effective security options on each server class (`HKLM\SYSTEM\CurrentControlSet\Control\Lsa` and `...\Services\LanmanServer\Parameters`) and the applied GPOs.
- Check membership of the "Pre-Windows 2000 Compatible Access" group in every domain.
- Read the `dsHeuristics` attribute on `CN=Directory Service,CN=Windows NT,CN=Services` in the configuration partition.
- Review OpenLDAP/appliance directory ACLs and Samba `smb.conf` settings for anonymous or guest access.

### Phase 2 — Implement

1. **Windows security options by GPO** (Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > Security Options):
   - Network access: Do not allow anonymous enumeration of SAM accounts — Enabled
   - Network access: Do not allow anonymous enumeration of SAM accounts and shares — Enabled
   - Network access: Allow anonymous SID/Name translation — Disabled
   - Network access: Let Everyone permissions apply to anonymous users — Disabled
   - Network access: Restrict anonymous access to Named Pipes and Shares — Enabled
   - Network access: Named Pipes / Shares that can be accessed anonymously — empty (DCs may need a minimal list; test first)
2. **Equivalent registry values** for verification and non-domain hosts:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Lsa
  RestrictAnonymous          REG_DWORD  1
  RestrictAnonymousSAM       REG_DWORD  1
  EveryoneIncludesAnonymous  REG_DWORD  0
HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
  RestrictNullSessAccess     REG_DWORD  1
  NullSessionPipes           REG_MULTI_SZ  (empty)
  NullSessionShares          REG_MULTI_SZ  (empty)
```

3. **Clean the Pre-Windows 2000 group.** Remove anonymous principals (verify no legacy dependency first).

```powershell
$grp = "Pre-Windows 2000 Compatible Access"
Get-ADGroupMember -Identity $grp | Select-Object Name, SID
# S-1-5-7 = Anonymous Logon, S-1-1-0 = Everyone
Remove-ADGroupMember -Identity $grp -Members "S-1-5-7" -Confirm:$false
Remove-ADGroupMember -Identity $grp -Members "S-1-1-0" -Confirm:$false
```

4. **AD anonymous LDAP.** Ensure the seventh character of `dsHeuristics` is not `2` (which permits anonymous LDAP operations beyond rootDSE); clear it if set.
5. **OpenLDAP.** Disallow anonymous binds and require authentication for reads.

```text
# slapd.conf style (use the equivalent olcDisallows / olcRequires in cn=config)
disallow bind_anon
require authc
access to *
    by self write
    by users read
    by anonymous auth
```

6. **Samba / NAS.** Set `restrict anonymous = 2` and `map to guest = Never` in `[global]`, remove `guest ok = yes` shares, and disable SMBv1.
7. **Network restriction.** Block SMB and LDAP at the perimeter; allow DC ports only from domain members, and file-server SMB only from client VLANs that need it; deny guest and IoT VLANs.
8. **Reduce what enumeration reveals.** Remove passwords or hints from user `description` fields and keep the lockout policy plus MFA so a user list alone is less useful.

### Phase 3 — Roll out

- **Pilot:** apply the GPO to member servers first, then one DC; enable LDAP diagnostics to find clients relying on anonymous binds.
- **Broad:** apply to all DCs and file servers; switch non-AD directories to authenticated binds after updating application service accounts.
- **Enforce:** compliance scans (CIS / Microsoft Security Baseline) flag drift; changes to `dsHeuristics` and the Pre-Windows 2000 group alert.
- **Compatibility risks:** legacy NT4-era trusts, old printers/scanners, some Linux or appliance integrations and applications using anonymous LDAP lookups may fail. **Rollback:** re-add a specific named pipe or share to the allow list, or temporarily revert the GPO for a scoped OU, rather than reopening globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Exposure and settings audit | AD / Windows team | S |
| Security options GPO rollout | AD / Windows team | S |
| Pre-Windows 2000 group cleanup | AD / identity team | S |
| Non-AD LDAP and Samba hardening | Linux / storage team | M |
| Application service-account binds | Application owners | M |
| Network restriction of SMB/LDAP | Network security | M |
| Detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Settings:** confirm registry values and group membership on every DC and server class.

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' |
  Select-Object RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' |
  Select-Object RestrictNullSessAccess, NullSessionPipes, NullSessionShares
Get-ADGroupMember "Pre-Windows 2000 Compatible Access" | Select-Object Name, SID
```

- **Authorized negative tests:** from an in-scope test host without credentials, confirm an anonymous share listing and an anonymous LDAP search of the domain naming context are both refused, while a rootDSE query still succeeds (expected AD behavior).

```bash
smbclient -N -L //dc01.example.internal          # expect access denied
ldapsearch -x -H ldap://dc01.example.internal -b "" -s base namingContexts   # rootDSE: allowed
ldapsearch -x -H ldap://dc01.example.internal -b "DC=example,DC=internal" "(objectClass=user)" sAMAccountName   # expect error or no entries
```

- **Baseline scans:** Microsoft Security Compliance Toolkit or CIS-CAT reports pass for the "Network access" settings.

## 8. Detection and monitoring

**Log sources:** Windows Security log on DCs and file servers, Directory Service log, Samba logs, LDAP server access logs, network IDS, firewall logs.

**Key signals:**
- Event 4624 with `TargetUserName` "ANONYMOUS LOGON", logon type 3, from workstation or unknown subnets, especially followed by many SAMR/LSARPC requests.
- Event 5145 (detailed file share auditing) for `IPC$` access to `samr` or `lsarpc` by anonymous sessions.
- Anonymous bind entries in OpenLDAP logs; large result sets to unauthenticated clients.
- Changes to the Pre-Windows 2000 group (event 4728/4732/4756 depending on group scope) or to `dsHeuristics` (event 5136).

```kql
SecurityEvent
| where EventID == 4624 and TargetUserName == "ANONYMOUS LOGON" and LogonType == 3
| where IpAddress !in ("127.0.0.1", "::1", "-")
| summarize Logons = count(), Hosts = dcount(Computer) by IpAddress, bin(TimeGenerated, 15m)
| where Logons > 10
```

**Expected false positives:** some legitimate anonymous NTLM logons occur in Windows environments (certain RPC and legacy clients), vulnerability scanners, and monitoring tools; baseline normal sources and alert on new ones or bursts.

## 9. Incident response playbook

1. **Triage:** identify the source host and which server allowed anonymous access; determine what was enumerated (users, groups, shares, policy).
2. **Contain:** block the source, apply the restrictive GPO or LDAP setting to the exposed server immediately, and remove guest/anonymous share access.
3. **Scope:** treat the user list and policy as disclosed; watch for follow-on password spraying, AS-REP roasting and Kerberoasting against enumerated accounts.
4. **Eradicate:** fix the root cause (GPO drift, `dsHeuristics`, group membership, Samba config) and add compliance checks for it.
5. **Recover:** reset passwords for accounts with weak passwords or exposed description fields; strengthen lockout and MFA coverage.
6. **Lessons learned:** add the server class to the baseline scope and the source subnet to network restrictions.

## 10. Implementation checklist

- [ ] Anonymous SAM and share enumeration disabled by GPO
- [ ] Anonymous SID/Name translation disabled
- [ ] `RestrictNullSessAccess` = 1 with empty null-session pipes and shares
- [ ] Everyone permissions do not apply to anonymous users
- [ ] Anonymous Logon and Everyone removed from Pre-Windows 2000 Compatible Access
- [ ] `dsHeuristics` does not enable anonymous LDAP operations
- [ ] Non-AD LDAP disallows anonymous bind and requires authentication
- [ ] Samba/NAS `restrict anonymous = 2`, no guest shares, SMBv1 off
- [ ] SMB/LDAP reachable only from required networks
- [ ] Authorized anonymous-access negative tests pass
- [ ] Alerts on anonymous logon bursts and group or `dsHeuristics` changes
- [ ] Playbook includes monitoring for follow-on spraying

## 11. References

- Microsoft Learn — Security policy settings: "Network access" options (anonymous enumeration, named pipes and shares, SID/Name translation)
- Microsoft Security Baselines (Security Compliance Toolkit) for Windows Server
- CIS Microsoft Windows Server Benchmark — Security Options: Network access
- Microsoft documentation on the `dsHeuristics` attribute and anonymous LDAP operations
- OpenLDAP Software Administrator's Guide — Access Control and security considerations
- Samba smb.conf(5) manual — `restrict anonymous`, `map to guest`
- MITRE ATT&CK T1087.002 Account Discovery: Domain Account; T1135 Network Share Discovery
