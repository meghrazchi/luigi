# DCSync

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [DCShadow](../18-active-directory-identity/03-dcshadow.md), [Golden ticket forgery](../18-active-directory-identity/04-golden-ticket-forgery.md), [ACL/DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** MITRE ATT&CK T1003.006 (OS Credential Dumping: DCSync)

## 1. Summary

DCSync abuses the legitimate directory replication protocol (MS-DRSR) to ask a domain controller for password data, as if the requester were another DC. Any principal holding the "Replicating Directory Changes" and "Replicating Directory Changes All" extended rights on the domain naming context can retrieve the hashes of every account, including `krbtgt`, without touching LSASS or the `ntds.dit` file. The control that matters most is ensuring only domain controllers (and a small, tier 0-protected set of sync accounts) hold those replication rights, with alerting on any replication request from a non-DC.

## 2. How the attack works

Domain controllers keep each other in sync with the Directory Replication Service Remote Protocol (MS-DRSR), exposed over RPC as the DRSUAPI interface. A DC that needs updates calls `IDL_DRSGetNCChanges`, and the source DC returns changed objects, including secret attributes such as `unicodePwd`, `supplementalCredentials` and the password history, when the caller holds the right permissions.

In depth:
- **The permissions.** Replication is authorized by extended rights on the domain root object: DS-Replication-Get-Changes (`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`) and DS-Replication-Get-Changes-All (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`). Together they allow retrieval of secret attributes. By default they are held by Domain Controllers, Enterprise Domain Controllers, Administrators, Domain Admins and Enterprise Admins.
- **Who else gets them.** Directory synchronization tools (for example the Microsoft Entra Connect sync account), identity management products and backup or auditing tools are often granted these rights. Stale or over-broad grants to users, groups or service accounts are the classic "shadow admin" finding.
- **No host artifacts.** The request is a normal network RPC call to a DC; nothing runs on the DC, and no file is copied, which makes DCSync quieter than dumping `ntds.dit`.
- **Impact chain.** The `krbtgt` hash enables golden tickets; administrator hashes enable pass-the-hash; the whole dataset enables offline cracking and long-term persistence.
- **Persistence variant.** An attacker with temporary Domain Admin rights can grant replication rights to an inconspicuous account, keeping DCSync capability after losing admin group membership.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains principal with replication rights"] --> B["RPC connection to DC DRSUAPI interface"]
    B --> C["DRSGetNCChanges request for secrets"]
    C --> D["DC returns password hashes"]
    D --> E["Golden ticket, pass-the-hash, domain takeover"]
    P1["Replication rights only on DCs and tier 0 sync accounts"] -.blocks.-> A
    P2["Tier 0 isolation of sync servers"] -.blocks.-> A
    P3["Firewall DRSUAPI to DC-to-DC and sync hosts"] -.blocks.-> B
    R1["krbtgt double reset and credential rotation"] -.blocks.-> E
    C --> D1["Event 4662 with replication GUIDs from non-DC account"]
    B --> D2["Network alert on DRSUAPI from non-DC IP"]
    A --> D3["Event 5136 on domain root DACL change"]
```

## 4. Threat model

- **Preconditions:** control of an account that holds both replication extended rights on the domain NC (directly, by group, or by inheritance); network reach to a writable DC's RPC endpoints.
- **Assets at risk / impact:** every credential in the domain: user and service NT hashes and Kerberos keys, `krbtgt`, trust keys and computer accounts. Effectively full and persistent domain compromise.
- **Affected environments:** all on-premises Active Directory domains; hybrid environments where a sync server or its account holds replication rights; Samba AD DCs implementing DRSUAPI.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Directory | Remove replication rights from all non-DC principals except approved sync accounts | Prevent | P1 |
| Directory | Treat any account with replication rights as tier 0 | Prevent | P1 |
| Host | Harden and isolate sync servers (Entra Connect) as tier 0 assets | Prevent | P1 |
| Network | Restrict RPC to DCs from non-DC subnets where feasible | Prevent | P2 |
| Monitoring | SACL and alert on 4662 with replication GUIDs by non-DC accounts | Detect | P1 |
| Monitoring | Alert on 5136 changes to the domain root DACL | Detect | P1 |
| Monitoring | Network sensor (Defender for Identity or NDR) for DRSUAPI from non-DCs | Detect | P1 |
| Response | krbtgt double reset and privileged credential rotation | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate every ACE on the domain root granting the two replication rights (and `GenericAll` or `WriteDacl`, which can grant them).
- Resolve group-based grants to individual members, including nested groups.
- Identify sync and backup products that legitimately need replication rights and the hosts they run on.
- Confirm DC audit policy includes "Audit Directory Service Access" and that the domain root SACL audits the replication rights.

```powershell
Import-Module ActiveDirectory
$domainDN = (Get-ADDomain).DistinguishedName
$guids = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',  # Get-Changes
           '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')  # Get-Changes-All
(Get-Acl "AD:\$domainDN").Access |
  Where-Object { $_.ObjectType.Guid -in $guids -or
                 $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl' } |
  Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, IsInherited |
  Sort-Object IdentityReference | Format-Table -AutoSize
```

### Phase 2 — Implement

1. **Remove unnecessary grants.** For each principal that is not a DC group, built-in tier 0 group or approved sync account, remove the ACE (with change approval and a backup of the current ACL via `Get-Acl | Export-Clixml`).

```powershell
$path = "AD:\$domainDN"
$acl  = Get-Acl $path
$acl | Export-Clixml "C:\Backup\domainroot-acl-$(Get-Date -f yyyyMMdd).xml"
$bad  = $acl.Access | Where-Object {
  $_.IdentityReference -eq 'CONTOSO\svc-legacy-backup' -and
  $_.ObjectType.Guid -in $guids }
foreach ($ace in $bad) { [void]$acl.RemoveAccessRule($ace) }
Set-Acl -Path $path -AclObject $acl
```

2. **Tier 0 the remaining holders.** Sync accounts and their servers get tier 0 treatment: dedicated admin accounts, no internet browsing, privileged access workstations, EDR, restricted logon rights, and membership-change alerting.
3. **Empty privileged groups.** Keep Domain Admins, Enterprise Admins and Administrators minimal; use just-in-time elevation where possible.
4. **Audit SACL on the domain root.** Add an audit entry for Everyone (Success) on the two replication extended rights, so 4662 is generated. Ensure "Audit Directory Service Access" is enabled on DCs.

```text
Computer Configuration > Policies > Windows Settings > Security Settings >
  Advanced Audit Policy Configuration > Audit Policies > DS Access
    Audit Directory Service Access   : Success, Failure
    Audit Directory Service Changes  : Success
```

5. **Network restriction.** Where segmentation allows, permit RPC (TCP 135 and the dynamic range used by DRSUAPI) to DCs only from DCs, sync servers and approved management hosts; other clients still need Kerberos, LDAP and SMB.
6. **Deploy a DC network sensor** (for example Microsoft Defender for Identity, which has a built-in suspected DCSync alert) so detection does not depend solely on SACLs.

### Phase 3 — Roll out

- **Pilot:** remove one low-risk stale grant, monitor the owning application for a week, then proceed.
- **Broad:** remove all stale grants; onboard 4662 and network alerts with an allowlist of DC and sync-account identities.
- **Enforce:** quarterly ACL review of the domain root; any new replication grant requires tier 0 change approval and triggers an alert.
- **Compatibility risks:** sync or backup products silently relying on the rights will fail (password hash sync, identity provisioning). **Rollback:** re-apply the exported ACL from the backup file for that single ACE.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain root ACL inventory | AD security / tier 0 admins | S |
| Remove stale replication grants | AD security / tier 0 admins | S |
| Tier 0 hardening of sync servers | Identity and server teams | M |
| SACL and audit policy | AD team | S |
| Network sensor and alerts | SOC / detection engineering | M |
| RPC segmentation | Network security | L |

## 7. Verification and testing

- Re-run the Phase 1 script; only DC groups, built-in tier 0 groups and documented sync accounts remain.
- Confirm the SACL exists: `(Get-Acl "AD:\$domainDN" -Audit).Audit` lists the replication GUIDs.
- In an authorized, in-scope test, trigger a replication request from a lab non-DC account that holds the rights, and confirm 4662 is logged and the alert fires; then remove the test grant.
- Use an authorized AD assessment tool (PingCastle, Purple Knight, BloodHound in defensive mode) and confirm no unexpected principals have DCSync rights.

## 8. Detection and monitoring

**Log sources:** DC Security log (4662, 5136, 4728/4732/4756 group changes), Defender for Identity or NDR, Entra Connect server logs.

**Key signals:**
- 4662 where `Properties` contains either replication GUID and the subject is not a DC computer account (`$`) or approved sync account.
- DRSUAPI RPC traffic originating from a workstation or member server IP.
- 5136 on the domain root `nTSecurityDescriptor`.

```kql
let ReplGuids = dynamic(["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                         "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"]);
let Allowed = dynamic(["MSOL_placeholder", "Sync_placeholder"]); // your approved sync accounts
SecurityEvent
| where EventID == 4662
| where EventData has_any (ReplGuids)
| where SubjectUserName !endswith "$"
| where SubjectUserName !in (Allowed)
| project TimeGenerated, Computer, SubjectDomainName, SubjectUserName, SubjectLogonId
```

**Expected false positives:** newly promoted DCs, legitimate sync or backup accounts not yet allowlisted, and Read-only DC operations.

## 9. Incident response playbook

1. **Triage:** identify the subject account, source host (correlate `SubjectLogonId` with 4624 to get the IP) and time; assume all domain secrets were retrieved.
2. **Contain:** disable the account used, remove its replication rights, isolate the source host; block the host's access to DCs.
3. **Scope:** hunt for golden ticket and pass-the-hash activity, new privileged accounts, DACL changes (5136) and GPO changes since the event.
4. **Eradicate:** reset `krbtgt` twice (allowing replication and ticket lifetime to elapse between resets), reset all privileged and service account passwords, reset trust keys if exposed, and remove attacker persistence.
5. **Recover:** rebuild compromised tier 0 hosts; validate replication health (`repadmin /replsummary`); restore normal operations under heightened monitoring.
6. **Lessons learned:** add or tune the 4662 and network alerts, enforce quarterly ACL review, and document how the attacker obtained the rights.

## 10. Implementation checklist

- [ ] Domain root ACL inventoried for both replication rights and `GenericAll` / `WriteDacl`
- [ ] Replication rights removed from all unapproved principals
- [ ] Remaining holders documented and treated as tier 0
- [ ] Sync servers hardened and isolated as tier 0
- [ ] Privileged groups minimized with just-in-time elevation
- [ ] SACL on domain root audits replication extended rights
- [ ] "Audit Directory Service Access" enabled on all DCs
- [ ] 4662 alert with DC and sync-account allowlist in production
- [ ] Network sensor alerting on DRSUAPI from non-DCs
- [ ] 5136 alert on domain root DACL changes
- [ ] Quarterly ACL review scheduled
- [ ] Response playbook includes krbtgt double reset

## 11. References

- MITRE ATT&CK T1003.006 — OS Credential Dumping: DCSync
- Microsoft Open Specifications — MS-DRSR: Directory Replication Service (DRS) Remote Protocol
- Microsoft Learn — Control Access Rights: DS-Replication-Get-Changes and DS-Replication-Get-Changes-All
- Microsoft Learn — Event 4662: An operation was performed on an object
- Microsoft Learn — Securing privileged access and the enterprise access model
- Microsoft Defender for Identity — credential access alerts documentation
- Microsoft Learn — Microsoft Entra Connect: accounts and permissions
- CIS Microsoft Windows Server Benchmark (Advanced Audit Policy sections)
