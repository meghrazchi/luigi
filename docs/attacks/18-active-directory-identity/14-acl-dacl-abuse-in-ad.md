# ACL / DACL abuse in AD

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md), [DCSync](../18-active-directory-identity/02-dcsync.md), [Shadow credentials](../18-active-directory-identity/10-shadow-credentials.md), [Kerberos delegation abuse](../18-active-directory-identity/09-kerberos-delegation-abuse.md), [GPO abuse](../18-active-directory-identity/11-gpo-abuse.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** CWE-732 / MITRE ATT&CK T1098

## 1. Summary

Every Active Directory object carries a security descriptor whose discretionary access control list (DACL) decides who can read, write or take control of it. Overly broad or forgotten access control entries (ACEs) such as GenericAll, WriteDACL, WriteOwner, password reset or group membership rights create hidden escalation paths: a standard user who can reset a helpdesk account that can add members to a privileged group is effectively a domain admin. The control that matters most is continuous attack-path management of Tier 0: find and remove every non-Tier 0 principal that holds control rights over Tier 0 objects, and alert on DACL changes to them.

## 2. How the attack works

AD permissions are inherited down the OU tree, delegated by wizards and scripts over many years, and rarely reviewed. Attackers enumerate ACLs (any authenticated user can read most of them) and chain rights into a path toward high-value objects.

In depth:
- **Control rights.** `GenericAll` (full control) and `GenericWrite` on a user allow changing its attributes; on a group, adding members; on a computer, configuring resource-based constrained delegation or key credentials.
- **Rights over the DACL itself.** `WriteDACL` lets the holder grant themselves any other right. `WriteOwner` lets them take ownership, and owners can always modify the DACL.
- **Extended rights.** The `User-Force-Change-Password` extended right resets a password without knowing the old one. `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` on the domain root enable DCSync. `AllExtendedRights` includes these.
- **Targeted attribute writes.** Write access to `member` (group membership), `servicePrincipalName` (makes an account kerberoastable), `msDS-KeyCredentialLink` (shadow credentials), `msDS-AllowedToActOnBehalfOfOtherIdentity` (resource-based constrained delegation) or `scriptPath` each lead to compromise of the target.
- **AdminSDHolder.** The `AdminSDHolder` object in the System container supplies the template DACL that the SDProp process stamps onto protected accounts and groups (those with `adminCount=1`, such as Domain Admins members) every 60 minutes by default. An ACE added to AdminSDHolder is a persistence mechanism that re-applies itself; conversely, protected objects ignore OU-level delegation.
- **Persistence through ACLs.** Attackers who reach Domain Admin often add quiet ACEs (for example replication rights or WriteDACL on the domain root) so they can return after their accounts are removed.

Real-world context: ACL-based attack paths are among the most common findings in AD assessments, and graph-based analysis routinely shows paths from "Domain Users" to Tier 0 in large, long-lived domains.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls any domain user"] --> B["Reads AD ACLs and maps attack paths"]
    B --> C["Abuses ACE: reset password, add member, write attribute"]
    C --> D["Chains to privileged group or DC replication right"]
    D --> E["Tier 0 compromise"]
    E --> F["Persistence via AdminSDHolder or domain root ACE"]
    P1["Attack path management and ACE cleanup"] -.blocks.-> C
    P2["Tier 0 objects only controlled by Tier 0"] -.blocks.-> D
    P3["Protected Users and adminCount hygiene"] -.blocks.-> D
    P4["AdminSDHolder baseline and drift check"] -.blocks.-> F
    C --> D1["Event 5136 nTSecurityDescriptor change"]
    C --> D2["Events 4724 and 4728 or 4756"]
    D --> D3["Event 4662 replication rights by non-DC"]
```

## 4. Threat model

- **Preconditions:** a principal the attacker controls (directly or through group nesting) holds a control ACE on an object that leads, possibly over several hops, to Tier 0; or the attacker already holds privileged access and wants stealthy persistence.
- **Assets at risk / impact:** privileged groups (Domain Admins, Enterprise Admins, Administrators, Account Operators), DCs, the domain root, AdminSDHolder, GPOs, AD CS objects, Entra Connect sync accounts; full domain and often hybrid cloud compromise.
- **Affected environments:** all on-premises AD forests; especially old domains with many delegations, Exchange-modified schemas (historically broad Exchange permissions on the domain root), and third-party identity tools with service accounts holding broad rights.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Assessment | Continuous attack-path analysis of Tier 0 | Detect | P1 |
| Permissions | Remove non-Tier 0 control ACEs on Tier 0 objects and the domain root | Prevent | P1 |
| Permissions | Restrict replication extended rights to DCs and approved sync accounts | Prevent | P1 |
| Permissions | Review and baseline the AdminSDHolder DACL | Prevent | P1 |
| Delegation | Delegate via role groups at OU level, never to individual users | Prevent | P2 |
| Hygiene | Remove stale `adminCount=1` accounts and empty unused built-in operator groups | Prevent | P2 |
| Ownership | Set owners of Tier 0 objects to Domain Admins | Prevent | P2 |
| Audit | Directory Service Changes auditing with SACLs on domain root and Tier 0 OUs | Detect | P1 |
| Monitoring | Alerts on DACL, owner and privileged group changes | Detect | P1 |
| Response | ACL restore from baseline and privileged account reset playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run an authorized attack-path assessment (for example PingCastle, Purple Knight, Forest Druid or graph-based AD path analysis) and record every path into Tier 0.
- Export the DACLs of the domain root, AdminSDHolder, Tier 0 OUs, privileged groups and their members, DC computer objects and GPOs linked to Tier 0.
- List principals with replication extended rights on the domain root.
- Find accounts with `adminCount=1` that are no longer in any protected group.

```powershell
Import-Module ActiveDirectory
$root = (Get-ADDomain).DistinguishedName
$sdh  = "CN=AdminSDHolder,CN=System,$root"
$risky = 'GenericAll|GenericWrite|WriteDacl|WriteOwner|ExtendedRight|WriteProperty'
foreach ($dn in @($root, $sdh)) {
  (Get-Acl "AD:\$dn").Access |
    Where-Object { $_.AccessControlType -eq 'Allow' -and
                   $_.ActiveDirectoryRights -match $risky } |
    Select-Object @{n='Object';e={$dn}}, IdentityReference,
                  ActiveDirectoryRights, ObjectType, IsInherited
}
```

The `ObjectType` GUID identifies the extended right or attribute, for example `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes) and `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes-All).

### Phase 2 — Implement

1. **Clean Tier 0 ACEs.** Remove every ACE on Tier 0 objects granting control rights to principals outside Tier 0 (helpdesk, service accounts, legacy Exchange groups, individual users). Use `dsacls` or `Set-Acl` from a PAW, with an export taken first.

```cmd
:: Export current DACL, then remove all ACEs for one trustee on the domain root
dsacls "DC=contoso,DC=com" > domainroot-acl-before.txt
dsacls "DC=contoso,DC=com" /R "CONTOSO\Old-Sync-Svc"
```

2. **Restrict replication rights** to domain controllers, Enterprise Domain Controllers and the documented Entra Connect sync account.
3. **Baseline AdminSDHolder.** Compare its DACL with a known-good default for your OS version and remove any added ACE; SDProp will then reapply the clean template to protected objects within the next cycle.
4. **Delegate properly.** Replace user-level delegations with role groups scoped to specific OUs and specific attributes (for example reset password only on the Workstation Users OU), never on Tier 0 OUs.
5. **Fix ownership.** Set the owner of Tier 0 objects and GPOs to Domain Admins; ownership by a regular user is an implicit WriteDACL.
6. **Clean `adminCount`.** For users removed from protected groups, clear `adminCount` and re-enable inheritance so they receive normal OU permissions.
7. **Empty operator groups.** Keep Account Operators, Server Operators, Print Operators and Backup Operators empty unless explicitly justified.
8. **Enable auditing.** Turn on Directory Service Changes and Directory Service Access on DCs and add SACLs on the domain root (inherited) for write property, write DACL and write owner.

```cmd
auditpol /set /subcategory:"Directory Service Changes" /success:enable
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
```

### Phase 3 — Roll out

- **Pilot:** fix the shortest attack paths to Tier 0 first; test removed rights against the owners' real tasks in a change window.
- **Broad:** work through remaining Tier 0 and Tier 1 objects by OU; move all delegation into role groups documented in a delegation register.
- **Enforce:** schedule weekly attack-path scans and DACL drift checks against the baseline, with alerts on regressions.
- **Compatibility risks:** Exchange, Entra Connect, backup and identity management products may depend on broad rights; removing them can break provisioning or sync. **Rollback:** re-apply the exported DACL for the affected object (`dsacls` output or `Get-Acl`/`Set-Acl` export) and document the exception with a narrower replacement.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Attack-path assessment | Identity security team | S |
| Tier 0 ACE cleanup | AD / identity team | L |
| Delegation redesign with role groups | AD team / service desk | M |
| AdminSDHolder and adminCount hygiene | AD team | S |
| Auditing, SACLs and detections | SOC / detection engineering | M |
| Weekly drift check automation | Identity security team | S |

## 7. Verification and testing

- Re-run the attack-path assessment: no path from Domain Users or other non-Tier 0 principals to Tier 0.
- Re-run the Phase 1 export: only DCs, Enterprise Domain Controllers and the approved sync account hold replication rights; AdminSDHolder matches the baseline.
- In a lab, add and remove a test ACE on a Tier 0 OU and confirm event 5136 for `nTSecurityDescriptor` is raised and alerted.
- Query for stale protected accounts and confirm the result is empty.

```powershell
Get-ADUser -LDAPFilter '(adminCount=1)' -Properties memberOf |
  Where-Object { -not ($_.memberOf | Where-Object { $_ -match 'Admins|Operators|Administrators' }) } |
  Select-Object SamAccountName, DistinguishedName
```

## 8. Detection and monitoring

**Log sources:** DC Security logs, AD replication metadata (`repadmin /showobjmeta` for change history), attack-path tool reports, identity threat detection products (for example Microsoft Defender for Identity).

**Key signals:**
- Event 5136 where `AttributeLDAPDisplayName` is `nTSecurityDescriptor` on the domain root, AdminSDHolder, Tier 0 OUs or privileged groups.
- Event 4662 on the domain root with replication rights GUIDs by an account that is not a DC.
- Event 4724 (password reset) on privileged users by non-Tier 0 accounts; 4728, 4732 or 4756 (members added to security groups) on privileged groups.
- Event 5136 changes to `msDS-KeyCredentialLink`, `servicePrincipalName` or `msDS-AllowedToActOnBehalfOfOtherIdentity` on sensitive accounts.

```kql
SecurityEvent
| where EventID == 5136
| where EventData has "nTSecurityDescriptor"
| where EventData has_any ("AdminSDHolder", "OU=Tier0", "DC=contoso,DC=com")
| project TimeGenerated, Computer, SubjectAccount, EventData
| join kind=leftanti (ApprovedAdChanges_PLACEHOLDER) on SubjectAccount
```

`OU=Tier0`, the domain DN and `ApprovedAdChanges_PLACEHOLDER` are placeholders for your own Tier 0 OU names, domain root and change approvals. Event 4670 (permissions on an object changed) covers non-AD objects such as files and registry keys; use 5136 for AD object DACLs. **Expected false positives:** approved delegation changes, Exchange or Entra Connect setup, and SDProp itself rewriting protected object DACLs.

## 9. Incident response playbook

1. **Triage:** identify the changed object, the ACE added or used, the actor and the time; use replication metadata to see every attribute changed on the object.
2. **Contain:** remove the malicious ACE or restore the DACL from baseline, disable the actor account, and remove any accounts added to privileged groups.
3. **Scope:** follow the chain: which objects did the attacker gain control over and what did they do with them (password resets, group adds, SPN writes, key credentials, delegation settings, DCSync).
4. **Eradicate:** reset passwords of affected accounts, remove added key credentials, SPNs and delegation settings, and check AdminSDHolder and the domain root for persistence ACEs; if DCSync occurred, rotate the `krbtgt` password twice and treat all hashes as exposed.
5. **Recover:** confirm the attack-path assessment is clean and DACLs match baseline; restore normal delegation through role groups.
6. **Lessons learned:** add the abused path to the weekly drift check and tighten the delegation register.

## 10. Implementation checklist

- [ ] Authorized attack-path assessment of Tier 0 completed
- [ ] DACLs of domain root, AdminSDHolder and Tier 0 objects exported as baseline
- [ ] Non-Tier 0 control ACEs on Tier 0 objects removed
- [ ] Replication rights limited to DCs and the approved sync account
- [ ] AdminSDHolder DACL matches default baseline
- [ ] Delegation moved to OU-scoped role groups and documented
- [ ] Owners of Tier 0 objects set to Domain Admins
- [ ] Stale adminCount accounts cleaned and operator groups emptied
- [ ] Directory Service Changes auditing and SACLs enabled
- [ ] Alerts on 5136 DACL changes, 4662 replication by non-DCs, 4724 and privileged group adds
- [ ] Weekly ACL drift and attack-path checks scheduled
- [ ] IR playbook covers ACL restore and krbtgt rotation

## 11. References

- Microsoft Learn — Best Practices for Securing Active Directory (Appendix: AdminSDHolder, protected accounts and groups)
- Microsoft Learn — Enterprise access model (privileged access tiering)
- Microsoft Learn — Audit Directory Service Changes and Audit Directory Service Access (events 5136, 4662)
- Microsoft Learn — Control access rights (DS-Replication-Get-Changes, User-Force-Change-Password)
- Microsoft Learn — dsacls command reference
- MITRE ATT&CK T1098 Account Manipulation
- ANSSI — Active Directory security assessment checklist
- CIS Microsoft Windows Server Benchmark — Advanced Audit Policy Configuration
