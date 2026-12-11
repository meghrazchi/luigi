# GPO abuse

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [ACL / DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [Scheduled task and cron abuse](../05-os-kernel/12-scheduled-task-and-cron-abuse.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md), [DCSync](../18-active-directory-identity/02-dcsync.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-732 / MITRE ATT&CK T1484.001

## 1. Summary

Group Policy Objects (GPOs) push configuration, scripts, scheduled tasks and security settings to every computer and user in the OUs they are linked to. Anyone who can edit a GPO, link a GPO to an OU, or write to its files in SYSVOL can run code as SYSTEM on every machine in scope, which turns a single mis-delegated permission into domain-wide compromise. The control that matters most is treating GPOs that apply to Tier 0 assets as Tier 0 objects themselves: only a small, monitored set of administrators may edit or link them, and every change is audited.

## 2. How the attack works

A GPO has two halves: the Group Policy Container (an object of class `groupPolicyContainer` under `CN=Policies,CN=System` in the domain partition) and the Group Policy Template (a folder in SYSVOL referenced by the `gPCFileSysPath` attribute). Clients pull the GPOs linked to their site, domain and OUs (via the `gPLink` attribute) and apply them with SYSTEM privileges.

In depth:
- **Edit rights on an existing GPO.** If a low-tier group, a helpdesk account or a stale service account holds edit rights (GenericWrite, GenericAll, WriteDACL or Write on the container, or write access on the SYSVOL folder), it can add an immediate scheduled task, a startup script, a local group membership change or a registry setting. Every computer the GPO applies to executes it at the next refresh, by default roughly every 90 minutes.
- **Link rights on an OU.** Write access to the `gPLink` attribute of an OU (or the domain root) lets an attacker link an existing or attacker-created GPO to a high-value OU such as Domain Controllers.
- **GPO creation rights.** Members of Group Policy Creator Owners can create new GPOs; combined with link rights anywhere, this is enough.
- **SYSVOL tampering.** Direct modification of files under the policy folder (scripts, `GptTmpl.inf`, `Registry.pol`, preference XML) changes behavior without touching the AD object, although clients only reprocess when the version number changes.
- **Defense impairment.** The same mechanism can disable endpoint protection, audit policy or firewall rules across the estate, which is why ransomware operators often use GPOs for mass deployment.

Real-world context: ransomware intrusions routinely use Group Policy to push the encryptor or to disable security tooling domain-wide once Domain Admin, or an equivalent delegated right, is obtained. Attack-path assessments frequently find GPO edit rights delegated years ago to groups that have since grown.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls low-tier account"] --> B["Account holds GPO edit or OU link rights"]
    B --> C["GPO modified or linked to sensitive OU"]
    C --> D["Clients refresh policy"]
    D --> E["Script or task runs as SYSTEM on many hosts"]
    E --> F["Domain-wide compromise or ransomware deployment"]
    P1["Tiered GPO delegation and permission review"] -.blocks.-> B
    P2["Tier 0 GPOs editable only by Tier 0 admins"] -.blocks.-> C
    P3["Change control and approval workflow"] -.blocks.-> C
    P4["SYSVOL integrity monitoring"] -.blocks.-> D
    P5["EDR and application control on endpoints"] -.blocks.-> E
    C --> D1["Event 5136 and 5137 on groupPolicyContainer"]
    C --> D2["gPLink change alert"]
```

## 4. Threat model

- **Preconditions:** an attacker controls an identity that can modify a GPO container or template, create GPOs and link them, or write `gPLink` on an OU; or has write access to SYSVOL policy folders.
- **Assets at risk / impact:** every computer and user in scope of the affected GPO, including domain controllers if the Default Domain Controllers Policy or the Domain Controllers OU is reachable; code execution as SYSTEM, credential theft, disabled security controls, mass ransomware.
- **Affected environments:** on-premises Active Directory domains of any functional level, hybrid-joined Windows estates, and Entra Domain Services managed domains where custom GPOs are delegated.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Delegation | Remove edit/link/create rights from non-admin and stale principals | Prevent | P1 |
| Tiering | GPOs linked to Tier 0 OUs editable only by Tier 0 admins | Prevent | P1 |
| Group membership | Keep Group Policy Creator Owners empty or tightly controlled | Prevent | P1 |
| SYSVOL | NTFS permissions on policy folders match AD delegation | Prevent | P1 |
| Process | Change control with peer review (for example AGPM or a GitOps backup/diff) | Prevent | P2 |
| Endpoint | EDR plus application control (WDAC/AppLocker) to limit payload execution | Prevent | P2 |
| Audit | Directory Service Changes auditing with SACLs on the Policies container and OUs | Detect | P1 |
| Monitoring | Alerts on GPO modification, creation, deletion and gPLink changes | Detect | P1 |
| Integrity | Scheduled GPO backups and diff against a known-good baseline | Detect/Respond | P2 |
| Response | Playbook to roll back GPOs from backup and revoke delegated rights | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every GPO with its permissions and links; flag any trustee with edit or full-control rights that is not a Tier 0 group, `SYSTEM` or `ENTERPRISE DOMAIN CONTROLLERS`.
- List principals with write access to `gPLink` and `gPOptions` on the domain root, the Domain Controllers OU and other Tier 0 OUs.
- Check membership of Group Policy Creator Owners and any custom "GPO admins" groups, including nested groups.
- Compare NTFS ACLs on `\\<domain>\SYSVOL\<domain>\Policies\{GUID}` with the AD delegation for the same GPO.
- Use an attack-path assessment tool (for example PingCastle, Purple Knight or a graph-based AD path analysis) to find indirect paths to GPO control.

```powershell
Import-Module GroupPolicy
$allowed = 'Domain Admins','Enterprise Admins','SYSTEM','ENTERPRISE DOMAIN CONTROLLERS'
Get-GPO -All | ForEach-Object {
  $gpo = $_
  Get-GPPermission -Guid $gpo.Id -All |
    Where-Object { $_.Permission -in 'GpoEdit','GpoEditDeleteModifySecurity' -and
                   $allowed -notcontains $_.Trustee.Name } |
    Select-Object @{n='GPO';e={$gpo.DisplayName}},
                  @{n='Trustee';e={$_.Trustee.Name}}, Permission
} | Export-Csv .\gpo-edit-rights.csv -NoTypeInformation
```

### Phase 2 — Implement

1. **Remove excess GPO rights.** For each flagged trustee, downgrade to `GpoRead` or remove the ACE. Delegate edit rights through a dedicated, role-specific group rather than individual accounts.

```powershell
# Replace a broad trustee with read-only on one GPO (run as Tier 0 admin)
Set-GPPermission -Name 'Workstation Baseline' -TargetName 'Helpdesk' `
  -TargetType Group -PermissionLevel GpoRead -Replace
```

2. **Separate GPOs by tier.** Do not link the same GPO to Tier 0 OUs (Domain Controllers, Tier 0 servers, PAWs) and to lower tiers. GPOs linked to Tier 0 OUs should be editable only by Tier 0 admin groups.
3. **Lock down linking.** Remove write access to `gPLink` on the domain root and Tier 0 OUs from all non-Tier 0 principals; review the OU delegation wizard history.
4. **Control GPO creation.** Empty Group Policy Creator Owners, or restrict it to a monitored admin group that has no link rights on sensitive OUs.
5. **Align SYSVOL permissions.** Ensure policy folders inherit the default ACL (Domain Admins, Enterprise Admins, SYSTEM full control; Authenticated Users read). Use the Group Policy Management Console permission consistency check to fix mismatches.
6. **Enable auditing.** Turn on Directory Service Changes auditing on DCs and add a SACL on `CN=Policies,CN=System` and on OUs for write property by Everyone (success).

```cmd
auditpol /set /subcategory:"Directory Service Changes" /success:enable
auditpol /set /subcategory:"Directory Service Access" /success:enable
auditpol /set /subcategory:"Detailed File Share" /success:enable
```

7. **Back up and diff.** Schedule nightly `Backup-GPO -All` and GPO reports (`Get-GPOReport -All -ReportType Xml`) to a protected location and diff them; alert on unexpected changes.
8. **Harden endpoints against payloads.** EDR in block mode and application control reduce what a malicious GPO script or task can run.

### Phase 3 — Roll out

- **Pilot:** apply permission cleanup to Tier 0 GPOs first; confirm owners of each delegated right with the business before removing it.
- **Broad:** clean up remaining GPOs by OU; move all delegation to role groups; introduce a change ticket requirement for GPO edits.
- **Enforce:** alerts on any GPO or gPLink change outside an approved change window; quarterly permission review.
- **Compatibility risks:** helpdesk or desktop teams may lose rights they actually use; third-party management tools may rely on service accounts with edit rights. **Rollback:** permissions exported in Phase 1 can be re-applied per GPO with `Set-GPPermission`; GPO content can be restored with `Restore-GPO`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| GPO and OU delegation audit | AD / identity team | M |
| Permission cleanup and tier separation | AD / identity team | M |
| Audit policy and SACLs | AD team with SOC | S |
| GPO backup and diff automation | Platform / AD team | S |
| Detection rules | SOC / detection engineering | S |
| Endpoint application control | Endpoint team | L |

## 7. Verification and testing

- Re-run the Phase 1 export: zero non-approved trustees with `GpoEdit` or `GpoEditDeleteModifySecurity` on any GPO.
- Confirm only Tier 0 groups can write `gPLink` on the Domain Controllers OU and domain root.

```powershell
Import-Module ActiveDirectory
$dn = (Get-ADDomain).DomainControllersContainer
(Get-Acl "AD:\$dn").Access |
  Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty|GenericAll|GenericWrite' } |
  Select-Object IdentityReference, ActiveDirectoryRights, ObjectType, IsInherited
```

- In a lab or approved change window, make a benign GPO edit and verify that event 5136 is raised on a DC and that the SIEM alert fires.
- Run an authorized, in-scope attack-path assessment and confirm no path from standard users to GPO edit rights on Tier 0 OUs.

## 8. Detection and monitoring

**Log sources:** DC Security logs (Directory Service Changes, Directory Service Access), Detailed File Share auditing on SYSVOL, GPO backup diffs, EDR telemetry on endpoints (new scheduled tasks, startup scripts).

**Key signals:**
- Event 5136 (directory object modified) on objects of class `groupPolicyContainer`, especially `versionNumber` or `gPCMachineExtensionNames` changes.
- Event 5137 (object created) and 5141 (object deleted) under `CN=Policies,CN=System`.
- Event 5136 where `AttributeLDAPDisplayName` is `gPLink` on OUs or the domain root.
- Event 5145 write access to files under `\SYSVOL\<domain>\Policies\` by unexpected accounts.
- Endpoints creating scheduled tasks or running scripts from SYSVOL paths shortly after a GPO change.

```kql
SecurityEvent
| where EventID in (5136, 5137, 5141)
| extend IsGpo = EventData has "groupPolicyContainer",
         IsLink = EventData has "gPLink"
| where IsGpo or IsLink
| project TimeGenerated, Computer, EventID, SubjectAccount, IsGpo, IsLink, EventData
| join kind=leftanti (ApprovedGpoChanges_PLACEHOLDER) on SubjectAccount
```

`ApprovedGpoChanges_PLACEHOLDER` is a placeholder watchlist of change-window approvals. **Expected false positives:** approved admin changes, GPMC housekeeping, and management tools that update GPOs on a schedule.

## 9. Incident response playbook

1. **Triage:** identify the changed GPO, the account that changed it, what was added (task, script, registry, group membership) and which OUs it is linked to.
2. **Contain:** unlink or disable the GPO (set link to disabled or GPO status to all settings disabled), disable the modifying account, and block execution of the payload via EDR.
3. **Scope:** enumerate all computers in scope that refreshed policy since the change; check EDR for task creation and script execution from SYSVOL.
4. **Eradicate:** restore the GPO from a known-good backup (`Restore-GPO`), remove malicious SYSVOL files, remove the delegated right that enabled the change, and remove persistence on affected hosts.
5. **Recover:** force a policy refresh, verify endpoint security settings are back, and rotate credentials exposed on affected hosts if the payload harvested them.
6. **Lessons learned:** review why the right existed, tighten delegation, and add the GPO to the Tier 0 monitoring list.

## 10. Implementation checklist

- [ ] All GPO permissions exported and reviewed
- [ ] Non-approved edit rights removed or downgraded to read
- [ ] Tier 0 GPOs separated and editable only by Tier 0 admins
- [ ] gPLink write access on domain root and Tier 0 OUs restricted
- [ ] Group Policy Creator Owners empty or tightly controlled
- [ ] SYSVOL NTFS ACLs consistent with AD delegation
- [ ] Directory Service Changes auditing and SACLs enabled
- [ ] Alerts on 5136/5137/5141 for groupPolicyContainer and gPLink
- [ ] Nightly GPO backup and diff in place
- [ ] Change control required for GPO edits
- [ ] EDR and application control deployed to endpoints
- [ ] IR playbook covers GPO rollback with Restore-GPO

## 11. References

- Microsoft Learn — Securing Active Directory: Group Policy delegation and Best Practices for Securing Active Directory
- Microsoft Learn — Enterprise access model (privileged access tiering)
- Microsoft Learn — Audit Directory Service Changes (event 5136, 5137, 5141)
- Microsoft Learn — GroupPolicy PowerShell module (Get-GPPermission, Set-GPPermission, Backup-GPO, Restore-GPO)
- MITRE ATT&CK T1484.001 — Domain or Tenant Policy Modification: Group Policy Modification
- CIS Microsoft Windows Server Benchmark — Advanced Audit Policy Configuration
- ANSSI — Active Directory security assessment checklist
