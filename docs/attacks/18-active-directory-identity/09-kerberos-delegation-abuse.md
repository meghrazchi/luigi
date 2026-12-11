# Kerberos delegation abuse

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Pass-the-ticket](../18-active-directory-identity/06-pass-the-ticket.md), [Silver ticket forgery](../18-active-directory-identity/05-silver-ticket-forgery.md), [ACL / DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [NTLM relay](../10-network/15-ntlm-relay.md), [DCSync](../18-active-directory-identity/02-dcsync.md)
> **Standards:** MITRE ATT&CK T1558 (Steal or Forge Kerberos Tickets) / MITRE ATT&CK T1550.003 (Pass the Ticket)

## 1. Summary

Kerberos delegation lets a service act on behalf of a user towards other services, for example a web front end accessing a SQL back end as the signed-in user. Its three forms (unconstrained, constrained and resource-based constrained delegation) are frequently misconfigured, and an attacker who controls a delegation-enabled account, or who can write delegation settings, can impersonate privileged users, sometimes up to domain controllers. The control that matters most is eliminating unconstrained delegation outside DCs and marking every privileged account "Account is sensitive and cannot be delegated" (or adding it to Protected Users), backed by tight control over who can write delegation attributes.

## 2. How the attack works

Delegation is configured on the account that runs the front-end service:
- **Unconstrained delegation.** The `TRUSTED_FOR_DELEGATION` flag (userAccountControl `0x80000`) makes clients send a copy of their forwardable TGT to the service. Whoever controls that host can harvest TGTs of every user who authenticates to it. Combined with authentication-coercion techniques (forcing a DC's machine account to authenticate to the host, for example via the Print Spooler or other RPC interfaces), it can yield a DC's TGT.
- **Constrained delegation.** `msDS-AllowedToDelegateTo` lists the SPNs the service may delegate to using the S4U2Proxy extension. If protocol transition is also enabled (`TRUSTED_TO_AUTH_FOR_DELEGATION`, userAccountControl `0x1000000`), the service can use S4U2Self to obtain a ticket for any user without that user authenticating at all. Compromise of such a service account means impersonating any non-protected user to the listed services. Because the SPN's service class is not cryptographically bound in the ticket, access to one service on a host can often be extended to other services on the same host.
- **Resource-based constrained delegation (RBCD).** The back-end resource lists trusted front ends in `msDS-AllowedToActOnBehalfOfOtherIdentity`. Anyone with write access to that attribute on a computer object (for example the account that joined it, or via a relayed LDAP session) can add an account they control and then impersonate users to that computer. The default `ms-DS-MachineAccountQuota` of 10 lets any domain user create the computer account needed.

Accounts that are marked "Account is sensitive and cannot be delegated" (`NOT_DELEGATED`, `0x100000`) or are members of Protected Users cannot be impersonated through any of these paths. Delegation abuse appears regularly in real intrusions and assessments because legacy applications enabled unconstrained delegation years ago and nobody removed it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a host or can write a computer object"] --> B["Delegation configured or abused"]
    B --> C1["Unconstrained: harvest TGTs on the host"]
    B --> C2["Constrained with protocol transition: S4U to any user"]
    B --> C3["RBCD: attacker account added to target computer"]
    C1 --> D["Impersonate privileged user"]
    C2 --> D
    C3 --> D
    D --> E["Admin access to servers or DCs"]
    P1["Remove unconstrained delegation outside DCs"] -.blocks.-> C1
    P2["Disable Print Spooler on DCs and block coercion paths"] -.blocks.-> C1
    P3["Sensitive flag and Protected Users for privileged accounts"] -.blocks.-> D
    P4["MachineAccountQuota 0 and locked-down computer ACLs"] -.blocks.-> C3
    P5["Kerberos-only constrained delegation with minimal SPNs"] -.blocks.-> C2
    C3 --> M1["5136 on msDS-AllowedToActOnBehalfOfOtherIdentity"]
    D --> M2["4769 with Transited Services for privileged users"]
```

## 4. Threat model

- **Preconditions:** a delegation-enabled account or host the attacker controls, or write rights on delegation attributes; target users that are not marked sensitive or in Protected Users; for unconstrained abuse, a way to make privileged accounts authenticate to the host.
- **Assets at risk / impact:** impersonation of domain admins and DC machine accounts, leading to DCSync and full domain compromise; quiet lateral movement to back-end services.
- **Affected environments:** AD domains with legacy IIS/SQL/SharePoint delegation, file and print servers, SCCM and other management servers, hybrid environments where computer objects are created by users.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Configuration | Remove `TRUSTED_FOR_DELEGATION` from all non-DC accounts | Prevent | P1 |
| Identity | "Account is sensitive and cannot be delegated" on all privileged accounts | Prevent | P1 |
| Identity | Privileged users in Protected Users | Prevent | P1 |
| Configuration | Constrained delegation "Use Kerberos only" where protocol transition is not required; minimal SPN lists | Prevent | P1 |
| Directory | `ms-DS-MachineAccountQuota` = 0; computer join via delegated groups only | Prevent | P1 |
| Directory | Restrict write on computer objects and delegation attributes; protect Tier 0 computer objects | Prevent | P1 |
| DC | Disable Print Spooler on DCs; LDAP signing and channel binding to stop relayed RBCD writes | Prevent | P1 |
| Trusts | TGT delegation across forest trusts disabled | Prevent | P2 |
| Monitoring | 5136 on delegation attributes, 4741/4742, 4769 with Transited Services | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate every account with any delegation setting and who owns the application behind it.

```powershell
# Unconstrained (excluding DCs)
Get-ADComputer -Filter {TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516} |
  Select-Object Name
Get-ADUser -Filter {TrustedForDelegation -eq $true} | Select-Object SamAccountName
# Constrained, with protocol transition flag
Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' `
  -Properties msDS-AllowedToDelegateTo, userAccountControl |
  Select-Object Name, @{n='ProtocolTransition';e={[bool]($_.userAccountControl -band 0x1000000)}},
    msDS-AllowedToDelegateTo
# Resource-based
Get-ADComputer -Filter * -Properties PrincipalsAllowedToDelegateToAccount |
  Where-Object PrincipalsAllowedToDelegateToAccount | Select-Object Name, PrincipalsAllowedToDelegateToAccount
```

- List privileged accounts lacking the sensitive flag and not in Protected Users.
- Read `ms-DS-MachineAccountQuota` on the domain object and review who holds Create Computer objects rights on OUs.
- Check whether the Print Spooler service runs on DCs and whether LDAP signing and channel binding are enforced.

### Phase 2 — Implement

1. **Protect privileged accounts** from being delegated.

```powershell
Get-ADGroupMember 'Domain Admins' -Recursive | Where-Object objectClass -eq 'user' |
  ForEach-Object { Set-ADAccountControl -Identity $_ -AccountNotDelegated $true }
# Also add human admins to Protected Users (see Pass-the-ticket plan)
```

2. **Remove unconstrained delegation.** For each non-DC account, migrate the application to constrained or resource-based delegation, then clear the flag: `Set-ADAccountControl -Identity <account> -TrustedForDelegation $false`.
3. **Tighten constrained delegation.** Prefer "Trust this computer for delegation to specified services only — Use Kerberos only" (no protocol transition) unless the application really needs it; keep `msDS-AllowedToDelegateTo` to the exact SPNs required; treat accounts with protocol transition as Tier 0 equivalent for the target hosts.
4. **Stop arbitrary computer creation.**

```powershell
$dn = (Get-ADDomain).DistinguishedName
Set-ADObject -Identity $dn -Replace @{'ms-DS-MachineAccountQuota' = 0}
Get-ADObject -Identity $dn -Properties 'ms-DS-MachineAccountQuota'
```

5. **Control RBCD writes.** Remove broad write permissions on computer objects (creator/owner rights from old joins, helpdesk GenericWrite); delegate domain join to a dedicated group with only the needed rights; set RBCD only through change-controlled admin scripts.
6. **Reduce coercion exposure.** Disable the Print Spooler service on DCs and other Tier 0 servers (`Stop-Service Spooler; Set-Service Spooler -StartupType Disabled`), enforce LDAP signing and channel binding, and apply Microsoft's EFS/RPC hardening updates.
7. **Cross-forest trusts.** Confirm TGT delegation is disabled across forest trusts (`netdom trust <trusting> /domain:<trusted> /EnableTGTDelegation:No`), the default since the 2019 security updates.
8. **Audit delegation attributes.** Add SACLs for write access to `userAccountControl`, `msDS-AllowedToDelegateTo` and `msDS-AllowedToActOnBehalfOfOtherIdentity` on computer and user objects, and enable "Audit Directory Service Changes".

### Phase 3 — Roll out

- **Pilot:** set the sensitive flag on a few admin accounts and test admin tooling; migrate one application from unconstrained to constrained delegation in staging.
- **Broad:** migrate remaining unconstrained applications, set MachineAccountQuota to 0 after confirming the join process uses delegated accounts.
- **Enforce:** alert on any new unconstrained delegation or RBCD change; quarterly delegation review with application owners.
- **Compatibility risks:** double-hop applications break if delegation is removed before replacement; sensitive-flagged admins cannot use features relying on delegation; users who self-join computers lose that ability. **Rollback:** re-enable the previous delegation setting for the specific account (documented before change); raise quota temporarily only if a join process breaks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Delegation inventory and app-owner mapping | Identity / AD team | M |
| Migrate unconstrained to constrained/RBCD | Application owners with AD team | L |
| Sensitive flag and Protected Users | Identity / AD team | S |
| MachineAccountQuota and computer ACL cleanup | AD team | M |
| Spooler, LDAP signing and coercion hardening | Server / DC administrators | S |
| Delegation-change detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Inventory re-run:** the Phase 1 script returns no non-DC unconstrained delegation and only approved constrained/RBCD entries.
- **Sensitive flag:** `Get-ADUser -Filter {AdminCount -eq 1} -Properties AccountNotDelegated` shows `True` for all privileged users.
- **Quota:** a standard test user cannot create a computer account (domain join fails with an access error).
- **Spooler:** `Get-Service Spooler` on every DC reports Stopped/Disabled.
- **Authorized test:** in scope and with approval, a tester confirms that S4U requests for a sensitive-flagged admin are refused by the KDC and that RBCD writes by a standard user are denied.

## 8. Detection and monitoring

**Log sources:** DC Security logs: 5136 (directory object modified), 4741 (computer account created), 4742 (computer account changed), 4738 (user account changed), 4769 (service ticket requested; the Transited Services field is populated for S4U2Proxy), Microsoft Defender for Identity if deployed.

**Key signals:**
- 5136 writes to `msDS-AllowedToActOnBehalfOfOtherIdentity` or `msDS-AllowedToDelegateTo`, or `userAccountControl` changes adding delegation flags.
- 4741 computer creation by a non-admin user, quickly followed by an RBCD write.
- 4769 with Transited Services showing impersonation of privileged accounts.

```kql
// SecurityEvent (Sentinel); attribute name parsed from EventData - placeholder field handling
SecurityEvent
| where EventID == 5136
| extend Attr = extract(@"AttributeLDAPDisplayName"">([^<]+)<", 1, tostring(EventData)),
         Obj  = extract(@"ObjectDN"">([^<]+)<", 1, tostring(EventData))
| where Attr in ("msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-AllowedToDelegateTo")
| project TimeGenerated, Computer, SubjectUserName, Attr, Obj
```

**Expected false positives:** approved application deployments setting RBCD or constrained delegation; cluster and SQL setup tasks; legitimate S4U by known front-end services.

## 9. Incident response playbook

1. **Triage:** identify the changed or abused account, the delegation type and which users were impersonated to which services (4769 Transited Services).
2. **Contain:** remove the unauthorized delegation entry or flag; disable attacker-created computer accounts; isolate the delegation host if it harvested TGTs.
3. **Scope:** review all actions taken as impersonated users; check for DCSync, new admin group members and GPO changes.
4. **Eradicate:** reset passwords of attacker-controlled and abused service/computer accounts; if a DC TGT or Tier 0 TGT was captured, reset krbtgt twice and treat as domain compromise.
5. **Recover:** restore delegation settings from the approved baseline; re-enable impacted services.
6. **Lessons learned:** add the delegation path to the review, tighten ACLs on computer objects and ensure the account in question gets the sensitive flag or Protected Users.

## 10. Implementation checklist

- [ ] Delegation inventory with application owners documented
- [ ] No unconstrained delegation outside domain controllers
- [ ] All privileged accounts marked "Account is sensitive and cannot be delegated"
- [ ] Human admins in Protected Users
- [ ] Constrained delegation uses Kerberos only unless justified; SPN lists minimal
- [ ] `ms-DS-MachineAccountQuota` = 0
- [ ] Write access to computer objects and delegation attributes restricted
- [ ] Print Spooler disabled on DCs and Tier 0 servers
- [ ] LDAP signing and channel binding enforced
- [ ] Cross-forest TGT delegation disabled
- [ ] SACLs and alerts for 5136 on delegation attributes and 4741 by non-admins
- [ ] IR runbook covers RBCD rollback and krbtgt rotation

## 11. References

- MITRE ATT&CK T1558 — Steal or Forge Kerberos Tickets
- Microsoft: Kerberos Constrained Delegation Overview
- Microsoft: [MS-SFU] Kerberos Protocol Extensions: Service for User and Constrained Delegation Protocol
- Microsoft: Protected Users Security Group
- Microsoft: Updates to TGT delegation across incoming trusts in Windows Server
- Microsoft: Securing privileged access — Active Directory administrative tier model
- CIS Microsoft Windows Server Benchmark — Account and delegation-related User Rights Assignment
