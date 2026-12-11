# Shadow credentials

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [ACL / DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [AD CS certificate template abuse](../18-active-directory-identity/08-ad-cs-certificate-template-abuse.md), [NTLM relay](../10-network/15-ntlm-relay.md), [Kerberos delegation abuse](../18-active-directory-identity/09-kerberos-delegation-abuse.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md)
> **Standards:** MITRE ATT&CK T1556 (Modify Authentication Process) — closest mapping; also used to obtain material for T1550.003 (Pass the Ticket)

## 1. Summary

Shadow credentials abuse the `msDS-KeyCredentialLink` attribute that Windows Hello for Business and related features use to store public keys for passwordless Kerberos (PKINIT) logon. An attacker who can write that attribute on a user or computer object adds a key pair they control, then authenticates as that account and can also recover its NT hash, without changing the password or touching AD CS. Because the account keeps working normally, the change is easy to miss. The control that matters most is tightly limiting who can write `msDS-KeyCredentialLink` (and generic write rights on accounts) and auditing every change to it.

## 2. How the attack works

Since Windows Server 2016, the KDC supports key trust: when a client authenticates with PKINIT using a raw key rather than a CA-issued certificate, the DC looks up the public key in the account's `msDS-KeyCredentialLink` values. If it matches, the DC issues a TGT. This is how Windows Hello for Business key trust and some device-registration flows work.

In depth:
- **Write access is enough.** Any principal with write access to the attribute (GenericAll, GenericWrite, WriteProperty on the attribute, or ownership) can add a new KeyCredential entry. These rights are frequently over-granted through nested groups, helpdesk delegation, or Exchange and Azure AD Connect legacy permissions.
- **Computer self-write.** A computer account can, by design, add a key credential to its own object when none exists (a validated write), which matters when combined with relayed computer authentication.
- **Relay variant.** NTLM authentication relayed to LDAP or LDAPS on a DC (where signing or channel binding is not enforced) can be used to write the attribute on the relayed account.
- **Hash recovery.** A TGT obtained via PKINIT allows retrieval of the account's NT hash through a standard Kerberos mechanism (the PAC credential info used for NTLM fallback), giving the attacker reusable credentials.
- **Prerequisites in the domain.** At least one DC running Windows Server 2016 or later with a certificate suitable for PKINIT (typically issued by an Enterprise CA). Strong certificate binding (KB5014754) does not stop key-trust logon, because no certificate template is involved.

The technique became popular after public research by SpecterOps (2021) because it turns a common ACL weakness into a stealthy account takeover that survives until the rogue key entry is removed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker holds write rights or relays NTLM to LDAP"] --> B["Adds rogue entry to msDS-KeyCredentialLink"]
    B --> C["PKINIT logon with attacker-held key"]
    C --> D["TGT for victim account"]
    D --> E["NT hash recovered and lateral movement"]
    P1["Least-privilege ACLs on user and computer objects"] -.blocks.-> B
    P2["LDAP signing and channel binding"] -.blocks.-> A
    P3["Tier 0 objects protected by AdminSDHolder review"] -.blocks.-> B
    P4["Remove unexpected key credentials on schedule"] -.blocks.-> C
    B --> M1["5136 change on msDS-KeyCredentialLink"]
    C --> M2["4768 with PKINIT for non-WHfB account"]
```

## 4. Threat model

- **Preconditions:** a Windows Server 2016+ DC that supports PKINIT; the attacker controls a principal with write access to the target's `msDS-KeyCredentialLink`, or can relay the target's NTLM authentication to LDAP without signing/channel binding.
- **Assets at risk / impact:** takeover of any user or computer account whose object is writable, including service accounts and servers; for privileged targets, domain compromise; persistent access that survives password resets until the key entry is removed.
- **Affected environments:** AD domains with 2016+ DCs and an Enterprise CA, especially those with Windows Hello for Business key trust or hybrid Azure AD/Entra ID device registration (where legitimate key entries are common and the attribute is noisy).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Directory ACL | Remove broad GenericAll/GenericWrite/WriteProperty on user and computer objects | Prevent | P1 |
| Directory ACL | Restrict write on `msDS-KeyCredentialLink` to the accounts that legitimately need it (for example the sync or device registration service) | Prevent | P1 |
| Tier 0 | Review AdminSDHolder and Tier 0 object ACLs; no non-Tier 0 write | Prevent | P1 |
| Protocol | LDAP signing and LDAP channel binding enforced on DCs | Prevent | P1 |
| Hygiene | Periodic review and removal of unexpected key credentials | Prevent/Detect | P2 |
| Auditing | SACL for writes to `msDS-KeyCredentialLink`; "Audit Directory Service Changes" enabled | Detect | P1 |
| Monitoring | Alert on 5136 for the attribute and on PKINIT 4768 for accounts not enrolled in WHfB | Detect | P1 |
| Response | Remove rogue entry, reset password, review actions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Determine whether Windows Hello for Business key trust, hybrid device registration or FIDO-related features legitimately use `msDS-KeyCredentialLink`, and which service accounts write it (for example the Entra Connect sync account).
- Inventory objects that currently have key credentials and compare with the list of expected WHfB users and devices.

```powershell
Get-ADUser -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink |
  Select-Object SamAccountName, @{n='Keys';e={$_.'msDS-KeyCredentialLink'.Count}}
Get-ADComputer -LDAPFilter '(msDS-KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink |
  Select-Object Name, @{n='Keys';e={$_.'msDS-KeyCredentialLink'.Count}}
```

- Review ACLs on user and computer OUs and on Tier 0 objects for principals that can write the attribute or hold generic write rights (BloodHound-style graph analysis, PingCastle or `dsacls` exports).
- Check LDAP signing and channel binding enforcement on every DC.

### Phase 2 — Implement

1. **Remove excessive write rights.** Strip GenericAll/GenericWrite and "Write all properties" from helpdesk, legacy Exchange and other non-Tier 0 groups on user/computer OUs; replace with narrowly scoped rights (for example reset password only).
2. **Scope the attribute.** Where a service needs to manage key credentials, grant WriteProperty for `msDS-KeyCredentialLink` only on the OUs it manages, not domain-wide.
3. **Protect Tier 0.** Review the AdminSDHolder ACL (it is propagated to protected accounts by SDProp) and ensure only Tier 0 groups can write to admin accounts, DC computer objects and service accounts of Tier 0 systems.
4. **Enable auditing** with a SACL so changes generate 5136.

```powershell
# Audit successful writes to msDS-KeyCredentialLink by Everyone on the domain root
Import-Module ActiveDirectory
$root = (Get-ADDomain).DistinguishedName
$guid = [guid](Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext `
  -LDAPFilter '(lDAPDisplayName=msDS-KeyCredentialLink)' -Properties schemaIDGUID).schemaIDGUID
$acl  = Get-Acl -Path "AD:$root" -Audit
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
  [System.Security.Principal.SecurityIdentifier]'S-1-1-0', 'WriteProperty',
  'Success', $guid, 'All')
$acl.AddAuditRule($rule)
Set-Acl -Path "AD:$root" -AclObject $acl
auditpol /set /subcategory:"Directory Service Changes" /success:enable
```

5. **Enforce LDAP signing and channel binding** on DCs ("Domain controller: LDAP server signing requirements" = Require signing; LDAP channel binding token requirements = Always) to block the relay variant.
6. **Clean up rogue entries.** For accounts that should not have key credentials, clear the attribute; for WHfB users, remove only the unexpected entries (the DSInternals PowerShell module can decode KeyCredential values, including device ID and creation time, to tell them apart).

```powershell
# Only for accounts confirmed NOT to use WHfB or device-based key trust
Set-ADUser -Identity 'svc-example' -Clear 'msDS-KeyCredentialLink'
Set-ADComputer -Identity 'SRV-EXAMPLE' -Clear 'msDS-KeyCredentialLink'
```

7. **Use privileged accounts without key trust** where possible, and include Tier 0 accounts in the periodic key credential review.

### Phase 3 — Roll out

- **Pilot:** tighten ACLs on one OU and enable the SACL; measure 5136 volume (WHfB enrollments create legitimate events).
- **Broad:** apply ACL cleanup domain-wide in waves; enable LDAP channel binding after reviewing Directory Service event 3039 (clients binding without channel binding tokens) on DCs.
- **Enforce:** recurring job compares current key credentials to the expected WHfB/device inventory and opens tickets for differences.
- **Compatibility risks:** removing rights used by provisioning tools or Entra Connect breaks device writeback or WHfB; clearing the attribute on WHfB users forces re-enrollment. **Rollback:** restore ACLs from an exported baseline (`dsacls` or `Get-Acl` backup) and re-grant the specific right.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| ACL review and cleanup | Identity / AD security team | L |
| SACL and audit policy | AD team | S |
| LDAP signing and channel binding | DC administrators | M |
| Key credential inventory and cleanup | Identity team with endpoint/WHfB owners | M |
| Detections and baseline job | SOC / detection engineering | S |

## 7. Verification and testing

- **ACL check:** an export of effective permissions shows no non-Tier 0 principal with write access to `msDS-KeyCredentialLink` on Tier 0 objects; graph analysis shows no path from standard users to write rights on admin accounts.
- **Audit check:** an approved test change to the attribute on a lab account produces a 5136 event naming `msDS-KeyCredentialLink`.
- **LDAP:** DC policy shows signing required and channel binding set to Always; unsigned simple binds are rejected.
- **Inventory:** the Phase 1 query returns only expected WHfB users and registered devices.
- **Authorized test:** in scope and with approval, a tester confirms that a standard user cannot write the attribute on a sample of privileged and server objects.

## 8. Detection and monitoring

**Log sources:** DC Security log 5136 (with SACL), 4768 (Pre-Authentication Type 16 indicates PKINIT; certificate fields populated), Microsoft Defender for Identity if deployed, LDAP diagnostic logs for relayed binds.

**Key signals:**
- 5136 modifying `msDS-KeyCredentialLink` by a principal other than the expected WHfB/device registration process, or on a privileged or service account.
- 4768 with PKINIT for an account that is not a WHfB or smart card user, especially a computer or service account.
- A key credential added shortly before the first PKINIT logon from an unusual host.

```kql
// SecurityEvent (Sentinel); EventData parsing is a placeholder - adjust to your connector
let ExpectedWriters = dynamic(["MSOL_placeholder", "SYSTEM"]);
SecurityEvent
| where EventID == 5136
| extend Attr = extract(@"AttributeLDAPDisplayName"">([^<]+)<", 1, tostring(EventData)),
         Obj  = extract(@"ObjectDN"">([^<]+)<", 1, tostring(EventData))
| where Attr == "msDS-KeyCredentialLink"
| where SubjectUserName !in~ (ExpectedWriters)
| project TimeGenerated, Computer, SubjectUserName, Obj
```

**Expected false positives:** WHfB provisioning by users on their own objects, hybrid device registration writeback, device re-imaging and enrollment events.

## 9. Incident response playbook

1. **Triage:** identify the modified object, the writer account and the source of the LDAP change; decode the added key credential (device ID, creation time) to separate it from legitimate entries.
2. **Contain:** remove the rogue key credential; disable the writer account if it was compromised; reset the victim account's password (twice for privileged accounts) since its NT hash may have been recovered.
3. **Scope:** search 4768/4769 for the victim account since the key was added; review actions taken; check other objects the writer could modify.
4. **Eradicate:** remove the ACL that allowed the write; if a Tier 0 account was taken over, follow domain compromise procedures including krbtgt rotation.
5. **Recover:** re-enroll legitimate WHfB keys if they were cleared; restore normal service account operation.
6. **Lessons learned:** add the abused ACL path to the ACL cleanup backlog and extend the expected-writer baseline.

## 10. Implementation checklist

- [ ] Legitimate uses of `msDS-KeyCredentialLink` (WHfB, device registration) documented
- [ ] Inventory of objects with key credentials compared to expected list
- [ ] GenericAll/GenericWrite removed from non-Tier 0 groups on user/computer OUs
- [ ] Attribute write delegated only to required service accounts and OUs
- [ ] AdminSDHolder and Tier 0 object ACLs reviewed
- [ ] SACL on `msDS-KeyCredentialLink` and Directory Service Changes auditing enabled
- [ ] LDAP signing and channel binding enforced on all DCs
- [ ] Alert on 5136 for the attribute from unexpected writers
- [ ] Alert on PKINIT 4768 for non-WHfB accounts
- [ ] Scheduled job detects new unexpected key credentials
- [ ] IR runbook covers key removal and password reset

## 11. References

- MITRE ATT&CK T1556 — Modify Authentication Process
- SpecterOps: "Shadow Credentials: Abusing Key Trust Account Mapping for Account Takeover" (Elad Shamir)
- Microsoft: [MS-ADTS] msDS-KeyCredentialLink attribute and KEYCREDENTIALLINK_BLOB structure
- Microsoft: Windows Hello for Business key trust deployment guide
- Microsoft: LDAP channel binding and LDAP signing requirements (ADV190023)
- Microsoft: Advanced security audit policy — Audit Directory Service Changes (event 5136)
- Microsoft: Securing privileged access — Active Directory administrative tier model
