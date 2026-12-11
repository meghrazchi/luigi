# AS-REP roasting

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Weak password policy](../09-authentication-session/19-weak-password-policy.md), [ACL/DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** MITRE ATT&CK T1558.004 (Steal or Forge Kerberos Tickets: AS-REP Roasting)

## 1. Summary

AS-REP roasting targets Active Directory accounts that have Kerberos pre-authentication disabled. For those accounts the domain controller returns an AS-REP containing data encrypted with the user's password-derived key to anyone who asks, and that data can be cracked offline without generating failed-logon noise. The control that matters most is removing the "Do not require Kerberos preauthentication" flag (`DONT_REQ_PREAUTH`, userAccountControl bit `0x400000`) from every account, backed by long passwords and AES-only encryption for any account where the flag truly cannot be removed.

## 2. How the attack works

In normal Kerberos, a client proves it knows the user's key before the KDC issues a TGT: the AS-REQ carries a timestamp encrypted with that key (pre-authentication). When an account has pre-authentication disabled, the KDC skips this proof and replies to an unauthenticated AS-REQ with an AS-REP. Part of that reply is encrypted with the user's long-term key, so whoever receives it holds material that can be brute-forced offline.

In depth:
- **Why the flag exists.** `DONT_REQ_PREAUTH` was meant for legacy Kerberos clients that did not support pre-authentication. In practice it survives on old service accounts, migrated accounts, test accounts and accounts changed by mistake or by vendor scripts.
- **Discovery.** Any authenticated domain user can query LDAP for accounts with the flag set; even without credentials, an attacker who guesses usernames can request AS-REPs directly.
- **Offline cracking.** Because the guesses are tested offline, account lockout and failed-logon auditing never fire. RC4-HMAC (encryption type 0x17) is far cheaper to crack than AES, so weak encryption plus a weak password is the worst case.
- **Persistence variant.** An attacker who already holds write rights over a user object (for example via a DACL misconfiguration) can set the flag on a target, roast it, and clear it again. This makes changes to `userAccountControl` worth monitoring.

It matters because the recovered password is a real, reusable credential, often for a service account with broad rights. Compared with Kerberoasting it needs fewer preconditions (no SPN required), but affected accounts are usually fewer.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker enumerates accounts with preauth disabled"] --> B["Unauthenticated AS-REQ sent to KDC"]
    B --> C["KDC returns AS-REP encrypted with user key"]
    C --> D["Offline password cracking"]
    D --> E["Valid credential reused for access"]
    P1["Remove DONT_REQ_PREAUTH flag"] -.blocks.-> B
    P2["AES-only encryption types"] -.blocks.-> D
    P3["Long random or managed passwords"] -.blocks.-> D
    P4["Least privilege and tiering for the account"] -.blocks.-> E
    M1["DACL review on user objects"] -.blocks.-> A
    C --> D1["Event 4768 with Pre-Authentication Type 0"]
    A --> D2["Event 4738 or 5136 userAccountControl change"]
```

## 4. Threat model

- **Preconditions:** at least one enabled account has `DONT_REQ_PREAUTH` set (or an attacker can set it via write access to the object); the attacker can reach a DC on TCP/UDP 88 and knows or can enumerate the username; the account password is guessable within the attacker's compute budget.
- **Assets at risk / impact:** the plaintext password of the affected account and everything it can reach; service accounts frequently hold local admin, database or application-admin rights, enabling lateral movement and privilege escalation.
- **Affected environments:** on-premises Active Directory domains of all functional levels, Samba AD, and any MIT/Heimdal KDC where principals can be configured without pre-authentication.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Directory | Clear `DONT_REQ_PREAUTH` on all accounts | Prevent | P1 |
| Directory | Recurring report and alert on any account with the flag | Detect | P1 |
| Credentials | 25+ character random passwords or gMSA for service accounts | Prevent | P1 |
| Kerberos | Restrict encryption types to AES128/AES256 | Prevent | P2 |
| Directory | Restrict write access to `userAccountControl` (DACL review) | Prevent | P2 |
| Identity | Add privileged users to Protected Users | Prevent | P2 |
| Monitoring | Event 4768 with Pre-Authentication Type 0 | Detect | P1 |
| Monitoring | Event 4738/5136 when the flag is set | Detect | P1 |
| Response | Password reset and account review playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every account with the flag set, enabled or disabled, including the owner, last logon and group memberships.
- For each, find out why the flag was set (legacy client, vendor requirement, unknown). Most turn out to be unnecessary.
- Check `msDS-SupportedEncryptionTypes` and the domain policy "Network security: Configure encryption types allowed for Kerberos" to see whether RC4 is still issued.
- Review who can write `userAccountControl` on user objects (helpdesk delegations, stale ACEs).

```powershell
# Accounts with "Do not require Kerberos preauthentication" (UF 0x400000 = 4194304)
Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' `
  -Properties userAccountControl, lastLogonTimestamp, memberOf, msDS-SupportedEncryptionTypes |
  Select-Object SamAccountName, Enabled,
    @{n='LastLogon';e={[datetime]::FromFileTime($_.lastLogonTimestamp)}},
    msDS-SupportedEncryptionTypes |
  Sort-Object SamAccountName
```

### Phase 2 — Implement

1. **Remove the flag.** For each account confirmed as not needing it, clear the flag and record the change ticket.

```powershell
$accounts = Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'
foreach ($a in $accounts) {
    Set-ADAccountControl -Identity $a -DoesNotRequirePreAuth $false
    Write-Output "Cleared DONT_REQ_PREAUTH on $($a.SamAccountName)"
}
```

2. **Reset passwords** of every account that ever had the flag, since prior AS-REPs may already have been captured. Use 25+ random characters, or migrate service accounts to group Managed Service Accounts (gMSA).
3. **Exceptions.** If a genuine legacy dependency remains, document it with an owner and expiry date, set a long random password, set AES-only encryption types, and remove the account from privileged groups.

```powershell
# AES128 + AES256 only (0x8 + 0x10 = 24) for an excepted account
Set-ADUser -Identity svc-legacy -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
Set-ADUser -Identity svc-legacy -KerberosEncryptionType AES128,AES256
```

4. **Domain encryption policy.** Via GPO "Network security: Configure encryption types allowed for Kerberos", allow AES128_HMAC_SHA1 and AES256_HMAC_SHA1 (plus future types) once RC4 dependencies are retired.
5. **Lock down who can set the flag.** Remove broad write ACEs on user objects and OUs; delegate only specific attributes to helpdesk roles (see ACL/DACL abuse).
6. **Protected Users.** Place privileged human accounts in the Protected Users group, which enforces AES and short TGT lifetimes for those accounts.
7. **Enable auditing.** Turn on "Audit Kerberos Authentication Service" (Success and Failure), "Audit User Account Management" and "Audit Directory Service Changes" on domain controllers.

### Phase 3 — Roll out

- **Pilot:** clear the flag on unused and test accounts first; watch for authentication failures from legacy systems for one to two weeks.
- **Broad:** clear the flag on remaining accounts with owner sign-off; reset passwords in the same change window.
- **Enforce:** a scheduled job fails (and pages) if any account reappears with the flag; RC4 removed from domain policy.
- **Compatibility risks:** very old Kerberos clients or appliances may fail to authenticate. **Rollback:** re-enable the flag on that single account only, with compensating controls (long password, AES, alerting), while the client is upgraded.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory and owner identification | AD / identity team | S |
| Clear flag and reset passwords | AD / identity team | S |
| gMSA migration for service accounts | Platform and application owners | M |
| AES-only encryption policy | AD / identity team | M |
| DACL review of user objects | AD security / tier 0 admins | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- The Phase 1 query returns zero accounts (or only documented exceptions); run it as a scheduled task and alert on any result.
- `Get-ADUser <name> -Properties msDS-SupportedEncryptionTypes` shows `24` for exceptions; DC events 4768 for those accounts show encryption type 0x11 or 0x12, not 0x17.
- Attempt to set the flag with a non-privileged test account (authorized, in scope) and confirm access is denied.
- Run an authorized, in-scope AD assessment tool (for example PingCastle or Purple Knight) and confirm no pre-authentication findings.
- Generate a test change on a lab account and confirm the 4738/5136 alert fires end to end.

## 8. Detection and monitoring

**Log sources:** DC Security logs (4768, 4738, 5136), Microsoft Defender for Identity, scheduled LDAP inventory.

**Key signals:**
- Event 4768 with `PreAuthType` of `0` (no pre-authentication), especially with Ticket Encryption Type `0x17` (RC4).
- Many 4768 events from one source IP for different accounts in a short window.
- Event 4738 or 5136 where `userAccountControl` gains `Don't Require Preauth`.

```kql
SecurityEvent
| where EventID == 4768
| extend PreAuthType = extract(@'Name="PreAuthType">(\d+)<', 1, EventData),
         EncType = extract(@'Name="TicketEncryptionType">(0x[0-9a-fA-F]+)<', 1, EventData)
| where PreAuthType == "0"
| summarize Requests = count(), Accounts = make_set(TargetUserName, 50),
            EncTypes = make_set(EncType) by IpAddress, bin(TimeGenerated, 1h)
| order by Requests desc
```

**Expected false positives:** documented legacy exceptions authenticating normally (one account, one known host); authorized assessment tools.

## 9. Incident response playbook

1. **Triage:** identify which accounts produced pre-auth-less AS-REPs, to which source IPs, and whether the flag was recently changed (4738/5136 and object metadata).
2. **Contain:** clear the flag, reset the account password to a long random value, and if privileged, disable the account temporarily; isolate the source host if it is internal.
3. **Scope:** review subsequent logons (4624, 4768/4769) by the affected accounts from new hosts; check for lateral movement and group membership changes.
4. **Eradicate:** remove any attacker-created write ACEs on the user object; re-run the inventory to confirm no other accounts carry the flag.
5. **Recover:** restore service dependencies with the new password or a gMSA; verify applications authenticate.
6. **Lessons learned:** add the scheduled inventory and alerts if missing; review how the flag was set and tighten delegation.

## 10. Implementation checklist

- [ ] Inventory of accounts with `DONT_REQ_PREAUTH` completed with owners
- [ ] Flag cleared on all accounts without a documented exception
- [ ] Passwords reset on every account that had the flag
- [ ] Service accounts migrated to gMSA where possible
- [ ] Exceptions use 25+ character passwords and AES-only encryption types
- [ ] Domain Kerberos encryption policy excludes RC4 where feasible
- [ ] Write access to `userAccountControl` restricted to tier 0 and scoped delegations
- [ ] Privileged users in Protected Users
- [ ] Kerberos Authentication Service and Directory Service Changes auditing enabled on DCs
- [ ] Alerts on 4768 PreAuthType 0 and on flag changes
- [ ] Scheduled inventory job alerts on reappearance
- [ ] Response playbook includes password reset and DACL review

## 11. References

- MITRE ATT&CK T1558.004 — Steal or Forge Kerberos Tickets: AS-REP Roasting
- Microsoft Learn — userAccountControl attribute and UserAccountControl property flags
- Microsoft Learn — Event 4768: A Kerberos authentication ticket (TGT) was requested
- Microsoft Learn — Network security: Configure encryption types allowed for Kerberos
- Microsoft Learn — Group Managed Service Accounts overview
- Microsoft Learn — Protected Users security group
- RFC 4120 — The Kerberos Network Authentication Service (V5)
- CIS Microsoft Windows Server Benchmark (Kerberos and audit policy sections)
