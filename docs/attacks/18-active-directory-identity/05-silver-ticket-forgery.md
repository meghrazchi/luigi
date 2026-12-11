# Silver ticket forgery

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Golden ticket forgery](../18-active-directory-identity/04-golden-ticket-forgery.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [Pass-the-ticket](../18-active-directory-identity/06-pass-the-ticket.md), [Kerberos delegation abuse](../18-active-directory-identity/09-kerberos-delegation-abuse.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md)
> **Standards:** MITRE ATT&CK T1558.002 (Steal or Forge Kerberos Tickets: Silver Ticket) / CAPEC-652 Use of Known Kerberos Credentials

## 1. Summary

A silver ticket is a Kerberos service ticket (TGS) forged with the long-term key of a service account or computer account. The forger can present any identity and group membership to that one service, and because the ticket never passes through a domain controller, there is no 4769 event on the DC. It is narrower than a golden ticket but stealthier. The controls that matter most are keeping service and computer account keys strong and regularly rotated (gMSAs, default machine password rotation, AES only) and preventing theft of those keys from hosts.

## 2. How the attack works

A service ticket is encrypted with the key of the account that runs the service: the computer account for host-based services such as CIFS/SMB, HOST, HTTP on IIS under a machine identity, or WSMAN; or a user-style service account for services such as MSSQL. When the service receives a ticket, it decrypts it with its own key and reads the PAC to build the user's security token. In the default configuration the service does not contact the DC to check the PAC.

In depth:
- **Key theft.** The attacker obtains a service key by dumping credentials on the host (the machine account secret is stored locally), by cracking a Kerberoasted service account password, or via DCSync.
- **Forgery.** With that key, the attacker constructs a service ticket naming any user and privileged groups for a specific SPN on that service, entirely offline.
- **Use.** The ticket is presented directly to the service; the DC is never asked for it, so DC-side Kerberos events are absent. The target host logs a logon (4624, logon type 3) and, for privileged groups, 4672.
- **PAC validation.** A service can ask the DC to verify the PAC's KDC signature, which a forger without the `krbtgt` key cannot produce. Windows skips this check by default for services running with the "Act as part of the operating system" privilege, which includes most system services. Kerberos hardening updates since 2021–2022 add extra PAC signatures that improve DC-side validation, but they only help where validation actually happens.
- **Lifetime.** The ticket works until the service account key changes. Computer accounts rotate by default every 30 days; user-style service accounts with "password never expires" can keep a silver ticket valid for years.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Service or computer account key stolen"] --> B["Service ticket forged offline with arbitrary PAC"]
    B --> C["Ticket presented directly to target service"]
    C --> D["Service trusts PAC without DC check"]
    D --> E["Privileged access to that service"]
    P1["Credential Guard and LSA protection on hosts"] -.blocks.-> A
    P2["gMSA and long random service passwords"] -.blocks.-> A
    P3["Machine password rotation not disabled"] -.blocks.-> E
    P4["AES-only encryption types"] -.blocks.-> B
    P5["PAC validation where supported"] -.blocks.-> D
    C --> D1["Host 4624 with no matching DC 4769"]
    C --> D2["RC4 ticket on AES-only service"]
    E --> D3["Network sensor PAC anomaly alerts"]
```

## 4. Threat model

- **Preconditions:** the attacker holds the NT hash or AES key of the account running the target service, knows the domain SID and target SPN, and can reach the service on the network.
- **Assets at risk / impact:** full control of the targeted service: file shares and admin shares via CIFS, remote management via HOST, WSMAN or RPCSS on a computer, database contents via MSSQL. Often local administrator on the host, enabling further credential theft.
- **Affected environments:** Active Directory domains; any Kerberos service that does not validate the PAC with the KDC; Linux services joined to AD using keytabs are affected similarly if the keytab is stolen.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | gMSA (or 25+ char random passwords) for service accounts | Prevent | P1 |
| Identity | Keep machine account password rotation enabled (30 days default) | Prevent | P1 |
| Host | Credential Guard and LSA protection (RunAsPPL) | Prevent | P1 |
| Host | Restrict local admin; LAPS for local administrator passwords | Prevent | P1 |
| Kerberos | AES-only encryption types for service and computer accounts | Prevent | P2 |
| Kerberos | PAC validation for sensitive services where supported | Prevent | P3 |
| Secrets | Protect and rotate keytabs on non-Windows hosts | Prevent | P2 |
| Monitoring | Host 4624/4672 vs DC 4769 correlation | Detect | P2 |
| Monitoring | Network sensor for forged PAC and encryption anomalies | Detect | P2 |
| Response | Reset affected service/computer account keys (twice) | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Find user-style service accounts (accounts with SPNs) whose passwords are old or set never to expire.
- Check whether any GPO enables "Domain member: Disable machine account password changes" or raises "Maximum machine account password age" beyond 30 days.
- Inventory keytab files on Linux/Unix hosts and their age.
- Check Credential Guard, LSA protection and LAPS coverage on servers.

```powershell
# User-style service accounts with SPNs: password age and expiry setting
Get-ADUser -LDAPFilter '(servicePrincipalName=*)' `
  -Properties servicePrincipalName, PasswordLastSet, PasswordNeverExpires, msDS-SupportedEncryptionTypes |
  Where-Object { $_.SamAccountName -ne 'krbtgt' } |
  Select-Object SamAccountName, PasswordLastSet, PasswordNeverExpires, msDS-SupportedEncryptionTypes
# Computers that have not rotated their password in 60+ days
$cut = (Get-Date).AddDays(-60)
Get-ADComputer -Filter { PasswordLastSet -lt $cut -and Enabled -eq $true } -Properties PasswordLastSet |
  Select-Object Name, PasswordLastSet
```

### Phase 2 — Implement

1. **Migrate service accounts to gMSA**, which rotate automatically with long random passwords; where impossible, set 25+ character random passwords and rotate at least annually.

```powershell
# One-time per forest, if no KDS root key exists yet
Add-KdsRootKey -EffectiveImmediately   # allow replication time before use
New-ADServiceAccount -Name gmsa-sql01 -DNSHostName gmsa-sql01.contoso.com `
  -PrincipalsAllowedToRetrieveManagedPassword 'SQL01$' `
  -ServicePrincipalNames 'MSSQLSvc/sql01.contoso.com:1433' `
  -KerberosEncryptionType AES128,AES256
```

2. **Keep machine account rotation on.** Ensure the security options below are at their defaults on all members.

```text
Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options
  Domain member: Disable machine account password changes   = Disabled
  Domain member: Maximum machine account password age         = 30 days
Registry: HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters
  DisablePasswordChange (REG_DWORD) = 0
  MaximumPasswordAge    (REG_DWORD) = 30
```

3. **Protect keys on hosts.** Enable Credential Guard and LSA protection (`RunAsPPL`), deploy Windows LAPS, and remove standing local admin rights so machine secrets are hard to extract.
4. **AES only.** Set `msDS-SupportedEncryptionTypes` to AES on service accounts and retire RC4 through the domain Kerberos encryption-types policy.
5. **PAC validation for sensitive services** where the vendor supports it and the extra DC round-trip is acceptable; test carefully, as it increases DC load.
6. **Keytab hygiene.** Store keytabs with root-only permissions, rotate them with the account password, and inventory them in a secrets manager.
7. **Auditing.** On servers, enable "Audit Logon" and "Audit Special Logon"; on DCs, "Audit Kerberos Service Ticket Operations".

### Phase 3 — Roll out

- **Pilot:** migrate a few low-risk services to gMSA; reset passwords on stale service accounts with application owners present.
- **Broad:** migrate remaining services; fix GPOs that disable machine password rotation; roll Credential Guard and LAPS to all servers.
- **Enforce:** scheduled report alerts on service accounts older than policy and computers not rotating; RC4 retired.
- **Compatibility risks:** services hard-coded with passwords break on reset; some applications do not support gMSA; old appliances may require RC4. **Rollback:** re-set the previous configuration on the single affected service while a supported alternative is planned; never re-enable domain-wide machine password freezes.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Service account inventory and gMSA migration | Identity team and application owners | L |
| Machine password rotation GPO audit | AD team | S |
| Credential Guard, LSA protection, LAPS | Endpoint / server team | M |
| RC4 retirement | AD team and application owners | L |
| Keytab inventory and rotation | Linux platform team | M |
| Detection rules | SOC / detection engineering | M |

## 7. Verification and testing

- Phase 1 queries show no service accounts beyond policy age and no enabled computers with stale passwords (excluding known offline machines).
- `Get-ADServiceAccount gmsa-sql01 -Properties PrincipalsAllowedToRetrieveManagedPassword` lists only intended hosts; `Test-ADServiceAccount` succeeds on those hosts.
- `msinfo32` or `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard` confirms Credential Guard is running.
- DC 4769 events for the migrated services show AES encryption types.
- In an authorized, in-scope lab exercise, confirm the host/DC correlation alert fires for a service logon with no DC ticket issuance.

## 8. Detection and monitoring

**Log sources:** member server Security logs (4624, 4634, 4672), DC Security logs (4769), Defender for Identity or Kerberos-aware NDR, EDR.

**Key signals:**
- A Kerberos network logon (4624, logon type 3, authentication package Kerberos) on a server with no matching 4769 for that user and service on any DC within the ticket lifetime.
- Privileged logons (4672) on servers by accounts that rarely access them, or by nonexistent accounts.
- RC4 tickets for services configured for AES only (visible to network sensors).

```spl
index=wineventlog_placeholder EventCode=4624 Logon_Type=3 Authentication_Package=Kerberos
| eval user=lower(mvindex(Account_Name, -1)),
       host=lower(mvindex(split(ComputerName, "."), 0))
| where NOT match(user, "\$$")
| join type=left user host
    [ search index=wineventlog_placeholder EventCode=4769 earliest=-10h
      | eval user=lower(mvindex(split(Account_Name, "@"), 0)),
             host=lower(rtrim(Service_Name, "$"))
      | stats count AS tgs BY user host ]
| where isnull(tgs)
| stats count BY user host Source_Network_Address
```

**Expected false positives:** host name format mismatches between events, missing DC logs, cached tickets older than the lookup window, and services using user-style accounts (the SPN account name differs from the host).

## 9. Incident response playbook

1. **Triage:** identify the targeted service, its account, the impersonated identities and source IPs; confirm absence of DC ticket issuance.
2. **Contain:** isolate the source host; restrict access to the targeted service.
3. **Scope:** determine how the service key was obtained (host credential dumping, Kerberoasting, DCSync) and which other keys may be exposed from the same host.
4. **Eradicate:** reset the service or computer account password twice (for computer accounts, use `Reset-ComputerMachinePassword` or rejoin; for gMSA, force rotation), rotate keytabs, and remove attacker tooling.
5. **Recover:** restart the service, confirm legitimate clients authenticate, and monitor for further forged-ticket indicators.
6. **Lessons learned:** migrate remaining services to gMSA, extend Credential Guard coverage, and tune correlation detections.

## 10. Implementation checklist

- [ ] Service accounts with SPNs inventoried with password age
- [ ] Service accounts migrated to gMSA or given 25+ character random passwords
- [ ] No GPO disables machine account password changes; max age 30 days
- [ ] Credential Guard and LSA protection enabled on servers
- [ ] Windows LAPS deployed; standing local admin removed
- [ ] AES-only encryption types for service and computer accounts
- [ ] PAC validation evaluated for the most sensitive services
- [ ] Keytabs inventoried, protected and rotated
- [ ] Logon and Special Logon auditing on servers; Kerberos Service Ticket auditing on DCs
- [ ] Host-to-DC ticket correlation alert in production
- [ ] Response playbook includes double key reset for the affected account

## 11. References

- MITRE ATT&CK T1558.002 — Steal or Forge Kerberos Tickets: Silver Ticket
- MITRE CAPEC-652 — Use of Known Kerberos Credentials
- Microsoft Learn — Group Managed Service Accounts overview
- Microsoft Learn — Domain member: Maximum machine account password age
- Microsoft Learn — Configure Credential Guard
- Microsoft Learn — Configure added LSA protection
- Microsoft Learn — Windows LAPS overview
- Microsoft Open Specifications — MS-PAC: Privilege Attribute Certificate Data Structure
