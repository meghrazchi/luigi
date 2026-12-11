# Kerberoasting

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Password spraying](../09-authentication-session/03-password-spraying.md)
> **Standards:** MITRE ATT&CK T1558.003 / CAPEC-509 / CWE-521

## 1. Summary

Kerberoasting lets any authenticated domain user request Kerberos service tickets for accounts with service principal names (SPNs) and crack them offline to recover service-account passwords. It needs no special privileges and generates little noise, and service accounts are frequently over-privileged with old, weak passwords. The most important control is to move service accounts to group Managed Service Accounts (gMSA) — or ≥ 25-character random passwords — and to remove RC4 so tickets use AES.

## 2. How the attack works

An attacker requests Kerberos service tickets and cracks them offline to recover service-account passwords. Any authenticated user can request a TGS ticket for a service; part of that ticket is encrypted with a key derived from the service account's password. Weak service passwords are then brute-forced offline without touching the target, so lockout policies never apply.

RC4-encrypted tickets (encryption type `0x17`) are much faster to attack than AES ones, and attackers often request RC4 explicitly where accounts still allow it. User accounts with SPNs are the target; computer accounts and gMSAs have long random passwords and are not practically crackable.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Any domain user enumerates SPN accounts"] --> A2["Requests service tickets, prefers RC4"]
    A2 --> A3["Exports tickets for offline cracking"]
    A3 --> A4["Weak service password recovered"]
    A4 --> A5["Service account used, often privileged"]
    C1["Remove stale SPNs and minimize SPN user accounts"] -.blocks.-> A1
    C2["AES-only encryption types, RC4 disabled"] -.blocks.-> A2
    C3["gMSA or 25+ character random passwords"] -.blocks.-> A4
    C4["No SPN accounts in privileged groups"] -.blocks.-> A5
    D1["Detect: 4769 with type 0x17, many SPNs per requester"] -.monitors.-> A2
    D2["Detect: any 4769 for honey SPN"] -.monitors.-> A2
```

## 4. Threat model

- **Preconditions:** Any valid domain credential; user accounts with SPNs; human-chosen or stale service passwords; RC4 allowed.
- **Assets at risk / impact:** Service accounts and the systems/data they reach (SQL, application servers); domain compromise when service accounts are privileged.
- **Affected environments:** Active Directory domains (on-prem and hybrid), any Kerberos realm with user-based service principals.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Migrate service accounts to gMSA (120-char auto-rotated) | Prevent | P1 |
| Identity | ≥ 25-char random passwords via PAM vault where gMSA impossible | Prevent | P1 |
| Domain | AES-only `msDS-SupportedEncryptionTypes` and Kerberos GPO | Prevent | P1 |
| Identity | Inventory SPN accounts, remove stale SPNs | Prevent | P2 |
| Identity | No SPN accounts with `AdminCount=1` / privileged groups | Prevent | P1 |
| Deception | Honey SPN account | Detect | P2 |
| Monitoring | 4769 RC4 and volume alerts; MDI SPN exposure alert | Detect | P1 |
| Process | Service password rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory SPN-bearing user accounts with password age, encryption types, and privileged status.
- Run AD assessment tools (PingCastle, Purple Knight) to list Kerberoastable accounts.
- Check domain-wide Kerberos encryption GPO and whether any systems still require RC4 (4769 events with `0x17` from legitimate clients).

```powershell
Get-ADUser -Filter 'ServicePrincipalName -like "*"' `
  -Properties ServicePrincipalName, PasswordLastSet, msDS-SupportedEncryptionTypes, AdminCount |
  Select-Object Name, PasswordLastSet, msDS-SupportedEncryptionTypes, AdminCount
```

### Phase 2 — Implement

1. **gMSA migration.** Migrate service accounts to group Managed Service Accounts (120-character auto-rotated passwords); where impossible, use ≥ 25-character random passwords rotated on a schedule via a fine-grained password policy/PAM vault.

```powershell
Add-KdsRootKey -EffectiveImmediately                                    # once per forest
New-ADServiceAccount -Name gmsaSql -DNSHostName gmsaSql.corp.example `
  -PrincipalsAllowedToRetrieveManagedPassword 'SQL-Servers'
# On each member server:
Install-ADServiceAccount -Identity gmsaSql
Test-ADServiceAccount -Identity gmsaSql
```

   Note: in production, `Add-KdsRootKey -EffectiveImmediately` still requires AD replication time before use.

2. **Remove RC4.** Set `msDS-SupportedEncryptionTypes` to AES only (`24` = AES128+AES256) on service accounts and configure GPO `Network security: Configure encryption types allowed for Kerberos` to AES128/AES256 (and future types).

```powershell
Set-ADUser svc_app -Replace @{'msDS-SupportedEncryptionTypes' = 24}   # AES only
# After changing encryption types, reset the account password so AES keys exist
```

3. **Hygiene.** Remove stale SPNs; ensure no SPN user account is in privileged groups (`AdminCount=1`); apply least privilege to each service account.
4. **Honey account.** Create a user with an SPN that nothing legitimately uses, a long random password, and no privileges, as a high-fidelity tripwire.

```powershell
New-ADUser -Name svc_legacybackup -Enabled $true -AccountPassword (Read-Host -AsSecureString)
Set-ADUser svc_legacybackup -ServicePrincipalNames @{Add='MSSQLSvc/legacybk.corp.example:1433'}
```

### Phase 3 — Roll out

- **Pilot:** Convert one non-critical service to gMSA; set AES-only on a test service account and monitor for 4769 failures.
- **Broad:** Migrate services in waves; rotate remaining passwords through the vault.
- **Enforce:** Domain-wide Kerberos encryption GPO without RC4 once no legitimate RC4 requests remain.
- **Compatibility risks:** Applications not supporting gMSA (vendor services, some scheduled tasks); legacy systems or trusts that only support RC4; password changes breaking hardcoded service configs.
- **Rollback:** Re-enable RC4 bit on a specific account temporarily; revert service to prior account with vault-managed password.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SPN inventory and cleanup | AD team | S |
| gMSA migration | AD team + application owners | L |
| RC4 removal | AD team | M |
| Honey SPN and detections | SOC / detection engineering | S |
| Vault-based rotation | PAM team | M |

## 7. Verification and testing

- The inventory query shows no privileged or RC4-enabled SPN user accounts and no old `PasswordLastSet` values.
- `Test-ADServiceAccount -Identity gmsaSql` returns True on each member server.
- 4769 events for migrated services show Ticket Encryption Type `0x12` (AES256).
- PingCastle or Purple Knight reports no Kerberoastable privileged accounts.
- Confirm the honey-SPN alert fires using a controlled, authorized ticket request from an admin test host.

## 8. Detection and monitoring

**Log sources:** DC Security logs (4769 with "Audit Kerberos Service Ticket Operations" enabled), Defender for Identity.

**Key signals:** Windows event 4769 with Ticket Encryption Type `0x17` (RC4) for service accounts; one account requesting tickets for many SPNs in a short window; any 4769 for the honey SPN; Defender for Identity "Suspected Kerberos SPN exposure".

```yaml
title: Kerberos service ticket requested with RC4 encryption
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
    Status: '0x0'
  filter_machine:
    ServiceName|endswith: '$'
  condition: selection and not filter_machine
falsepositives:
  - Legacy systems that only support RC4
level: medium
```

**Expected false positives:** legacy clients still negotiating RC4; service discovery tools; vulnerability scanners.

## 9. Incident response playbook

1. **Triage:** Identify the requesting account and host, the SPNs requested, and whether those service accounts later authenticated from unusual hosts.
2. **Contain:** Reset passwords of all requested service accounts to long random values (or convert to gMSA); disable the requesting account if compromised.
3. **Eradicate:** Investigate the source host for compromise; remove persistence; review what the service accounts accessed.
4. **Recover:** Update services with new credentials; validate functionality.
5. **Lessons learned:** Prioritize remaining gMSA migrations and RC4 removal; tune detection thresholds.

## 10. Implementation checklist

- [ ] SPN user account inventory completed
- [ ] Stale SPNs removed
- [ ] No SPN accounts in privileged groups
- [ ] Services migrated to gMSA where supported
- [ ] Remaining service passwords ≥ 25 chars, vault-rotated
- [ ] `msDS-SupportedEncryptionTypes` = 24 on service accounts
- [ ] Kerberos encryption GPO set to AES only
- [ ] "Audit Kerberos Service Ticket Operations" enabled on DCs
- [ ] RC4 and volume-based 4769 alerts deployed
- [ ] Honey SPN account created and alerted
- [ ] Defender for Identity alerts routed to SOC
- [ ] Runbook for service-account rotation after exposure

## 11. References

- Microsoft Learn: Group Managed Service Accounts overview
- Microsoft Learn: Network security — Configure encryption types allowed for Kerberos
- Microsoft Learn: Event 4769 — A Kerberos service ticket was requested
- CIS Microsoft Windows Server Benchmark — Kerberos settings
- Microsoft Defender for Identity security alert reference
- MITRE ATT&CK T1558.003 Kerberoasting
