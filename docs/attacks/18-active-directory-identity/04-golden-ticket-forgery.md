# Golden ticket forgery

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [DCSync](../18-active-directory-identity/02-dcsync.md), [Silver ticket forgery](../18-active-directory-identity/05-silver-ticket-forgery.md), [Pass-the-ticket](../18-active-directory-identity/06-pass-the-ticket.md), [Golden SAML](../18-active-directory-identity/12-golden-saml.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** MITRE ATT&CK T1558.001 (Steal or Forge Kerberos Tickets: Golden Ticket) / CAPEC-652 Use of Known Kerberos Credentials

## 1. Summary

A golden ticket is a Kerberos ticket-granting ticket (TGT) forged with the key of the domain's `krbtgt` account. Because every DC trusts anything encrypted with that key, the forger can claim any identity and any group membership, for as long as the key stays unchanged. It is a post-compromise persistence technique that follows theft of the `krbtgt` key (typically via DCSync or DC compromise). The control that matters most is preventing tier 0 compromise in the first place; once the key may be exposed, the only remediation is resetting the `krbtgt` password twice.

## 2. How the attack works

In Kerberos, the KDC issues a TGT encrypted with the `krbtgt` key. The TGT contains the Privilege Attribute Certificate (PAC) listing the user's SID and group SIDs. When the client later requests service tickets, the KDC decrypts the TGT, trusts the PAC, and copies authorization data into the service ticket. The KDC keeps no record of the TGTs it issued, so it cannot tell a forged TGT from a real one if the encryption and signatures are valid.

In depth:
- **Key theft first.** The attacker obtains the `krbtgt` NT hash or AES keys by DCSync, by reading `ntds.dit` from a DC or backup, or by code execution on a DC.
- **Forgery.** With the key, the attacker builds a TGT offline with an arbitrary user name, SID, group list (for example Domain Admins and Enterprise Admins) and lifetime, then injects it into a logon session.
- **Use.** The forged TGT is presented to the KDC in normal TGS requests (event 4769), so service tickets look ordinary to the target services.
- **Persistence.** Password resets of the impersonated user do not matter; only changing the `krbtgt` key invalidates the ticket. Because DCs accept tickets encrypted with the current or previous `krbtgt` key, a single reset is not enough.
- **Hardening updates.** Windows updates since November 2021 (KB5008380, PAC requestor validation) and November 2022 (KB5020805, PAC signature changes) make tickets for nonexistent or mismatched identities easier to reject or detect, but they do not neutralize an attacker who holds the real `krbtgt` key.
- **Cross-domain variants.** Forged TGTs with extra SIDs (SIDHistory-style) can reach other domains in the forest unless SID filtering applies, which is why the forest, not the domain, is the security boundary.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Tier 0 compromise or DCSync"] --> B["krbtgt key extracted"]
    B --> C["TGT forged offline with arbitrary PAC"]
    C --> D["Forged TGT used in TGS requests"]
    D --> E["Domain-wide access and persistence"]
    P1["Tier 0 isolation, PAWs, minimal admins"] -.blocks.-> A
    P2["Replication rights restricted"] -.blocks.-> B
    P3["Encrypted, access-controlled DC backups"] -.blocks.-> B
    P4["krbtgt double reset"] -.blocks.-> E
    P5["AES-only Kerberos and current PAC enforcement"] -.blocks.-> D
    D --> D1["4769 without a matching 4768 for the account"]
    D --> D2["RC4 tickets where AES is enforced"]
    D --> D3["Defender for Identity forged ticket alerts"]
```

## 4. Threat model

- **Preconditions:** the attacker has the `krbtgt` key of a domain (via DCSync rights, DC code execution, or access to an unencrypted DC backup or `ntds.dit` copy) and network access to a DC.
- **Assets at risk / impact:** complete and persistent control of the domain and, through SIDs of privileged forest groups, potentially the forest; any Kerberos-integrated application.
- **Affected environments:** on-premises Active Directory domains and forests; read-only DCs have their own `krbtgt_<number>` accounts with their own keys; Samba AD and other Kerberos realms are conceptually affected the same way.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Tier 0 isolation: PAWs, minimal admins, JIT, no tier 0 logons on lower tiers | Prevent | P1 |
| Directory | Replication rights limited to DCs and approved sync accounts | Prevent | P1 |
| Backup | Encrypt and restrict DC backups and system state | Prevent | P1 |
| Kerberos | Routine `krbtgt` password rotation (for example every 180 days) | Prevent | P2 |
| Kerberos | AES-only encryption types; current PAC hardening updates enforced | Prevent | P2 |
| Identity | Protected Users for privileged accounts | Prevent | P2 |
| Monitoring | Forged ticket anomaly analytics (network sensor) | Detect | P1 |
| Monitoring | 4769/4768 correlation and encryption downgrade alerts | Detect | P2 |
| Response | Scripted `krbtgt` double reset with replication checks | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Record when the `krbtgt` password was last changed for each domain and each RODC `krbtgt_<number>` account.
- Confirm all DCs have current cumulative updates and that PAC-related enforcement phases are reached.
- Check whether RC4 is still issued (DC 4768/4769 events with encryption type `0x17`).
- Inventory paths to the `krbtgt` key: replication rights, DC local admins, backup operators, backup storage, virtualization admins who can access DC disks.

```powershell
Get-ADUser -Filter 'Name -like "krbtgt*"' -Properties PasswordLastSet, msDS-KeyVersionNumber |
  Select-Object Name, PasswordLastSet, msDS-KeyVersionNumber,
    @{n='AgeDays';e={(New-TimeSpan $_.PasswordLastSet (Get-Date)).Days}}
```

### Phase 2 — Implement

1. **Protect tier 0.** Minimize Domain/Enterprise Admins, enforce PAWs and JIT, and treat DC hypervisors, backup systems and sync servers as tier 0.
2. **Remove stray replication rights** (see DCSync) and restrict DC backup access; encrypt backups.
3. **Rotate `krbtgt` routinely** using a tested procedure such as Microsoft's published `New-KrbtgtKeys.ps1` script, which checks replication before and after.
4. **Double reset procedure** (incident or first-time rotation): reset once, confirm replication to all DCs, wait at least the maximum TGT lifetime plus clock skew (default 10 hours plus 5 minutes, longer if the policy differs), then reset again.

```powershell
# Pre-checks before each krbtgt reset
repadmin /replsummary
repadmin /showrepl * /csv | ConvertFrom-Csv |
  Where-Object { $_.'Number of Failures' -gt 0 }
# Wait time is governed by "Maximum lifetime for user ticket" in the
# Default Domain Policy (Account Policies > Kerberos Policy), default 10 hours.
# After reset: confirm the key version incremented on every DC
foreach ($dc in Get-ADDomainController -Filter *) {
  $k = Get-ADUser krbtgt -Server $dc.HostName -Properties msDS-KeyVersionNumber
  [pscustomobject]@{ DC = $dc.HostName; KeyVersion = $k.'msDS-KeyVersionNumber' }
}
```

5. **Retire RC4.** Configure "Network security: Configure encryption types allowed for Kerberos" for AES128/AES256 once dependencies are cleared, and set AES on service accounts. RC4-encrypted tickets then stand out.
6. **Protected Users** for privileged accounts limits TGT lifetime to four hours and blocks RC4 for those identities, which makes long-lived or downgraded tickets anomalous.
7. **Enable Kerberos auditing** on DCs: "Audit Kerberos Authentication Service" and "Audit Kerberos Service Ticket Operations" (Success and Failure), and deploy a DC network sensor with forged-ticket analytics.

### Phase 3 — Roll out

- **Pilot:** run the first scripted `krbtgt` reset in a lab or small domain; observe service behavior over the wait period.
- **Broad:** perform the double reset in production domains during a change window, one domain at a time.
- **Enforce:** schedule routine rotation, keep the RC4 retirement and PAC enforcement in place, and alert on overdue rotation.
- **Compatibility risks:** a reset before replication converges can cause authentication failures; resetting twice in quick succession invalidates all outstanding TGTs and may force reauthentication or service restarts. **Rollback:** there is no key rollback; mitigate by waiting for convergence and restarting affected services.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tier 0 isolation program | AD security / tier 0 admins | L |
| krbtgt rotation procedure and schedule | AD team | M |
| RC4 retirement | AD and application owners | L |
| Backup protection | Backup / infrastructure team | M |
| Detection analytics | SOC / detection engineering | M |

## 7. Verification and testing

- `PasswordLastSet` on `krbtgt` is within the rotation policy, and `msDS-KeyVersionNumber` matches on every DC after a reset.
- `repadmin /replsummary` shows zero failures before and after each reset.
- DC 4768/4769 events show AES encryption types (`0x11`, `0x12`) for privileged accounts; RC4 occurrences are tracked to zero.
- In an authorized, in-scope purple-team exercise in a lab domain, confirm the network sensor raises its forged ticket alert and that a double reset invalidates the lab ticket.

## 8. Detection and monitoring

**Log sources:** DC Security logs (4768, 4769, 4624, 4672), Defender for Identity or other Kerberos-aware NDR, EDR on endpoints.

**Key signals:**
- 4769 service ticket requests for an account with no corresponding 4768 TGT issuance in the ticket lifetime window (note: TGT renewals and DC failover cause gaps).
- Account names or SIDs that do not exist, or mismatched account and domain fields.
- RC4 (`0x17`) tickets for accounts configured for AES only, or ticket lifetimes beyond policy (visible to network sensors, not in Windows events).

```kql
let window = 10h;
let tgt = SecurityEvent | where EventID == 4768
  | summarize LastTGT = max(TimeGenerated) by Account = tolower(TargetUserName);
SecurityEvent
| where EventID == 4769 and TimeGenerated > ago(1d)
| extend Account = tolower(tostring(split(TargetUserName, "@")[0]))
| where Account !endswith "$"
| join kind=leftouter tgt on Account
| where isnull(LastTGT) or TimeGenerated - LastTGT > window
| summarize Requests = count(), Services = make_set(ServiceName, 20) by Account, IpAddress
```

**Expected false positives:** long-running sessions with renewed TGTs, logs missing from a DC, cross-domain or cross-forest referrals, and service accounts using S4U.

## 9. Incident response playbook

1. **Triage:** confirm forged-ticket indicators, identify the source hosts and impersonated identities; assume the `krbtgt` key and possibly all domain secrets are compromised.
2. **Contain:** isolate source hosts; disable accounts used for initial tier 0 access; restrict DC access to PAWs.
3. **Scope:** determine how the key was obtained (DCSync 4662, DC logons, backup access); hunt for other persistence (DCShadow, AdminSDHolder, GPOs, SIDHistory).
4. **Eradicate:** perform the `krbtgt` double reset per domain (and RODC `krbtgt_<number>` accounts if exposed), reset all privileged, service and trust passwords, remove persistence.
5. **Recover:** restart services that hold stale tickets; monitor for renewed forged-ticket indicators after the second reset; consider forest recovery if integrity is uncertain.
6. **Lessons learned:** add routine `krbtgt` rotation, close the tier 0 path that was used, and tune detection.

## 10. Implementation checklist

- [ ] `krbtgt` and RODC `krbtgt_<number>` password ages recorded
- [ ] Tier 0 isolated with PAWs, JIT and minimal admin membership
- [ ] Replication rights and DC backup access restricted
- [ ] DC backups encrypted and access-controlled
- [ ] Scripted double reset procedure tested in a lab
- [ ] Routine `krbtgt` rotation scheduled with replication checks
- [ ] RC4 retired; AES-only encryption types enforced
- [ ] Current Kerberos/PAC hardening updates installed and enforced on all DCs
- [ ] Privileged accounts in Protected Users
- [ ] Kerberos auditing enabled and forwarded from all DCs
- [ ] Forged-ticket alerts (network sensor and 4768/4769 correlation) in production
- [ ] Incident playbook includes double reset and forest recovery decision

## 11. References

- MITRE ATT&CK T1558.001 — Steal or Forge Kerberos Tickets: Golden Ticket
- MITRE CAPEC-652 — Use of Known Kerberos Credentials
- Microsoft Learn — AD Forest Recovery: Resetting the krbtgt password
- Microsoft — New-KrbtgtKeys.ps1 krbtgt reset script (Microsoft GitHub)
- Microsoft Support — KB5008380 Authentication updates (CVE-2021-42287)
- Microsoft Support — KB5020805 Kerberos protocol changes related to CVE-2022-37967
- Microsoft Learn — Protected Users security group
- Microsoft Learn — Securing privileged access and the enterprise access model
