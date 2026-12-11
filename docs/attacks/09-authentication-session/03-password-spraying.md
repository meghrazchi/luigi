# Password spraying

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Password brute force](../09-authentication-session/02-password-brute-force.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** CWE-521 / CWE-307 / MITRE ATT&CK T1110.003 / CAPEC-565 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Password spraying tries a few common passwords across many accounts so that no single account crosses its lockout threshold. It is a staple initial-access technique against Microsoft 365, ADFS, VPN and OWA. The most important controls are MFA for every user with legacy authentication blocked, combined with banned-password enforcement so predictable passwords never exist.

## 2. How the attack works

A few common passwords are tried across many accounts to stay under per-account lockout thresholds. Instead of many guesses on one account, the attacker tries one common password (for example, the season and year) against every account, then waits and repeats — defeating lockout while still catching weak accounts.

Attackers usually first gather valid usernames (from public sources or an enumeration oracle), then target endpoints that accept password-only authentication: legacy protocols such as IMAP/POP/SMTP AUTH and Exchange ActiveSync, OWA, VPN portals and ADFS. Attempts are slow and often distributed, so the signal is "one source, many accounts, few attempts each" rather than a single account under attack.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Collect valid usernames"] --> A2["Choose a few predictable passwords"]
    A2 --> A3["One attempt per account across all accounts"]
    A3 --> A4["Wait to reset lockout window and repeat"]
    A4 --> A5["Weak account authenticates"]
    A5 --> A6["Mailbox, VPN or tenant access"]
    C1["Uniform responses limit username harvesting"] -.blocks.-> A1
    C2["Banned-password list in Enforced mode"] -.blocks.-> A2
    C3["Block legacy authentication"] -.blocks.-> A3
    C4["Smart Lockout and Extranet Smart Lockout"] -.blocks.-> A4
    C5["MFA for all users"] -.blocks.-> A6
    D1["Detect: many accounts per source, few attempts each"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** A list of valid usernames; at least one account with a predictable password; an endpoint that accepts password-only authentication.
- **Assets at risk / impact:** Mailboxes (BEC follow-on), VPN and internal network access, cloud tenant data, foothold for further AD attacks.
- **Affected environments:** Microsoft Entra ID / Microsoft 365, on-prem AD via ADFS, OWA, VPN portals, Okta and other IdPs, any SaaS with password login.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | MFA required for all users | Prevent | P1 |
| Identity | Block legacy authentication via Conditional Access | Prevent | P1 |
| Identity | Entra Password Protection custom banned list, Enforced, with on-prem DC agent | Prevent | P1 |
| Identity | Smart Lockout (Entra) and ADFS Extranet Smart Lockout | Prevent | P2 |
| Network | Remove or restrict exposed password-only endpoints | Prevent | P2 |
| Monitoring | Centralized DC and IdP logs with spray correlation rule | Detect | P1 |
| Identity | Identity Protection "Password spray" risk detection | Detect | P2 |
| Process | Reset sprayed-and-compromised accounts, revoke sessions | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Run Conditional Access in report-only for a legacy-auth block and review sign-in logs filtered by client app to find remaining legacy-auth users.
- List Internet-exposed password endpoints (OWA, ADFS, VPN portals) and whether each enforces MFA.
- Check Password Protection mode (Audit vs Enforced) and whether DC agents are deployed.
- Confirm DC Security logs reach the SIEM.

### Phase 2 — Implement

1. **Password Protection.** Enable Entra ID Password Protection with a custom banned-password list (org name, seasons, sports teams, local terms) in Enforced mode, and deploy the on-prem DC agent and proxy so AD password changes are checked too. Smart Lockout is on by default; tune threshold and duration if needed.
2. **Block legacy authentication.** Create a Conditional Access policy targeting All users, client apps "Exchange ActiveSync clients" and "Other clients", grant "Block access". Legacy protocols cannot do MFA and are a favourite spray target.

```powershell
# Microsoft Graph PowerShell sketch: legacy-auth block policy
$policy = @{
  displayName = "Block legacy authentication"
  state       = "enabledForReportingButNotEnforced"   # switch to "enabled" after review
  conditions  = @{
    users          = @{ includeUsers = @("All"); excludeUsers = @("<break-glass-id>") }
    applications   = @{ includeApplications = @("All") }
    clientAppTypes = @("exchangeActiveSync", "other")
  }
  grantControls = @{ operator = "OR"; builtInControls = @("block") }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $policy
```

3. **Centralize logs.** Forward DC Security logs via Windows Event Forwarding or an agent into the SIEM and build a correlation rule for "one source, many accounts, few attempts each".
4. **MFA everywhere.** Require MFA for all users; disable or monitor exposed password-only endpoints (OWA, legacy VPN portals, ADFS without extranet lockout).
5. **ADFS.** Enable Extranet Smart Lockout.

```powershell
Set-AdfsProperties -EnableExtranetLockout $true -ExtranetLockoutThreshold 15 `
  -ExtranetObservationWindow (New-TimeSpan -Minutes 30) -ExtranetLockoutMode AdfsSmartLockoutEnforce
```

6. **Per-tenant Exchange Online hygiene.** Disable SMTP AUTH at the organization level where unused (`Set-TransportConfig -SmtpClientAuthenticationDisabled $true`).

### Phase 3 — Roll out

- **Pilot:** Legacy-auth block and Password Protection in report-only/Audit for 2–4 weeks; review hits.
- **Broad:** Migrate remaining legacy clients (old Outlook, multifunction printers using SMTP AUTH) to modern auth or scoped exceptions.
- **Enforce:** Switch policies to On / Enforced; keep break-glass accounts excluded and monitored.
- **Compatibility risks:** Scanners and line-of-business apps relying on basic auth; on-prem password changes rejected after Enforced mode (communicate to help desk).
- **Rollback:** Set the CA policy back to report-only; Password Protection to Audit.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Legacy-auth block | Identity team | M |
| Password Protection and DC agents | Identity / AD team | M |
| ADFS Extranet Smart Lockout | AD FS administrators | S |
| Log forwarding and spray rule | SOC / detection engineering | M |
| MFA enrollment campaign | Identity team + IT comms | L |

## 7. Verification and testing

- Confirm the legacy-auth block policy is On (not Report-only) in Conditional Access.
- Confirm Password Protection mode is Enforced and DC agents report healthy (`Get-AzureADPasswordProtectionDCAgent`).
- Run the detection query against a historical window to confirm it returns data and fields parse correctly.
- `Get-AdfsProperties | Select ExtranetLockoutEnabled, ExtranetLockoutMode` shows enforcement.
- Attempt to set a banned password on a test account — it must be rejected.

## 8. Detection and monitoring

**Log sources:** Entra ID sign-in logs, DC Security logs, ADFS logs, VPN logs, Identity Protection.

**Key signals:** Windows event 4625 (Status 0xC000006A, bad password) or 4771 (failure code 0x18) spread across many accounts from one source; Entra ID sign-in error codes 50126 (invalid credentials) and 50053 (locked/smart lockout) across many users; Identity Protection's "Password spray" detection.

```kusto
SigninLogs
| where TimeGenerated > ago(1h) and ResultType in ("50126", "50053")
| summarize Users = dcount(UserPrincipalName), Attempts = count()
    by IPAddress, bin(TimeGenerated, 10m)
| where Users > 20 and Attempts / Users < 3
```

**Expected false positives:** shared egress NAT with a misconfigured app, password expiry days with many typos from one office, authorized security assessments (allowlist with change tickets).

## 9. Incident response playbook

1. **Triage:** Identify source IPs, targeted users, and any successful sign-in (ResultType 0) from those sources.
2. **Contain:** Block source IPs via Conditional Access named locations or firewall; for successes, disable sign-in and revoke sessions (`Revoke-MgUserSignInSession`).
3. **Eradicate:** Reset passwords of compromised accounts; review mailbox rules, OAuth consents and MFA registrations added after compromise.
4. **Recover:** Re-enable accounts with MFA enrolled; check for follow-on BEC or internal phishing.
5. **Lessons learned:** Add terms seen in sprayed passwords to the banned list; close remaining legacy-auth gaps.

## 10. Implementation checklist

- [ ] Inventory of password-only and legacy-auth endpoints
- [ ] Conditional Access legacy-auth block enabled (not report-only)
- [ ] Password Protection custom banned list in Enforced mode
- [ ] On-prem DC agent and proxy deployed
- [ ] ADFS Extranet Smart Lockout enforced
- [ ] SMTP AUTH disabled where unused
- [ ] MFA required for all users, break-glass monitored
- [ ] DC Security logs centralized in SIEM
- [ ] Spray correlation rule deployed and tested
- [ ] Identity Protection risk detections routed to SOC
- [ ] Runbook for compromised-account response

## 11. References

- Microsoft Learn: Eliminate bad passwords using Microsoft Entra Password Protection
- Microsoft Learn: Block legacy authentication with Conditional Access
- Microsoft Learn: AD FS Extranet Lockout and Extranet Smart Lockout
- Microsoft password spray investigation playbook
- NIST SP 800-63B Digital Identity Guidelines
- OWASP Authentication Cheat Sheet
- MITRE ATT&CK T1110.003 Password Spraying
