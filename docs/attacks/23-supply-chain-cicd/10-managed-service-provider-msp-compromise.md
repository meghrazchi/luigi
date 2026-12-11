# Managed service provider (MSP) compromise

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [Compromised software update mechanism](../23-supply-chain-cicd/05-compromised-software-update-mechanism.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md)
> **Standards:** MITRE ATT&CK T1199, T1072, T1219, T1078

## 1. Summary

Managed service providers (MSPs and MSSPs) hold standing administrative access to many customers at once, usually through remote monitoring and management (RMM) tools, remote access software and delegated cloud admin rights. Compromising one provider gives an attacker a trusted, pre-approved path into every customer, which is why MSPs are a favored target for ransomware groups and espionage actors. The control that matters most is treating provider access as untrusted-by-default privileged access: least-privilege, time-bound delegated rights (for Microsoft 365, GDAP rather than legacy DAP), MFA enforced on your side, provider tools restricted to approved instances, and your own monitoring of everything the provider does.

## 2. How the attack works

Customers grant providers access so they can patch, monitor and fix systems without asking each time. That access is, by design, broad, persistent and quiet.

In depth:
- **RMM and software-deployment abuse.** An attacker who controls the provider's RMM server or console can push scripts and software to every managed endpoint (MITRE T1072, Software Deployment Tools). In July 2021, attackers exploited Kaseya VSA servers and pushed REvil ransomware through them to MSPs and on to their customers, affecting on the order of 1,500 downstream businesses.
- **Delegated cloud admin.** Cloud resellers and providers were often granted broad, permanent tenant-wide admin roles (Microsoft "delegated admin privileges", DAP). Nation-state actors targeted resellers in 2021 to pivot into customers' Microsoft 365 tenants through these relationships. Microsoft introduced granular delegated admin privileges (GDAP) with scoped roles and expiry in response.
- **Shared credentials and jump hosts.** Provider staff reuse accounts across customers or keep customer passwords in one vault; a single breach exposes all of them. The long-running "Cloud Hopper" espionage campaign attributed to APT10 exploited exactly this.
- **Remote access tools.** Commercial tools (ScreenConnect, TeamViewer, AnyDesk and others) are trusted by endpoint controls; vulnerabilities in self-hosted instances (for example ScreenConnect in 2024) and stolen technician accounts give direct hands-on-keyboard access (T1219).

It matters because the activity looks exactly like normal provider work, uses valid accounts (T1078) over a trusted relationship (T1199), and arrives at many organizations at once.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker compromises MSP staff, RMM or tenant"] --> B["Uses provider's trusted access to customers"]
    B --> C["Delegated cloud admin in customer tenant"]
    B --> D["RMM pushes scripts or software to endpoints"]
    B --> E["Remote access sessions on servers"]
    C --> F["Data theft, persistence, ransomware across customers"]
    D --> F
    E --> F
    P1["Contractual security requirements and assurance"] -.blocks.-> A
    P2["GDAP least-privilege roles with expiry"] -.blocks.-> C
    P3["Customer-side MFA and Conditional Access for provider"] -.blocks.-> B
    P4["Approved RMM instance only, app control"] -.blocks.-> D
    P5["Just-in-time, approved remote sessions"] -.blocks.-> E
    B --> D1["Alert on provider sign-ins outside window"]
    D --> D2["Alert on mass RMM script execution"]
```

## 4. Threat model

- **Preconditions:** the provider has standing privileged access; access is not scoped per task or time; the customer does not log or review provider activity; RMM and remote access tools are trusted and unmonitored; provider security is assumed rather than verified.
- **Assets at risk / impact:** every system the provider manages, including identity infrastructure, backups and security tooling; simultaneous ransomware across endpoints; data exfiltration; loss of recovery capability if backups are provider-managed.
- **Affected environments:** organizations using MSPs, MSSPs, cloud solution providers and IT outsourcers; Microsoft 365 and Azure (partner relationships), Google Workspace resellers, AWS partner-managed accounts, on-premises Active Directory, RMM platforms and remote access software.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Contract clauses: MFA, PAM, logging, incident notification, right to audit | Prevent | P1 |
| Identity | Remove legacy DAP; use GDAP with least roles and expiry | Prevent | P1 |
| Identity | Named, per-technician accounts; no shared admin credentials | Prevent | P1 |
| Identity | Conditional Access requiring MFA for provider and guest admins | Prevent | P1 |
| Access | Just-in-time privileged access with approval for provider tasks | Prevent | P2 |
| Endpoint | Allow only the provider's approved RMM instance; block other remote tools | Prevent | P1 |
| Network | Restrict provider access to dedicated jump hosts and IP ranges | Prevent | P2 |
| Resilience | Backups and recovery not administered solely by the provider; immutable copies | Respond | P1 |
| Monitoring | Customer-owned logging of provider sign-ins, RMM actions and sessions | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every provider with any access: what they manage, which accounts, tools, network paths and cloud relationships they use.
- In the Microsoft 365 admin center, review **Settings → Partner relationships** for partners holding DAP or GDAP and the roles granted; in Azure, review delegated resource management (Azure Lighthouse) assignments.
- Inventory RMM and remote access agents across endpoints (software inventory from EDR or MDM) and map each to an owner; unknown tools are findings.
- Check whether provider accounts are subject to your MFA and Conditional Access policies, and whether their activity reaches your SIEM.
- Review contracts for security requirements, breach notification timelines and exit terms.

### Phase 2 — Implement

1. **Replace DAP with GDAP.** Remove legacy DAP relationships; request GDAP relationships with only the roles needed (for example Helpdesk Administrator rather than Global Administrator) and the shortest practical duration. Review and re-approve on renewal.
2. **Enforce your own MFA and session controls for provider access.** In Entra ID cross-tenant access settings, decide whether to trust partner-tenant MFA; for high-risk roles, require your own MFA and compliant access paths through Conditional Access.
3. **Named accounts only.** Require one account per technician with your MFA, and disable shared accounts; integrate provider admins into your PAM vault with session recording for servers.
4. **Restrict RMM and remote tools.** Allow only the provider's sanctioned agent, tied to your tenant or instance, and block other remote access software with application control.

```powershell
# Read-only: report remote access / RMM agents present on a host
$names = 'ScreenConnect.ClientService','AteraAgent','AgentMon','TeamViewer',
         'AnyDesk','rustdesk','Splashtop*','LTSVC','NinjaRMMAgent'
Get-Process -Name $names -ErrorAction SilentlyContinue |
  Select-Object Name, Path, StartTime
Get-Service | Where-Object { $_.Name -match 'ScreenConnect|Atera|Kaseya|TeamViewer|AnyDesk|Splashtop|LTService|Ninja' } |
  Select-Object Name, Status, StartType
```

5. **Network and time scoping.** Allow provider remote access only from documented IP ranges to dedicated jump hosts, and only during approved change windows or after just-in-time approval.
6. **Protect backups from the provider path.** Keep at least one immutable or offline backup copy that provider credentials cannot delete, with a separate recovery administrator.
7. **Contract and assurance.** Require MFA, PAM, EDR, logging and timely incident notification; request SOC 2 Type II or ISO/IEC 27001 evidence; align with the joint CISA/NCSC MSP guidance.

### Phase 3 — Roll out

- **Pilot:** start with the provider holding the broadest rights; move them to GDAP and named accounts and route their logs to your SIEM.
- **Broad:** repeat for all providers; add application control rules for remote tools in audit mode, then enforce.
- **Enforce:** Conditional Access and JIT required for all provider admin access; quarterly access review per provider.
- **Compatibility risks:** reduced roles break provider runbooks; JIT adds delay to urgent support. **Rollback:** grant a temporary, expiring GDAP role or a break-glass JIT approval rather than restoring standing global admin.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Provider access inventory and contract review | Vendor risk / procurement with security | M |
| DAP removal and GDAP role design | Identity team | M |
| Conditional Access and PAM integration | Identity / IAM | M |
| RMM allowlisting and remote-tool blocking | Endpoint engineering | M |
| Backup isolation | Infrastructure / backup team | M |
| Provider activity detections | SOC / detection engineering | S |

## 7. Verification and testing

- Partner relationships page shows no DAP relationships and only GDAP roles approved in the access register, each with an expiry date.
- Sign in as a test provider account without your MFA; access to admin portals must be blocked by Conditional Access.
- Attempt to install a non-approved remote access tool on a test endpoint; application control must block it and raise an alert.
- Confirm provider credentials cannot delete the immutable backup copy (tabletop or controlled test with the backup vendor).
- Run a joint tabletop exercise with the provider based on an RMM compromise scenario.

## 8. Detection and monitoring

**Log sources:** Entra ID sign-in and audit logs, Microsoft 365 unified audit log, Azure Activity log for Lighthouse delegations, EDR process telemetry, RMM platform audit logs (exported to your SIEM), VPN and jump-host logs.

**Key signals:**
- Provider or cross-tenant admin sign-ins outside agreed hours, from new locations, or to roles not normally used.
- One script or installer executed by the RMM agent on many hosts within minutes.
- New remote access tools installed, or a second RMM instance appearing.
- Provider accounts changing security settings, disabling EDR, or deleting backups.

```kql
SigninLogs
| where HomeTenantId != ResourceTenantId          // signed in from another tenant
| where CrossTenantAccessType in ("serviceProvider", "b2bCollaboration")
| where ResultType == 0
| extend Hour = datetime_part("hour", TimeGenerated)
| where Hour < 7 or Hour > 19                       // adjust to agreed support window
| summarize count(), Apps = make_set(AppDisplayName), IPs = make_set(IPAddress)
    by UserPrincipalName, HomeTenantId
```

**Expected false positives:** legitimate out-of-hours incident support, provider staff in other time zones, and scheduled maintenance; reduce by correlating with change tickets.

## 9. Incident response playbook

1. **Triage:** when a provider reports a breach, or provider-originated activity looks wrong, identify which access paths (tenant roles, RMM, remote tools, VPN) the provider holds.
2. **Contain:** suspend GDAP relationships and provider accounts, disable or isolate the provider's RMM agent and remote tools, and block provider IP ranges, accepting temporary loss of managed services.
3. **Scope:** review provider activity in audit logs, RMM job history and EDR for scripts deployed, accounts created and settings changed across the compromise window.
4. **Eradicate:** remove persistence (new accounts, app registrations, scheduled tasks, unapproved agents) and rotate credentials the provider knew, including service accounts and break-glass accounts.
5. **Recover:** restore from immutable backups if needed; re-onboard the provider only after evidence of remediation, with reduced rights.
6. **Lessons learned:** update contracts, the access register and detections; feed findings into vendor risk scoring.

## 10. Implementation checklist

- [ ] Register of every provider, its access paths and owners
- [ ] Legacy DAP removed; GDAP roles least-privilege with expiry
- [ ] Azure Lighthouse and other delegated access reviewed
- [ ] Named per-technician accounts; no shared provider credentials
- [ ] Conditional Access enforces your MFA for provider admins
- [ ] Just-in-time approval for provider privileged tasks
- [ ] Only approved RMM instance allowed; other remote tools blocked
- [ ] Provider access limited to jump hosts and known IP ranges
- [ ] Immutable backup copy outside provider control
- [ ] Provider sign-ins and RMM actions logged to your SIEM with alerts
- [ ] Contract includes security requirements and breach notification
- [ ] Joint incident response tabletop completed

## 11. References

- CISA, NCSC-UK and partners joint advisory — Protecting Against Cyber Threats to Managed Service Providers and their Customers (AA22-131A)
- Microsoft Learn — Granular delegated admin privileges (GDAP) introduction
- Microsoft Learn — Cross-tenant access settings in Microsoft Entra External ID
- Microsoft Learn — Azure Lighthouse security best practices
- NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management Practices
- NIST SP 800-53 Rev. 5 — SA-9 External System Services and SR family
- MITRE ATT&CK T1199 Trusted Relationship, T1072 Software Deployment Tools, T1219 Remote Access Tools
