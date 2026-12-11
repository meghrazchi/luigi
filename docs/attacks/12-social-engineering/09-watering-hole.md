# Watering hole

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Stored XSS](../08-web-application/04-stored-xss.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Fileless malware](../11-malware-endpoint/08-fileless-malware.md), [Trojan](../11-malware-endpoint/02-trojan.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md)
> **Standards:** MITRE ATT&CK T1189 (Drive-by Compromise), T1584.004 (Compromise Infrastructure: Server), T1203 (Exploitation for Client Execution)

## 1. Summary
In a watering-hole attack, the attacker compromises a website the target group frequents — an industry association, supplier portal, or niche forum — so visitors are infected during normal browsing. It is effective against hard targets that resist direct phishing. The control that matters most is **rapidly patched, hardened browsers with exploit protection and isolation for risky sites**, so a compromised trusted site cannot turn a visit into code execution.

## 2. How the attack works
The attacker compromises a website the target group frequents to infect its visitors.

Instead of attacking the target directly, they plant an exploit or malicious script on a trusted industry site so victims are compromised during normal browsing — effective against hard targets. Scripts often fingerprint visitors (IP range, browser) and serve the exploit or fake update prompt only to the intended organization, staying invisible to everyone else. Payloads range from browser exploits to "update your browser" social-engineering downloads.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Profile sites the target group visits"] --> A2["Compromise trusted third-party site"]
    A2 --> A3["Inject script that fingerprints visitors"]
    A3 --> A4["Serve exploit or fake update to target range"]
    A4 --> A5["Code execution on employee endpoint"]
    C1["ISAC intel: IOCs into proxy and DNS blocks"] -.blocks.-> A3
    C2["Remote browser isolation for risky categories"] -.blocks.-> A4
    C3["Auto-update with relaunch deadlines, Enhanced Safe Browsing"] -.blocks.-> A4
    C4["Exploit Protection, ASR script-launch rule, standard users"] -.blocks.-> A5
    D1["Detect: browser spawns cmd or powershell"] -.detects.-> A5
    D2["Detect: team hosts reach same new domain after common site"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** out-of-date browsers or legacy plugins; users with local admin; no isolation for uncategorized sites; no sector threat intel.
- **Assets at risk / impact:** endpoints of a specific community (sector, team), with follow-on espionage or ransomware.
- **Affected environments:** Chrome, Edge, Firefox, Safari on Windows/macOS; any organization sharing a common web resource.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Browser | Auto-update with `RelaunchNotification` / `RelaunchNotificationPeriod`; remove legacy plugins/runtimes | Prevent | P1 |
| Browser | Edge Enhanced security mode / Chrome Enhanced Safe Browsing via policy | Prevent | P2 |
| Network | Remote browser isolation for uncategorized/high-risk sites | Prevent | P2 |
| OS | Exploit Protection defaults (DEP, CFG, ASLR); ASR `d3e037e1-...` | Prevent | P1 |
| Identity | Browse as standard user | Prevent | P1 |
| Intel | Sector ISAC IOCs into proxy and DNS block lists | Prevent/Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Report browser versions across the fleet (Chrome Browser Cloud Management, Intune, EDR inventory); find unmanaged browsers.
- Inventory legacy plugins and runtimes (Java browser plugin, old PDF plugins).
- Check proxy categories routed to isolation and whether ISAC feeds are ingested.

### Phase 2 — Implement
1. **Browser updates.** Enforce auto-update and relaunch deadlines (Chrome `RelaunchNotification` / `RelaunchNotificationPeriod`, Edge update policies), and remove legacy plugins and runtimes.
```json
{
  "RelaunchNotification": 2,
  "RelaunchNotificationPeriod": 86400000,
  "SafeBrowsingProtectionLevel": 2,
  "DownloadRestrictions": 1
}
```
   (Chrome managed policy: `2` forces relaunch after the period in ms; `SafeBrowsingProtectionLevel` `2` = Enhanced protection; `DownloadRestrictions` `1` blocks dangerous downloads.)
2. **Isolation and hardening.** Use remote browser isolation for uncategorized or high-risk sites, and turn on Edge "Enhanced security mode" (`EnhanceSecurityMode` policy) or Chrome Enhanced Safe Browsing via policy.
3. **Exploit protection.** Enable Windows Exploit Protection system defaults (DEP, CFG, ASLR) and the ASR rule "Block JavaScript or VBScript from launching downloaded executable content" (`d3e037e1-3eb8-44c8-a917-57927947596d`).
```powershell
Set-ProcessMitigation -System -Enable DEP, CFG, ForceRelocateImages, BottomUp, SEHOP
Add-MpPreference -AttackSurfaceReductionRules_Ids d3e037e1-3eb8-44c8-a917-57927947596d `
  -AttackSurfaceReductionRules_Actions Enabled
```
4. **Intel and privilege.** Subscribe to your sector ISAC and feed its watering-hole IOCs into proxy and DNS block lists. Run browsers as standard users.

### Phase 3 — Roll out
- **Pilot:** relaunch deadlines and Enhanced Safe Browsing for IT; isolation for "uncategorized" only.
- **Broad:** all managed browsers; block unmanaged browser installs via allowlisting.
- **Enforce:** relaunch period ≤ 24–72 h. Rollback: policies are per-key in Chrome/Edge management. Risk: user disruption from forced relaunches; Enhanced security mode can break some JIT-heavy sites — add exceptions.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Browser update and security policies | Endpoint engineering | S |
| Remote browser isolation | Network security | M |
| Exploit Protection and ASR | Endpoint engineering | S |
| ISAC feed integration | Threat intelligence | S |
| Local admin removal | IT operations | M |

## 7. Verification and testing
- Use a browser-management report (Chrome Browser Cloud Management, Intune) to confirm the fleet is on current versions.
- `Get-ProcessMitigation -System` confirms exploit-protection defaults.
- `chrome://policy` / `edge://policy` show the intended values on sample machines.
- Browse to an uncategorized test site you control: it must open in isolation.
- Confirm ASR rule action via `Get-MpPreference`.

## 8. Detection and monitoring
**Log sources:** Sysmon EID 1 / 4688, EDR exploit-prevention alerts, proxy and DNS logs, Defender ASR events.
```yaml
title: Browser spawns command interpreter or script host
logsource: { product: windows, category: process_creation }
detection:
  parent: { ParentImage|endswith: ['\chrome.exe', '\msedge.exe', '\firefox.exe'] }
  child:  { Image|endswith: ['\cmd.exe', '\powershell.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe'] }
  condition: parent and child
falsepositives: [ 'Native messaging hosts launched by approved extensions' ]
level: high
```
**Key signals:** a browser process spawning `cmd`, `powershell`, or script hosts; EDR exploit-prevention alerts; several hosts in the same team reaching a newly seen domain shortly after visiting a common site; ISAC IOC hits.
**False positives:** approved extensions with native messaging hosts, developer tooling.

## 9. Incident response playbook
1. **Triage:** identify the compromised site, the injected resource, and which users visited in the exposure window (proxy logs).
2. **Contain:** block the site and payload domains; isolate hosts with execution evidence.
3. **Eradicate:** reimage affected endpoints; patch the exploited browser version if a zero/n-day.
4. **Recover:** reset credentials of affected users; notify the site owner and ISAC.
5. **Lessons learned:** share IOCs with the sector; tighten isolation categories and update SLAs.

## 10. Implementation checklist
- [ ] Browser auto-update with relaunch deadlines enforced
- [ ] Legacy plugins and runtimes removed
- [ ] Enhanced Safe Browsing / Enhanced security mode enabled
- [ ] Remote browser isolation for uncategorized/high-risk sites
- [ ] Exploit Protection system defaults verified
- [ ] ASR `d3e037e1-...` in block mode
- [ ] Users browse as standard users
- [ ] ISAC IOCs feeding proxy and DNS blocks
- [ ] Browser-child-process detection live

## 11. References
- Chrome Enterprise policy list (RelaunchNotification, SafeBrowsingProtectionLevel, DownloadRestrictions)
- Microsoft Edge: Browse more safely with Edge (Enhanced security mode) policy documentation
- Microsoft: Exploit protection reference; Attack surface reduction rules reference
- NIST SP 800-83 Rev. 1, Guide to Malware Incident Prevention and Handling for Desktops and Laptops
- CIS Google Chrome and Microsoft Edge Benchmarks
