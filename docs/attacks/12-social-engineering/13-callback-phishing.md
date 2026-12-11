# Callback phishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Vishing](../12-social-engineering/04-vishing.md), [Remote access trojan (RAT)](../11-malware-endpoint/14-remote-access-trojan-rat.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** MITRE ATT&CK T1566.004 / T1219 / T1204 / CAPEC-98

## 1. Summary

Callback phishing (also called telephone-oriented attack delivery, TOAD, or hybrid vishing) sends a message with no malicious link or attachment — typically a fake invoice or subscription renewal — and a phone number to "cancel" or "dispute" the charge. When the victim calls, a live operator talks them into installing remote access software or visiting a site that delivers malware, then steals data or stages ransomware. Because the email carries no payload, filters often pass it. The control that matters most is application control that blocks unapproved remote monitoring and management (RMM) and remote support tools, backed by a clear rule that staff never install software at the request of an inbound or outbound "support" call.

## 2. How the attack works

The first-stage message is deliberately benign to scanners: plain text or a PDF invoice for an expensive subscription (antivirus, streaming, retailer protection plans, PayPal or Geek Squad-style receipts) with a phone number. The urgency comes from the money, not from a link.

In depth:
- **BazarCall pattern.** Campaigns from 2021 onward (BazarCall/BazaCall) had call-center operators direct victims to a fake site that downloaded a malicious document or loader, leading to Cobalt Strike and Conti-family ransomware.
- **Data-extortion pattern.** The Luna Moth / Silent Ransom group used fake subscription invoices and then had victims install legitimate remote support tools (AnyDesk, Zoho Assist, ScreenConnect and similar). The operator exfiltrated files directly and extorted the company without deploying encryptors.
- **Teams and helpdesk variant.** Since 2024, groups such as Storm-1811 have flooded a user's mailbox with spam, then contacted them over external Microsoft Teams chat or phone posing as IT support, persuading them to open Quick Assist and grant control.
- **Why it works.** The victim initiates the call, so they trust the conversation more; legitimate signed RMM tools rarely trigger antivirus; and the phone leg is invisible to email security.

Real-world impact ranges from single-workstation data theft to domain-wide ransomware within hours of the call.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fake invoice email with phone number"] --> B["Victim calls fake support line"]
    B --> C["Operator directs to download or remote tool"]
    C --> D["RMM or Quick Assist session granted"]
    D --> E["Data exfiltration or loader installed"]
    E --> F["Extortion or ransomware"]
    M["Mail rules: external invoice plus phone number banner"] -.blocks.-> A
    P["Policy: never install software for a support caller"] -.blocks.-> B
    W["Web filter blocks newly registered and RMM download domains"] -.blocks.-> C
    AC["Application control blocks unapproved RMM tools"] -.blocks.-> D
    T["Teams external access restricted"] -.blocks.-> C
    D --> D1["Detect: new RMM process on endpoint"]
    E --> D2["Detect: bulk upload to unusual destination"]
```

## 4. Threat model

- **Preconditions:** users receive external email (corporate or personal mail on corporate devices); users can install or run portable software; remote support tools are reachable on the internet; Teams external chat is open; staff are unsure how real IT support contacts them.
- **Assets at risk / impact:** files on the endpoint and mapped shares, browser-stored credentials and sessions, network foothold for ransomware, extortion of sensitive data.
- **Affected environments:** Windows and macOS endpoints, especially where users have local admin rights; organizations without application control; Microsoft 365 tenants with open Teams federation.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Application control (WDAC/App Control for Business, AppLocker, macOS management) allowing only the sanctioned remote support tool | Prevent | P1 |
| Endpoint | Remove local admin rights from standard users | Prevent | P1 |
| Endpoint | Remove or block Quick Assist where not used | Prevent | P2 |
| Network | Web/DNS filtering blocks download and relay domains of unapproved RMM tools and newly registered domains | Prevent | P2 |
| Email | Banner or quarantine for external invoices/renewals containing phone numbers and no prior relationship | Prevent | P2 |
| Collaboration | Restrict Teams external access; block consumer accounts | Prevent | P2 |
| People | Publish how IT really contacts users; training on invoice callback lures | Prevent | P2 |
| Monitoring | EDR alerts on first execution of RMM tools and remote sessions | Detect | P1 |
| Monitoring | DLP and egress monitoring for bulk uploads | Detect | P2 |
| Response | Isolate host, kill sessions, credential reset playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory remote access tools seen in EDR/software inventory over 90 days (AnyDesk, TeamViewer, ScreenConnect, Splashtop, Atera, Zoho Assist, Quick Assist and others); decide the one sanctioned tool.
- Measure how many users have local administrator rights.
- Review mail logs and user reports for invoice-style messages with phone numbers and no links.
- Check Teams external access and whether help desk contacts users through Teams chat.

### Phase 2 — Implement

1. **Allow only the sanctioned remote support tool.** Use App Control for Business (WDAC) or AppLocker publisher rules to deny other remote access tools, or Defender for Endpoint custom indicators (certificate or file hash, action Block). Maintain the deny list from the CISA RMM guidance and your own inventory.
2. **Remove Quick Assist where it is not the sanctioned tool.**

```powershell
# Remove Quick Assist (Store app) for all users on managed Windows devices
Get-AppxPackage -Name "MicrosoftCorporationII.QuickAssist" -AllUsers |
  Remove-AppxPackage -AllUsers
# Prevent re-provisioning for new profiles
Get-AppxProvisionedPackage -Online |
  Where-Object DisplayName -eq "MicrosoftCorporationII.QuickAssist" |
  Remove-AppxProvisionedPackage -Online
```

3. **Remove local admin rights** and use an elevation tool or Intune Endpoint Privilege Management for approved installs.
4. **Filter the delivery channel.** Add a transport rule that warns on external invoice or renewal language combined with a toll-free number pattern.

```powershell
New-TransportRule -Name "Warn - external invoice with phone number" `
  -FromScope NotInOrganization `
  -SubjectOrBodyContainsWords "invoice","renewal","subscription","auto-debit","order confirmation" `
  -SubjectOrBodyMatchesPatterns '\(?(800|833|844|855|866|877|888)\)?[\s.\-]?\d{3}[\s.\-]?\d{4}' `
  -ApplyHtmlDisclaimerLocation Prepend `
  -ApplyHtmlDisclaimerText "<p><b>Caution:</b> do not call numbers in unexpected invoices. Report this message.</p>" `
  -ApplyHtmlDisclaimerFallbackAction Wrap
```

5. **Restrict Teams external access** to partner domains and block consumer accounts (`Set-CsTenantFederationConfiguration -AllowTeamsConsumer $false`), so fake "IT support" cannot chat users directly.
6. **Web and DNS filtering.** Block the remote-access-tool category and newly registered domains at the secure web gateway, with an exception for the sanctioned tool's domains.
7. **Publish the support contract.** Tell users exactly how IT contacts them (ticket number, internal tool, never via personal phone or unsolicited Teams chat) and that IT will never ask them to install remote software during an unsolicited contact.

### Phase 3 — Roll out

- **Pilot:** run application control in audit mode on IT and a business unit for two weeks; review audit events (AppLocker event 8003/8006 for audit-mode would-block events) for legitimate tools.
- **Broad:** move to enforcement by department; remove local admin in waves with an elevation request path.
- **Enforce:** block mode everywhere; quarterly review of the sanctioned tool list.
- **Compatibility risks:** vendors that support equipment through their own remote tools, and field teams supporting customers. **Rollback:** switch the policy to audit mode; grant narrow, time-boxed exceptions per vendor.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RMM inventory and sanctioned-tool decision | IT operations | S |
| Application control policies | Endpoint engineering | L |
| Local admin removal and elevation process | Endpoint engineering / service desk | M |
| Mail transport rule and web filtering | Messaging / network security | S |
| Teams external access | Collaboration team | S |
| User communication and training | Security awareness | S |

## 7. Verification and testing

- **Application control:** on a test device in enforcement mode, attempt to launch an unapproved remote support tool installer; expect a block and an AppLocker 8004 (or Code Integrity) event.
- **Quick Assist:** run `Get-AppxPackage -Name "MicrosoftCorporationII.QuickAssist" -AllUsers` on sampled devices; expect no result.
- **Transport rule:** send a benign external test message with invoice wording and a toll-free number; confirm the banner.
- **Teams:** from a test consumer Teams account, attempt to chat an employee; confirm it fails.
- **Exercise:** with approval, run an authorized, in-scope callback simulation in which testers call staff posing as support; confirm staff refuse to install software and report the call.

## 8. Detection and monitoring

**Log sources:** EDR process and network telemetry, AppLocker/WDAC event logs, proxy/DNS logs, email security logs, Teams audit events, DLP.

**Key signals:**
- First-ever execution of a remote access tool on a host, especially launched from a browser download folder.
- `quickassist.exe` or an RMM process running shortly after an inbound call ticket or external Teams chat.
- Large outbound transfers following a remote session.

```kql
let rmm = dynamic(["anydesk.exe","teamviewer.exe","screenconnect.clientservice.exe",
    "quickassist.exe","zohoassist.exe","splashtop.exe","ateraagent.exe"]);
let sanctioned = dynamic(["<sanctioned_tool.exe>"]);  // placeholder
DeviceProcessEvents
| where Timestamp > ago(1d)
| where tolower(FileName) in (rmm) and not(tolower(FileName) in (sanctioned))
| summarize FirstSeen = min(Timestamp), Hosts = dcount(DeviceName),
            Cmd = any(ProcessCommandLine), Parent = any(InitiatingProcessFileName)
            by FileName, AccountName
| order by FirstSeen desc
```

**Expected false positives:** IT staff using approved tools on their own devices, vendor support sessions arranged through a ticket, and executable names reused by unrelated software.

## 9. Incident response playbook

1. **Triage:** interview the user (what number, what they were told, what they installed or approved); identify the tool and session start time from EDR.
2. **Contain:** isolate the host via EDR; terminate the remote session and uninstall the tool; block the tool's relay domains and the phone number/lure sender.
3. **Scope:** review file access and outbound transfers during the session; look for persistence, new local accounts, scheduled tasks and additional tools; search for other users who received the same invoice.
4. **Eradicate:** reimage if a loader or unknown binary ran; reset the user's passwords and revoke sessions, including browser-saved credentials.
5. **Recover:** restore the device; if data was taken, engage legal for extortion handling and notification obligations.
6. **Lessons learned:** add the tool to the deny list if missing, add the lure template to filters, and brief the department.

## 10. Implementation checklist

- [ ] One sanctioned remote support tool; all others blocked by application control
- [ ] Quick Assist removed or blocked where unused
- [ ] Standard users have no local admin rights
- [ ] Web/DNS filtering blocks unapproved remote access tool domains
- [ ] Transport rule warns on external invoices with phone numbers
- [ ] Teams external access limited and consumer chat blocked
- [ ] Users told how IT genuinely contacts them
- [ ] EDR alert on first execution of RMM tools
- [ ] Authorized callback simulation run at least annually
- [ ] Playbook covers isolation, session termination and data-theft scoping

## 11. References

- CISA, NSA and MS-ISAC — Protecting Against Malicious Use of Remote Monitoring and Management Software (AA23-025A)
- CISA — Guide to Securing Remote Access Software
- Microsoft Threat Intelligence — Storm-1811 abusing Quick Assist in social engineering attacks
- Microsoft Learn — Application Control for Windows (App Control for Business) and AppLocker
- MITRE ATT&CK T1566.004 Spearphishing Voice
- MITRE ATT&CK T1219 Remote Access Tools (formerly Remote Access Software)
