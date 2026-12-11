# Phishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Email spoofing](../17-other/06-email-spoofing.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Macro / document malware](../11-malware-endpoint/12-macro-document-malware.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md)
> **Standards:** MITRE ATT&CK T1566 (Phishing), T1598 (Phishing for Information), T1557 (Adversary-in-the-Middle) · CAPEC-98 (Phishing)

## 1. Summary
Phishing is mass deceptive email that lures users to fake login pages or malicious attachments to harvest credentials or deploy malware. Modern real-time proxy kits capture not only passwords but also MFA codes and session cookies as they are entered. The control that matters most is **phishing-resistant MFA (FIDO2/passkeys) with device-bound sessions**, because it makes stolen credentials useless; email authentication, filtering, and easy reporting reduce volume and speed response.

## 2. How the attack works
Mass deceptive emails lure users to fake login pages or malicious attachments to harvest credentials or deploy malware.

Messages impersonate trusted brands and create urgency ("your account is locked"). Lookalike domains and real-time adversary-in-the-middle proxy kits relay the genuine login page, capturing credentials and even MFA codes or session tokens as they are entered. Attachments deliver macro documents or loaders. After account takeover, attackers often create inbox rules to hide replies and launch internal phishing.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Spoofed or lookalike sender email"] --> A2["User clicks link or opens attachment"]
    A2 --> A3["AiTM proxy captures password and MFA"]
    A3 --> A4["Attacker replays session token"]
    A4 --> A5["Mailbox rules, internal phishing, data theft"]
    C1["SPF -all, DKIM 2048, DMARC p=reject, NRD blocking"] -.blocks.-> A1
    C2["Safe Links time-of-click, external banners"] -.blocks.-> A2
    C3["FIDO2/passkeys phishing-resistant MFA"] -.blocks.-> A3
    C4["Token protection and compliant device CA"] -.blocks.-> A4
    C5["Report button and automated triage"] -.responds.-> A2
    D1["Detect: risky sign-in, anomalous token"] -.detects.-> A4
    D2["Detect: New-InboxRule after sign-in"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** users reachable by email; password or OTP-based MFA; weak DMARC on own domains; no time-of-click URL checks.
- **Assets at risk / impact:** credentials, mailboxes, SaaS data, endpoints; foothold for BEC and ransomware.
- **Affected environments:** Microsoft 365, Google Workspace, any IdP-fronted SaaS; Windows/macOS endpoints.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Phishing-resistant MFA (FIDO2/passkeys, WHfB, CBA) via CA authentication strength | Prevent | P1 |
| Identity | Token protection / compliant-device requirement | Prevent | P1 |
| Email auth | SPF `-all`, DKIM 2048-bit, DMARC to `p=reject` | Prevent | P1 |
| Email filtering | Safe Links / time-of-click, external banners, NRD blocking | Prevent | P1 |
| People | Report button to automated triage; simulations with coaching | Detect/Respond | P2 |
| Monitoring | Risky sign-ins, inbox-rule creation, URL click alerts | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Check DMARC policy and alignment for every owned domain (including parked domains that send no mail).
- Report MFA methods in use; find users without phishing-resistant methods.
- Confirm time-of-click URL protection and external tagging status.
- Measure current report rate and median time-to-triage.

### Phase 2 — Implement
1. **Email authentication.** Publish SPF ending `-all`, sign with 2048-bit DKIM, and move DMARC from `p=none` through `quarantine` to `p=reject` while monitoring `rua` aggregate reports.
```text
example.com.        TXT "v=spf1 include:_spf.mailprovider.com -all"
_dmarc.example.com. TXT "v=DMARC1; p=reject; rua=mailto:dmarc-rua@example.com; adkim=s; aspf=s"
; parked / non-sending domain
parked.example.     TXT "v=spf1 -all"
_dmarc.parked.example. TXT "v=DMARC1; p=reject;"
```
2. **Phishing-resistant MFA.** Enforce FIDO2/passkeys, Windows Hello for Business, or certificate-based auth with Conditional Access authentication strength. Add token protection / compliant-device requirements to blunt AiTM proxy kits.
3. **Filtering.** Turn on URL rewriting and time-of-click checks (Safe Links or equivalent), external-sender banners, and blocking of newly registered domains.
```powershell
Set-ExternalInOutlook -Enabled $true
New-SafeLinksPolicy -Name "Org Safe Links" -EnableSafeLinksForEmail $true -ScanUrls $true `
  -DeliverMessageAfterScan $true -EnableForInternalSenders $true -AllowClickThrough $false
New-SafeLinksRule -Name "Org Safe Links" -SafeLinksPolicy "Org Safe Links" -RecipientDomainIs example.com
```
4. **Reporting and training.** Deploy a one-click report button (e.g., Microsoft Report Message add-in) routed to an automated triage queue, and run regular phishing simulations with coaching instead of punishment.

### Phase 3 — Roll out
- **Pilot:** DMARC `p=quarantine; pct=10` once aggregate reports show all legitimate senders aligned; CA authentication strength in report-only.
- **Broad:** raise `pct` to 100, then `p=reject`; passkey enrollment campaign.
- **Enforce:** CA enforced; remove SMS/voice methods. Rollback: DMARC TXT change propagates within TTL; CA back to report-only. Risk: forgotten third-party senders (marketing, ticketing) failing DMARC.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| SPF/DKIM/DMARC rollout | Messaging / DNS team | M |
| Phishing-resistant MFA and token protection | Identity team | L |
| Safe Links, banners, NRD blocking | Messaging team | S |
| Report button and triage automation | SOC | M |
| Simulation programme | Security awareness | M |

## 7. Verification and testing
- `dig +short TXT _dmarc.example.com` and `dig +short TXT example.com` show the intended records.
- DMARC aggregate reports show aligned passes for all legitimate senders.
- Use the Conditional Access "What If" tool to confirm the MFA strength requirement.
- Send a test message from an external mailbox: it must carry the external tag; a link to a known test-malicious URL must be blocked at click.
- Run an authorized phishing simulation and track click, report, and credential-submission rates.

## 8. Detection and monitoring
**Log sources:** IdP sign-in and risk logs, unified audit log, mail-gateway click logs, user-report mailbox.
```kql
let risky = SigninLogs
| where RiskLevelDuringSignIn in ("medium","high") or RiskEventTypes_V2 has "anomalousToken"
| project UserPrincipalName, SigninTime=TimeGenerated, IPAddress;
OfficeActivity
| where Operation in ("New-InboxRule","Set-InboxRule")
| join kind=inner risky on $left.UserId == $right.UserPrincipalName
| where TimeGenerated between (SigninTime .. SigninTime + 2h)
| project TimeGenerated, UserId, Operation, Parameters, IPAddress
```
**Key signals:** Entra ID / IdP risky sign-ins (AiTM / anomalous token, impossible travel), new inbox rules (`New-InboxRule`) after a sign-in, mail-gateway URL click detections, spikes in user reports.
**False positives:** travel and VPN egress changes, users creating legitimate rules; correlate with risk level.

## 9. Incident response playbook
1. **Triage:** analyse the reported message (headers, URLs, attachments); find all recipients and who clicked or submitted credentials.
2. **Contain:** purge the message org-wide; block sender, domain, and URLs; for affected users, revoke sessions (`Revoke-MgUserSignInSession`), reset password, and require re-registration of MFA if methods were altered.
3. **Eradicate:** remove malicious inbox rules, forwarding, OAuth app consents, and newly registered MFA methods; clean endpoints if attachments ran.
4. **Recover:** restore mailbox state; notify internal recipients of any internal phishing sent from the account.
5. **Lessons learned:** feed the lure into simulations; tune filters; move affected users to phishing-resistant MFA first.

## 10. Implementation checklist
- [ ] SPF `-all` on all domains, including parked domains
- [ ] DKIM 2048-bit signing for all senders
- [ ] DMARC at `p=reject` with `rua` monitoring
- [ ] Phishing-resistant MFA enforced via authentication strength
- [ ] Token protection / compliant device required for sensitive apps
- [ ] Safe Links with time-of-click and no click-through
- [ ] External sender banners and NRD blocking
- [ ] One-click report button with automated triage
- [ ] Risky sign-in + inbox-rule correlation alert
- [ ] Quarterly simulations with coaching

## 11. References
- CISA: Implementing Phishing-Resistant MFA; Phishing Guidance: Stopping the Attack Cycle at Phase One
- NIST SP 800-177 Rev. 1, Trustworthy Email
- NIST SP 800-63B, Authentication and Lifecycle Management
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC)
- Microsoft Defender for Office 365: Safe Links; Conditional Access authentication strengths
- OWASP Authentication Cheat Sheet
