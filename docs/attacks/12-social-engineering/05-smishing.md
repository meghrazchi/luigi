# Smishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Vishing](../12-social-engineering/04-vishing.md), [Spyware](../11-malware-endpoint/06-spyware.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md)
> **Standards:** MITRE ATT&CK for Mobile T1660 (Phishing) · MITRE ATT&CK T1566 (Phishing)

## 1. Summary
Smishing is phishing over SMS (and messaging apps): texts posing as delivery notices, banks, or the boss carry malicious links or urgent lures. Mobile screens hide full URLs and corporate email filters never see these messages. The control that matters most is **removing SMS from authentication and using phishing-resistant MFA, so harvested credentials cannot be replayed**, with mobile threat defense providing link protection on the device.

## 2. How the attack works
SMS messages carry malicious links or urgent lures.

Texts posing as delivery notices, banks, or bosses exploit the trust and brevity of SMS. Links lead to credential-harvesting pages (often mobile-optimized clones of the corporate login) or to mobile malware downloads. Messages bypass corporate email security entirely, and short URLs and small screens make inspection hard. "Boss" texts frequently ask for gift cards or urgent favours, moving the conversation to a personal channel.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["SMS lure: delivery, bank, or boss"] --> A2["User taps link on phone"]
    A2 --> A3["Credential harvest page or malware download"]
    A3 --> A4["Attacker replays credentials"]
    C1["Filter Unknown Senders, carrier reporting, registered sender IDs"] -.limits.-> A1
    C2["MTD web and link protection"] -.blocks.-> A2
    C3["MDM blocks sideloading"] -.blocks.-> A3
    C4["Phishing-resistant MFA, no SMS factor"] -.blocks.-> A4
    D1["Detect: MTD phishing-site block events"] -.detects.-> A2
    D2["Detect: new mobile device sign-in after smishing wave"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** staff phone numbers known; passwords or SMS OTP accepted; no link protection on mobile; corporate texts that look like lures.
- **Assets at risk / impact:** corporate credentials, mobile device integrity, small-scale fraud (gift cards).
- **Affected environments:** iOS and Android corporate and BYOD phones, SMS, RCS, and messaging apps.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Mobile | MTD with web/link protection via Intune/Jamf, required in compliance | Prevent/Detect | P1 |
| Identity | Remove SMS as MFA and recovery method; phishing-resistant authenticators | Prevent | P1 |
| People | Report and forward texts (7726 carrier scheme, internal channel); "Filter Unknown Senders" | Detect | P2 |
| Comms | Org never sends login links by SMS; registered sender IDs | Prevent | P2 |
| Monitoring | MTD alerts, new mobile sign-ins, report volume | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Report which users still use SMS for MFA or account recovery.
- Check MTD coverage across enrolled mobile devices.
- Inventory legitimate SMS the organization sends (alerts, HR, IT) and whether any contain links.

### Phase 2 — Implement
1. **Mobile threat defense** with web/link protection (e.g., Defender for Endpoint on iOS/Android, Lookout, Zimperium) through Intune/Jamf; require it in device compliance (device threat level at or below "Low").
2. **Remove SMS** as an MFA and recovery method for workforce accounts; use phishing-resistant authenticators so harvested credentials can't be replayed.
```powershell
Update-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
  -AuthenticationMethodConfigurationId "Sms" `
  -BodyParameter @{ "@odata.type" = "#microsoft.graph.smsAuthenticationMethodConfiguration"; state = "disabled" }
# Okta equivalent: deactivate the SMS authenticator in Security > Authenticators
```
3. **Reporting.** Tell staff to report and forward suspicious texts (e.g., to 7726 in the US/UK carrier-reporting scheme) and to the internal reporting channel. On iOS, enable "Filter Unknown Senders" (Settings > Messages).
4. **Legitimate texts.** State clearly that the organization will never send login links by SMS, and use registered sender IDs for legitimate texts so staff learn what real messages look like.

### Phase 3 — Roll out
- **Pilot:** MTD on IT-department phones; tune web protection false positives.
- **Broad:** require MTD in compliance with a grace period; register alternative MFA methods before removing SMS.
- **Enforce:** disable SMS for all workforce accounts. Rollback: re-target SMS policy to an exception group. Risk: BYOD privacy — use MAM/app protection if full enrollment is refused.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| MTD deployment and compliance | Mobility / Intune admin | M |
| SMS method removal | Identity team | M |
| Reporting channel and comms | Security awareness / SOC | S |
| Registered sender IDs | Corporate comms / IT | S |

## 7. Verification and testing
- Check MDM compliance reports for MTD agent presence and active state on all enrolled mobile devices.
- Confirm the authentication-methods policy no longer allows SMS (`Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration -AuthenticationMethodConfigurationId Sms`).
- Open a vendor-provided MTD test phishing URL on a test phone: it must be blocked.
- Run an authorized SMS simulation (with legal/HR approval, to company-issued numbers only) and measure report rates.

## 8. Detection and monitoring
**Log sources:** MTD console/alerts, IdP sign-in logs, internal reporting channel.
```kql
SigninLogs
| where TimeGenerated > ago(48h)
| where tostring(DeviceDetail.operatingSystem) in~ ("iOS","Android")
| where ResultType == 0
| summarize FirstSeen=min(TimeGenerated) by UserPrincipalName, DeviceId=tostring(DeviceDetail.deviceId), IPAddress
| join kind=leftanti (SigninLogs | where TimeGenerated between (ago(30d) .. ago(48h))
    | distinct UserPrincipalName, IPAddress) on UserPrincipalName, IPAddress
```
**Key signals:** MTD phishing-site block events, IdP sign-ins from new mobile devices right after a reported smishing wave, user-report volume, multiple users reporting the same sender number.
**False positives:** new phone rollouts, travel; correlate with the timing of reported waves.

## 9. Incident response playbook
1. **Triage:** collect the text (screenshot, sender, URL); identify who received and who tapped or entered credentials.
2. **Contain:** block the URL/domain at proxy, DNS, and MTD; revoke sessions and reset credentials for affected users; request takedown via the hosting provider/registrar.
3. **Eradicate:** if malware was installed, wipe/re-enroll the device.
4. **Recover:** restore access with phishing-resistant MFA.
5. **Lessons learned:** broadcast a warning with the lure; add to training examples.

## 10. Implementation checklist
- [ ] MTD deployed with web/link protection
- [ ] MTD required in device compliance
- [ ] SMS removed as MFA and recovery method
- [ ] Phishing-resistant authenticators registered for all users
- [ ] Internal smishing reporting channel live
- [ ] Staff told how to forward to carrier reporting (7726)
- [ ] "We never send login links by SMS" statement published
- [ ] Registered sender IDs for corporate texts
- [ ] New-mobile-sign-in correlation alert in SIEM

## 11. References
- NIST SP 800-63B, Authentication and Lifecycle Management (restrictions on PSTN-based OTP)
- NIST SP 800-124 Rev. 2, Guidelines for Managing the Security of Mobile Devices in the Enterprise
- CISA: Implementing Phishing-Resistant MFA
- Microsoft: Mobile Threat Defense integration with Intune
- MITRE ATT&CK for Mobile T1660 Phishing
