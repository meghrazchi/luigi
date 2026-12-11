# Vishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Pretexting](../12-social-engineering/06-pretexting.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Smishing](../12-social-engineering/05-smishing.md), [Whaling](../12-social-engineering/03-whaling.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md)
> **Standards:** MITRE ATT&CK T1566.004 (Phishing: Spearphishing Voice), T1656 (Impersonation), T1621 (Multi-Factor Authentication Request Generation)

## 1. Summary
Vishing uses phone calls impersonating IT, banks, or vendors to extract secrets or push victims into harmful actions. Attackers spoof caller ID and increasingly use voice cloning to get OTPs, password resets, or help-desk account changes. The control that matters most is **strong help-desk identity proofing before any password or MFA reset**, because the help desk is the highest-value target and live pressure defeats scripted caution.

## 2. How the attack works
Phone calls impersonating IT, banks, or vendors extract secrets or push harmful actions.

Attackers spoof caller ID and follow scripts — and increasingly use voice cloning — to get one-time passcodes, password resets, or help-desk account changes (new MFA device enrollment). Two common patterns: calling an employee pretending to be IT and asking them to read out a code or approve a push; and calling the help desk pretending to be an employee who "lost their phone". The live pressure of a call defeats scripted caution.

## 3. Attack and defense diagram
```mermaid
sequenceDiagram
    participant A as "Attacker"
    participant U as "Employee"
    participant H as "Help desk"
    participant I as "IdP"
    A->>U: "Spoofed call posing as IT asks for code"
    Note over U: "Control: IT never asks for codes, number matching, FIDO2"
    A->>H: "Posing as employee, requests MFA reset"
    Note over H: "Control: proofing via enrolled-device push, manager approval, Verified ID"
    H->>I: "Reset only after proofing passes"
    Note over I: "Control: cooling-off delay and notify old factor"
    I-->>A: "New device sign-in"
    Note over I: "Detect: reset followed by new-device sign-in"
```

## 4. Threat model
- **Preconditions:** help desk resets on knowledge questions; SMS/voice OTP or simple push approval; staff unaware IT never asks for codes.
- **Assets at risk / impact:** account takeover (often privileged), MFA enrollment by attacker, fraud.
- **Affected environments:** IT service desk, IdP (Entra ID, Okta), bank and vendor call processes, executive assistants.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Help desk | Identity proofing: enrolled-device push/number match, manager approval, video+ID, Verified ID; no knowledge questions | Prevent | P1 |
| Identity | Cooling-off delay and notification to old factor for MFA reset on privileged accounts | Prevent/Detect | P1 |
| Identity | Number matching for push; remove SMS/voice OTP | Prevent | P1 |
| Policy | "IT will never ask for your code"; callback to directory number | Prevent | P2 |
| Monitoring | Reset/registration followed by new-device sign-in | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Review help-desk scripts and a sample of reset tickets: how was identity verified?
- Report authentication methods enabled (SMS, voice, push without number matching).
- Identify privileged accounts eligible for help-desk reset.

### Phase 2 — Implement
1. **Help-desk identity proofing:** no resets based on knowledge questions. Require a push/number-matching challenge to an already-enrolled device, manager approval, video verification with government ID, or a verifiable credential (e.g., Entra Verified ID) before any password or MFA reset. Record the method in a mandatory ticket field.
2. **Cooling-off and notification:** add a delay and a user notification to the old factor/email for MFA resets and new-device enrollment on privileged accounts. Privileged resets require a second help-desk approver.
3. **Authentication methods:** enable number matching for push MFA, and remove SMS/voice OTP methods in the authentication-methods policy where possible.
```powershell
# Microsoft Graph: disable SMS and voice methods in the tenant authentication methods policy
Update-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
  -AuthenticationMethodConfigurationId "Sms" -BodyParameter @{ "@odata.type"="#microsoft.graph.smsAuthenticationMethodConfiguration"; state="disabled" }
Update-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
  -AuthenticationMethodConfigurationId "Voice" -BodyParameter @{ "@odata.type"="#microsoft.graph.voiceAuthenticationMethodConfiguration"; state="disabled" }
```
   (Number matching is enforced by default for Microsoft Authenticator push; Okta offers number challenge in Okta Verify settings.)
4. **Communicate:** publish and repeat a clear rule ("IT will never ask for your code"), and require callbacks to the directory number before acting on phone requests.

### Phase 3 — Roll out
- **Pilot:** new proofing flow for privileged accounts first.
- **Broad:** all users; publish the rule in onboarding and on the intranet.
- **Enforce:** disable SMS/voice after users register alternatives. Rollback: re-enable methods for a group via policy target. Risk: users without smartphones — issue FIDO2 keys; lost-device cases need a documented in-person or video path.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Help-desk proofing procedure and tooling | Service desk manager + IAM | M |
| Cooling-off and notifications | Identity team | M |
| Auth-methods policy changes | Identity team | S |
| Staff communications and training | Security awareness | S |
| Ticket audit | Internal audit / security GRC | S |

## 7. Verification and testing
- Audit a sample of help-desk tickets to confirm the proofing fields are completed.
- Review the IdP authentication-methods policy for disabled SMS/voice and enforced number matching (`Get-MgPolicyAuthenticationMethodPolicy`).
- Conduct authorized, in-scope pretext calls to the help desk (with management approval) to confirm the script holds under pressure.
- Confirm that resetting a test privileged account triggers notification to the old factor and the delay.

## 8. Detection and monitoring
**Log sources:** Entra audit logs / Okta System Log, IdP sign-in logs, help-desk ticketing system.
```kql
let resets = AuditLogs
| where OperationName in ("Reset password (by admin)", "User registered security info", "Admin registered security info")
| extend Target = tostring(TargetResources[0].userPrincipalName)
| project ResetTime = TimeGenerated, Target, OperationName;
SigninLogs
| join kind=inner resets on $left.UserPrincipalName == $right.Target
| where TimeGenerated between (ResetTime .. ResetTime + 1h)
| where tostring(DeviceDetail.deviceId) == "" or RiskLevelDuringSignIn != "none"
| project TimeGenerated, UserPrincipalName, OperationName, IPAddress, Location
```
**Key signals:** Entra audit events "Reset password (by admin)" or "User registered security info" (Okta: `user.mfa.factor.reset_all`, `user.account.reset_password`) followed shortly by a sign-in from a new device or location; MFA fatigue patterns; staff reports of suspicious calls.
**False positives:** genuine lost-phone cases; validate against the ticket.

## 9. Incident response playbook
1. **Triage:** identify the targeted account, what was disclosed or changed, and whether the attacker signed in.
2. **Contain:** revoke sessions, remove attacker-registered MFA methods, reset password via the strong proofing path, block attacker IPs.
3. **Eradicate:** review activity performed by the account; remove persistence (app consents, mailbox rules, new admin roles).
4. **Recover:** restore the legitimate user with phishing-resistant methods.
5. **Lessons learned:** review the call recording/ticket; update help-desk script; brief staff on the pretext used.

## 10. Implementation checklist
- [ ] Knowledge-based reset removed from help-desk script
- [ ] Proofing via enrolled device, manager approval, video+ID, or Verified ID
- [ ] Mandatory ticket field recording proofing method
- [ ] Cooling-off delay and old-factor notification for privileged resets
- [ ] Number matching enforced for push
- [ ] SMS/voice methods disabled where possible
- [ ] "IT never asks for codes" rule published
- [ ] Reset-then-new-device sign-in alert live
- [ ] Quarterly ticket audit and authorized pretext test

## 11. References
- NIST SP 800-63A, Enrollment and Identity Proofing
- NIST SP 800-63B, Authentication and Lifecycle Management
- CISA: Implementing Number Matching in MFA Applications
- Microsoft: Authentication methods policy; Entra Verified ID documentation
- Okta: System Log event types reference
