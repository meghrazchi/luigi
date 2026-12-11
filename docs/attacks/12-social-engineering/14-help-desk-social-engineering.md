# Help desk social engineering

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Vishing](../12-social-engineering/04-vishing.md), [Pretexting](../12-social-engineering/06-pretexting.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [SIM swap account takeover](../29-business-logic-fraud/02-sim-swap-account-takeover.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** MITRE ATT&CK T1656 / T1598 / T1078 / T1098.005 / CAPEC-407

## 1. Summary

Help desk social engineering is an attacker calling or chatting with IT support while posing as an employee — often a privileged one — to get a password reset, an MFA method reset, a new device enrolled or a temporary access pass. One successful call turns into a fully authenticated account that bypasses MFA by design. Groups such as Scattered Spider used this to reach identity provider super-admin roles and deploy ransomware at large enterprises in 2023. The control that matters most is a reset process that proves identity with something an impersonator cannot obtain from public sources or a phone call — a cryptographic or verified-ID check — and that blocks phone-only resets for privileged accounts.

## 2. How the attack works

The attacker researches the target employee using LinkedIn, breached data, data brokers and previous phishing, then contacts the service desk with a believable story: new phone, lost authenticator, traveling, urgent executive deadline.

In depth:
- **Knowledge-based verification fails.** Employee ID, manager name, date of birth, last four digits of SSN and office location are routinely found in breaches or social media, so "security questions" do not separate the real user from an impersonator.
- **MFA reset as the prize.** Rather than the password, the attacker asks to remove the existing authenticator and register a new one, or for a Temporary Access Pass (Entra) or bypass code. From that point they hold a valid, MFA-satisfied account.
- **Privileged targeting.** Okta warned in 2023 that attackers called help desks to reset MFA for super administrator accounts, then used admin rights to add identity providers and impersonate any user. MGM Resorts' 2023 outage reportedly began with a call to the service desk.
- **Supporting tradecraft.** SIM swapping to receive SMS codes, spoofed caller ID, native-language fluency, deepfake voices, and calling during shift changes or outsourced support hours.
- **Reverse direction.** The same crews also call employees while posing as the help desk to obtain codes or push approvals.

It matters because the service desk is designed to help people who have lost access — exactly the story an attacker tells — and because a single reset can bypass every technical MFA investment.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Research target employee and org chart"] --> B["Call or chat help desk as employee"]
    B --> C["Pass knowledge-based checks"]
    C --> D["Password or MFA reset, TAP or new device"]
    D --> E["Attacker registers own authenticator"]
    E --> F["Privileged access, IdP changes, ransomware"]
    V["Verified ID or push to existing device"] -.blocks.-> C
    MA["Manager or second-agent approval"] -.blocks.-> D
    PR["No phone resets for privileged accounts"] -.blocks.-> D
    TA["Short-lived single-use TAP only after strong proofing"] -.blocks.-> E
    PIM["PIM and phishing-resistant MFA for admins"] -.blocks.-> F
    D --> D1["Detect: MFA reset then new method from new IP"]
    E --> D2["Detect: admin role use soon after reset"]
```

## 4. Threat model

- **Preconditions:** help desk can reset passwords/MFA over the phone or chat; verification uses knowledge an outsider can obtain; privileged and standard accounts follow the same process; no alerting on reset-then-register sequences.
- **Assets at risk / impact:** any user account, and especially identity provider admins, cloud admins, finance users and executives; downstream risks include tenant takeover, data theft, payment fraud and ransomware.
- **Affected environments:** internal and outsourced service desks; Microsoft Entra ID, Okta, Ping, Google Workspace, Active Directory self-service tools; telecom accounts used for SMS MFA.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | Identity verification standard without knowledge-based questions | Prevent | P1 |
| Process | No phone/chat reset for privileged accounts — in-person or verified-ID only, with second approver | Prevent | P1 |
| Process | Callback to number on file in HR system, never to the caller's number | Prevent | P1 |
| Identity | Verification by push to an already registered device, or Microsoft Entra Verified ID with Face Check / Okta identity verification | Prevent | P1 |
| Identity | Temporary Access Pass: short lifetime, one-time use, issued only after proofing | Prevent | P1 |
| Identity | Phishing-resistant MFA and PIM just-in-time activation for admin roles | Prevent | P1 |
| Identity | Remove SMS/voice as MFA methods where possible | Prevent | P2 |
| Tooling | Help desk agents use least-privilege admin roles (Helpdesk Administrator, not Global Admin) | Prevent | P1 |
| Monitoring | Alerts on MFA reset followed by method registration, and on admin activity after resets | Detect | P1 |
| People | Agent training and authority to refuse; scripts for pressure tactics | Prevent | P2 |
| Response | Rapid user notification of resets on their account | Detect/Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Document the current reset procedures for each channel (phone, chat, walk-up, email, outsourced desk) and the questions used to verify callers.
- List which roles agents hold in Entra ID/Okta/AD and whether they can reset privileged users.
- Pull 90 days of reset and method-registration events and sample tickets to see what verification was recorded.
- Identify users who still rely on SMS or voice MFA.

### Phase 2 — Implement

1. **Write a tiered verification standard.**
   - Tier 1 (standard user, has a working registered device): send a verification push or number-match prompt to the existing authenticator; no reset needed if it succeeds.
   - Tier 2 (standard user, lost all methods): verified ID check (Microsoft Entra Verified ID with Face Check, Okta-integrated identity verification vendor, or live video with government ID) **plus** manager approval through the ticketing system.
   - Tier 3 (privileged, executive, finance): in-person with photo ID, or Tier 2 plus a second agent's approval; never on an inbound call alone.
2. **Ban knowledge-based questions** as sole proof. Record the method used in a mandatory ticket field.
3. **Call back on the number in the HR system** for any reset, and send a notification to the user's manager and to the user's mailbox when a reset occurs.
4. **Harden Temporary Access Pass.** In Entra, configure the TAP policy with a short lifetime and one-time use.

```powershell
Connect-MgGraph -Scopes "Policy.ReadWrite.AuthenticationMethod"
$params = @{
  "@odata.type"            = "#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration"
  state                    = "enabled"
  defaultLifetimeInMinutes = 60
  maximumLifetimeInMinutes = 480
  isUsableOnce             = $true
}
Update-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration `
  -AuthenticationMethodConfigurationId "TemporaryAccessPass" -BodyParameter $params
```

5. **Separate privileged accounts from the help desk's reach.** Put admins in role-assignable groups or Administrative Units with restricted management so Helpdesk Administrators cannot reset them; require PIM activation with phishing-resistant MFA for admin roles. In Okta, limit help desk admins to custom admin roles scoped to non-admin groups.
6. **Protect MFA registration.** Conditional Access on the "Register security information" user action requiring a trusted location or compliant device, or a TAP.
7. **Reduce SMS exposure.** Disable SMS and voice methods in the Authentication methods policy where users have alternatives; ask telecom carriers for port-out/SIM-change PINs on corporate lines.
8. **Train and empower agents.** Scripts for urgency and executive-pressure tactics; explicit authority to refuse and escalate without penalty; spot checks of recorded verifications.

### Phase 3 — Roll out

- **Pilot:** apply the new standard to one desk shift or region; track handle time and failed verifications.
- **Broad:** extend to all channels and outsourced providers (update contracts and SLAs to require the standard).
- **Enforce:** make the verification-method field mandatory; remove agent rights to reset privileged users.
- **Compatibility risks:** users without smartphones or ID-verification eligibility; regulatory limits on biometric checks in some jurisdictions. **Rollback/alternative:** in-person verification at a local office or through a manager who has verified the user face to face.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Verification standard and scripts | Service desk manager / IAM lead | M |
| TAP, auth methods and Conditional Access | Identity team | S |
| Admin scoping (Administrative Units, PIM, Okta custom roles) | Identity team | M |
| Verified ID / identity verification integration | Identity team / vendor | M |
| Outsourced desk contract updates | Vendor management | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Role scoping:** sign in as a test Helpdesk Administrator and confirm resetting a Global Administrator or a member of a protected Administrative Unit is denied.
- **TAP policy:** `Get-MgPolicyAuthenticationMethodPolicyAuthenticationMethodConfiguration -AuthenticationMethodConfigurationId TemporaryAccessPass` shows one-time use and the configured lifetimes.
- **Ticket audit:** sample 20 resets per month; each must show an approved verification method and, for Tier 2+, an approver.
- **Exercise:** with leadership approval, run an authorized, in-scope social engineering test of the help desk (including outsourced desks) using a pretext; measure refusals and escalations.
- **Alerting:** perform a controlled test reset on a test account and confirm the detection fires and the user notification arrives.

## 8. Detection and monitoring

**Log sources:** Entra ID audit and sign-in logs, Okta System Log (`user.mfa.factor.reset_all`, `user.mfa.factor.deactivate`, `user.account.reset_password`), AD event 4724 (password reset attempt), ticketing system, telephony logs.

**Key signals:**
- An admin-initiated password or MFA reset followed within an hour by a new security-info registration and a sign-in from an unfamiliar IP or device.
- Resets of privileged accounts, or several resets by one agent in a short window.
- Privileged role activation or IdP configuration changes shortly after a reset.

```kql
let resets = AuditLogs
    | where TimeGenerated > ago(1d)
    | where OperationName in ("Reset password (by admin)", "Admin deleted security info",
                              "Admin registered security info")
    | extend Target = tostring(TargetResources[0].userPrincipalName),
             Agent = tostring(InitiatedBy.user.userPrincipalName)
    | project ResetTime = TimeGenerated, Target, Agent, OperationName;
resets
| join kind=inner (AuditLogs
    | where OperationName == "User registered security info"
    | extend Target = tostring(TargetResources[0].userPrincipalName)
    | project RegTime = TimeGenerated, Target) on Target
| where RegTime between (ResetTime .. ResetTime + 1h)
| project ResetTime, RegTime, Target, Agent, OperationName
```

Operation names vary slightly by tenant and log version; confirm them in your own `AuditLogs` before deploying.

**Expected false positives:** genuine lost-phone recoveries and new-hire onboarding, which follow the same sequence; enrich with ticket data so verified resets can be suppressed.

## 9. Incident response playbook

1. **Triage:** contact the real user through a verified channel to confirm whether they requested the reset; pull the ticket, call recording and agent notes.
2. **Contain:** disable the account or block sign-in, revoke sessions and refresh tokens, remove authenticators added after the reset, and reset credentials under Tier 3 verification.
3. **Scope:** review all sign-ins and actions after the reset — role activations, IdP/federation changes, new apps or service principals, mailbox rules, data downloads; for admin accounts, assume tenant-wide impact until disproven.
4. **Eradicate:** remove attacker-created identity providers, admin accounts, OAuth grants and devices; rotate secrets the account could read.
5. **Recover:** restore the user with phishing-resistant MFA; notify the agent's team without blame and refresh training.
6. **Lessons learned:** identify which step of the standard failed or was bypassed and add a technical control so it cannot be skipped.

## 10. Implementation checklist

- [ ] Tiered verification standard published; knowledge-based questions not accepted alone
- [ ] Privileged accounts cannot be reset over phone or chat
- [ ] Callback uses number from HR system; user and manager notified of resets
- [ ] Verified ID or push-to-existing-device verification available to agents
- [ ] TAP one-time use with short lifetime
- [ ] Help desk roles scoped away from admins (Administrative Units, Okta custom roles)
- [ ] Admin roles require PIM activation and phishing-resistant MFA
- [ ] Security-info registration protected by Conditional Access
- [ ] SMS/voice MFA disabled where alternatives exist
- [ ] Alert on reset followed by method registration and admin activity
- [ ] Outsourced help desks contractually bound to the standard
- [ ] Authorized help desk social engineering test run annually

## 11. References

- CISA and FBI — Scattered Spider joint cybersecurity advisory (AA23-320A)
- Okta Security — guidance on cross-tenant impersonation and help desk social engineering (2023)
- Microsoft Learn — Configure Temporary Access Pass
- Microsoft Learn — Microsoft Entra Verified ID Face Check
- Microsoft Learn — Restricted management administrative units
- NIST SP 800-63A — Identity Proofing and Enrollment; NIST SP 800-63B — Authentication and Lifecycle Management (account recovery)
- MITRE ATT&CK T1656 Impersonation
