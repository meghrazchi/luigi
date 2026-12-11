# MFA bypass

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Smishing](../12-social-engineering/05-smishing.md), [Vishing](../12-social-engineering/04-vishing.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password spraying](../09-authentication-session/03-password-spraying.md)
> **Standards:** MITRE ATT&CK T1111, T1621, T1556.006 / CWE-308 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

MFA bypass defeats weak second factors through real-time phishing proxies that relay OTPs, push-notification fatigue ("push bombing"), SIM swaps that hijack SMS codes, and weak recovery or "lost device" fallbacks. Attackers who already hold a password use these to complete sign-in anyway. The control that matters most is phishing-resistant MFA (FIDO2/WebAuthn, passkeys) bound to the origin, combined with hardened recovery and registration flows.

## 2. How the attack works

Weak second factors are defeated by SIM swap, OTP phishing, push-notification fatigue, or insecure fallback flows:

- **Real-time phishing proxies** sit between the user and the genuine site, relaying the password and OTP as they are typed and capturing the resulting session cookie.
- **Push bombing** spams approval prompts until a tired or confused user accepts one.
- **SIM swap / port-out** moves the victim's number to an attacker SIM so SMS and voice codes are delivered to the attacker.
- **Weak fallback** — a "lost device" help-desk reset, security questions, or open MFA registration — sidesteps MFA entirely, often followed by registration of an attacker-controlled method for persistence.

Phishing-resistant authenticators (FIDO2/WebAuthn) defeat proxies because the credential is bound to the legitimate origin and cannot be relayed.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A0["Attacker holds a valid password"] --> A1["Proxy phishing relays OTP"]
    A0 --> A2["Push bombing until user approves"]
    A0 --> A3["SIM swap captures SMS or voice codes"]
    A0 --> A4["Help-desk or recovery reset of MFA"]
    A1 --> A5["Authenticated session"]
    A2 --> A5
    A3 --> A5
    A4 --> A6["Attacker registers own MFA method"]
    A6 --> A5
    C1["FIDO2 or passkeys, phishing-resistant strength"] -.blocks.-> A1
    C2["Number matching and context in push"] -.blocks.-> A2
    C3["Remove SMS and voice for privileged users, carrier port-out lock"] -.blocks.-> A3
    C4["Verified help-desk callback and Temporary Access Pass"] -.blocks.-> A4
    C5["Conditional Access on Register security information"] -.blocks.-> A6
    D1["Detect: repeated MFA denials, user-reported fraud, new method after reset"] -.monitors.-> A2
    D2["Detect: new MFA registration from new location"] -.monitors.-> A6
```

## 4. Threat model

- **Preconditions:** Attacker has the password (phish, stuffing, spray); the user's allowed methods include phishable factors (SMS, voice, OTP, simple push); recovery or registration is weakly protected.
- **Assets at risk / impact:** Accounts thought to be protected by MFA, especially admins; mailbox and tenant access; persistence via attacker-registered methods.
- **Affected environments:** Entra ID / Microsoft 365, Okta, Google Workspace, Duo-protected VPNs, any SaaS with SMS/TOTP MFA, help-desk processes.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Passkeys/FIDO2 with phishing-resistant authentication strength (admins first) | Prevent | P1 |
| Identity | Push number matching plus app/location context | Prevent | P1 |
| Identity | Remove SMS and voice for privileged users | Prevent | P1 |
| Telecom | Carrier port-out / SIM lock on corporate numbers | Prevent | P2 |
| Process | Help-desk identity verification with callback to known number | Prevent | P1 |
| Identity | Temporary Access Pass for re-enrollment | Prevent | P2 |
| Identity | Conditional Access on "Register security information" | Prevent | P1 |
| Identity | "Report suspicious activity" enabled | Detect | P2 |
| Monitoring | MFA denial bursts and new-method-after-reset alerts | Detect | P1 |
| Process | Revoke sessions and remove rogue methods | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Use the Entra "Authentication methods → User registration details" report (or `Get-MgReportAuthenticationMethodUserRegistrationDetail`) to list users without a phishing-resistant method.
- List users and admins whose only methods are SMS/voice.
- Review help-desk MFA reset procedure and who can reset methods.
- Check whether security-info registration is restricted by Conditional Access.

### Phase 2 — Implement

1. **Phishing-resistant MFA.** Enable passkeys/FIDO2 in the Entra ID Authentication methods policy and enforce Conditional Access authentication strength "Phishing-resistant MFA" for admins first, then all users; Okta: FastPass/WebAuthn with phishing-resistant authenticator policy; Google Workspace: enforce security keys/passkeys for admins.

```powershell
# List users lacking a phishing-resistant method (Microsoft Graph PowerShell)
Get-MgReportAuthenticationMethodUserRegistrationDetail -All |
  Where-Object { -not ($_.MethodsRegistered -match 'fido2|passKey|windowsHelloForBusiness') } |
  Select-Object UserPrincipalName, IsAdmin, MethodsRegistered
```

2. **Push hardening.** Number matching plus app/location context (Entra Microsoft Authenticator settings), Okta Verify number challenge, Duo Verified Push; enable "report suspicious activity" so a denied fraud push raises user risk.
3. **Remove weak methods.** Remove SMS and voice as allowed methods for privileged users; ask the mobile carrier for a port-out/SIM lock on corporate numbers.
4. **Harden recovery.** Help-desk identity verification with callback to a known number (from HR records, not the caller), time-limited Temporary Access Pass for re-enrollment, and a Conditional Access policy on the "Register security information" user action (trusted location or compliant device only).

```powershell
$policy = @{
  displayName = "Restrict security info registration"
  state       = "enabledForReportingButNotEnforced"
  conditions  = @{
    users        = @{ includeUsers = @("All"); excludeUsers = @("<break-glass-id>") }
    applications = @{ includeUserActions = @("urn:user:registersecurityinfo") }
    locations    = @{ includeLocations = @("All"); excludeLocations = @("AllTrusted") }
  }
  grantControls = @{ operator = "OR"; builtInControls = @("compliantDevice") }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $policy
```

5. **Session protection.** Pair with token protection and short sign-in frequency for admins (see session hijacking), since proxy phishing ultimately steals the session.

### Phase 3 — Roll out

- **Pilot:** Issue FIDO2 keys/passkeys to admins and IT; enforce phishing-resistant strength for admin roles.
- **Broad:** Passkey enrollment campaign for all users with Temporary Access Pass onboarding; enable number matching for all.
- **Enforce:** Phishing-resistant strength for sensitive apps, then all; disable SMS/voice for privileged users.
- **Compatibility risks:** Shared or kiosk devices, users without smartphones (hardware keys), legacy apps not supporting modern auth, travel without a key.
- **Rollback:** Report-only mode for CA policies; keep break-glass accounts with FIDO2 keys stored securely.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Passkey/FIDO2 rollout | Identity team | L |
| Push hardening | Identity team | S |
| Help-desk procedure redesign | IT service desk + security | M |
| Carrier SIM lock | Telecom / procurement | S |
| Detection rules | SOC | S |

## 7. Verification and testing

- Registration details report shows zero admins without a phishing-resistant method.
- Conditional Access What If tool confirms admins require phishing-resistant strength.
- Confirm SMS/voice are disabled for privileged groups in the Authentication methods policy.
- Tabletop or authorized, in-scope social-engineering test of the help-desk reset procedure.
- Test that security-info registration from an untrusted location is blocked.

## 8. Detection and monitoring

**Log sources:** Entra sign-in logs, Entra audit logs (method registration), Identity Protection, Okta System Log, Duo logs, help-desk ticketing.

**Key signals:** repeated MFA denials/timeouts for one user (Entra error 500121, Okta `user.mfa.okta_verify.deny_push`); "User reported suspicious activity" risk detections; new MFA method registrations shortly after a password reset or from a new location.

```kusto
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "500121"
| summarize Denials = count(), IPs = make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 15m)
| where Denials >= 5
```

**Expected false positives:** users with phone notification issues, users accidentally triggering multiple prompts from several devices.

## 9. Incident response playbook

1. **Triage:** Confirm whether the attacker completed sign-in; review methods registered and sessions created.
2. **Contain:** Revoke all sessions, block sign-in, remove unrecognized authentication methods, reset password.
3. **Eradicate:** For SIM swap, work with the carrier to restore the number; review mailbox rules and OAuth consents for persistence.
4. **Recover:** Re-enroll the user with a phishing-resistant method via Temporary Access Pass after verified identity check.
5. **Lessons learned:** Accelerate removal of phishable methods for the affected population; adjust help-desk procedure.

## 10. Implementation checklist

- [ ] Registration report reviewed; phishing-resistant gap list created
- [ ] Passkeys/FIDO2 enabled in Authentication methods policy
- [ ] Phishing-resistant authentication strength enforced for admins
- [ ] Number matching and context enabled for push
- [ ] Report suspicious activity enabled
- [ ] SMS and voice removed for privileged users
- [ ] Carrier port-out/SIM lock on corporate numbers
- [ ] Help-desk callback verification procedure documented
- [ ] Temporary Access Pass used for re-enrollment
- [ ] Conditional Access on security-info registration
- [ ] Alerts on MFA denial bursts and post-reset registrations
- [ ] Incident runbook for MFA compromise

## 11. References

- CISA Implementing Phishing-Resistant MFA fact sheet
- NIST SP 800-63B Digital Identity Guidelines (authenticator assurance levels)
- Microsoft Learn: Conditional Access authentication strengths
- Microsoft Learn: Number matching in Microsoft Authenticator
- FIDO Alliance and W3C Web Authentication (WebAuthn) Level 2 specification
- OWASP Multifactor Authentication Cheat Sheet
- MITRE ATT&CK T1621 Multi-Factor Authentication Request Generation
