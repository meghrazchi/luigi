# SIM swap account takeover

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Account takeover via password reset flaws](../29-business-logic-fraud/08-account-takeover-via-password-reset-flaws.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md), [Vishing](../12-social-engineering/04-vishing.md), [Smishing](../12-social-engineering/05-smishing.md), [Domain and registrar account hijacking](../25-dns-domain/02-domain-and-registrar-account-hijacking.md)
> **Standards:** MITRE ATT&CK for Mobile T1451 SIM Card Swap / CWE-640 Weak Password Recovery Mechanism for Forgotten Password / NIST SP 800-63B restricted authenticators (PSTN)

## 1. Summary

In a SIM swap, a criminal convinces or bribes a mobile carrier to move a victim's phone number to a SIM or eSIM they control, then receives the victim's SMS codes and calls. Any service that treats the phone number as proof of identity, for login, MFA or password reset, can then be taken over, which has led to large losses in banking and cryptocurrency accounts. The control that matters most for a service provider is to stop treating SMS and voice as sufficient for account recovery or high-risk actions: offer phishing-resistant MFA (passkeys, FIDO2), and when SMS must be used, check for a recent SIM change and require step-up before sensitive changes.

## 2. How the attack works

The phone number is controlled by the carrier, not by the user or the service. If the carrier can be persuaded to reassign it, every SMS one-time passcode and voice call goes to the attacker, and the victim's phone simply loses service.

In depth:
- **Carrier social engineering.** The attacker gathers personal data (from breaches, social media or phishing) and contacts carrier support or a retail store pretending to be the victim, claiming a lost or broken phone, and requests a new SIM or eSIM activation.
- **Insider assistance.** Carrier employees or contractors are bribed or recruited to perform swaps, sometimes in bulk.
- **Port-out fraud.** A related variant moves the number to a different carrier using the victim's account details rather than swapping the SIM at the same carrier.
- **Account takeover chain.** With the number in hand, the attacker uses "forgot password" via SMS, receives SMS MFA codes, or passes phone-based identity checks at banks, email providers and exchanges, then changes recovery settings to lock the victim out.
- **Signals the victim sees.** Sudden loss of mobile signal or "SIM not provisioned" messages, often while other accounts begin sending reset notifications to email.

This matters because SMS is still the most common second factor and recovery channel, and a single swap can unlock email, which then unlocks almost everything else. Regulators have responded: the US FCC adopted rules in 2023 requiring carriers to use secure methods to authenticate customers before SIM changes and port-outs and to notify customers of such requests. NIST SP 800-63B classifies authentication through the public switched telephone network as "restricted" because of these risks.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gathers victim personal data"] --> B["Impersonates victim to carrier or bribes insider"]
    B --> C["Number moved to attacker SIM or eSIM"]
    C --> D["Attacker requests SMS reset or MFA code"]
    D --> E["Recovery settings changed and victim locked out"]
    E --> F["Funds moved or data stolen"]
    K["Carrier account PIN and port-out lock"] -.blocks.-> B
    P["Phishing-resistant MFA, no SMS recovery"] -.blocks.-> D
    S["SIM swap check before trusting SMS"] -.blocks.-> D
    H["Cool-down hold on new recovery factors"] -.blocks.-> E
    T["Step-up and delay on withdrawals"] -.blocks.-> F
    C --> M1["Carrier SIM change signal"]
    E --> M2["Alert on recovery change after SMS reset"]
```

## 4. Threat model

- **Preconditions:** the target service accepts SMS or voice codes as a sole factor for login, MFA or password reset; the victim's carrier account lacks strong authentication; the attacker has enough personal data to pass carrier checks or has an insider.
- **Assets at risk / impact:** email and identity accounts, bank and brokerage accounts, cryptocurrency exchange and custodial wallets, social media and creator accounts, corporate SSO where SMS MFA is allowed; financial loss, data theft and reputational harm.
- **Affected environments:** consumer apps with phone-based login, fintech and exchanges, identity providers with SMS methods enabled (for example Microsoft Entra ID, Okta), help desks that verify callers through an SMS code, and employee accounts of high-value targets.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | Offer and promote passkeys, FIDO2 security keys or authenticator apps | Prevent | P1 |
| Recovery | Remove SMS as a sole recovery factor for high-value accounts | Prevent | P1 |
| Identity provider | Disable SMS and voice methods for staff, especially admins | Prevent | P1 |
| Risk signals | Query carrier SIM swap data, for example via CAMARA SIM Swap API, before trusting SMS | Prevent/Detect | P2 |
| Business flow | Cool-down hold after phone, email or MFA changes before withdrawals | Prevent | P1 |
| Notifications | Notify all existing channels of security changes with a "not me" link | Detect | P1 |
| Customer guidance | Encourage carrier account PINs and number-lock or port-out protection | Prevent | P2 |
| Monitoring | Detect SMS reset followed by recovery change and new device | Detect | P2 |
| Response | Rapid account freeze and recovery process staffed by trained agents | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every flow that sends an SMS or voice code: login, MFA, password reset, phone-number change, payee add, withdrawal confirmation, help desk verification.
- Measure how many users rely on SMS only, and how many high-value or admin accounts do.
- Check identity provider policies for enabled SMS and voice methods and whether SMS can be used for self-service password reset.
- Review whether changing phone, email or MFA settings triggers a hold, a notification to the old channel, or neither.
- Ask your SMS provider or carrier aggregator whether SIM swap or number-port risk signals are available in your markets.

### Phase 2 — Implement

1. **Offer phishing-resistant factors.** Implement WebAuthn passkeys and authenticator apps; prompt SMS users to enroll a stronger factor after login.
2. **Disable SMS for the workforce.** In Microsoft Entra ID, disable the SMS and voice methods in the Authentication methods policy for staff groups (or tenant-wide) once alternatives are enrolled.

```http
PATCH https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/sms
Content-Type: application/json

{
  "@odata.type": "#microsoft.graph.smsAuthenticationMethodConfiguration",
  "state": "disabled"
}
```

3. **Gate SMS trust on a SIM change check.** Before accepting an SMS code for reset or high-risk actions, query the carrier signal and require step-up if the SIM changed recently.

```python
SIM_SWAP_WINDOW_HOURS = 72

def can_trust_sms_for(user, action, sim_swap_client, audit):
    swapped = sim_swap_client.changed_within(user.phone_e164,
                                             hours=SIM_SWAP_WINDOW_HOURS)
    if swapped is None:            # signal unavailable: fall back to policy
        swapped = action in {"password_reset", "withdrawal"}
    if swapped:
        audit.log("sms_untrusted_recent_sim_change", user.id, action)
        return False               # require passkey, app or document check
    return True
```

4. **Add cool-down holds.** After a password reset, phone change or new MFA enrollment, block withdrawals, payee additions and recovery-factor removals for a period (for example 24 to 72 hours) unless confirmed with an existing strong factor.
5. **Notify old channels.** Send changes to the previous email, phone and push device with a one-click "this was not me" link that freezes the account.
6. **Harden help desk verification.** Do not verify callers solely by sending an SMS code; use in-app push approval, callback to a number on file established long ago, or identity verification.
7. **Educate customers** to set a carrier account PIN and enable any number-lock or port-out protection their carrier offers.

### Phase 3 — Roll out

- **Pilot:** run SIM swap checks in log-only mode to measure hit rates and false positives per market and carrier.
- **Broad:** enforce step-up for password reset and withdrawals when the signal fires; roll out passkey enrollment prompts.
- **Enforce:** remove SMS-only recovery for high-value tiers and all staff accounts.
- **Compatibility risks:** users with a genuinely new phone will trip the SIM swap check; provide a fast alternative path (app push from old device, document verification). Coverage of carrier signals varies by country. **Rollback:** per-market feature flags for enforcement; keep notifications always on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Passkey and authenticator app support | Identity / backend engineering | L |
| Disable SMS for staff in identity provider | IAM team | S |
| SIM swap signal integration | Fraud engineering | M |
| Cool-down holds and notifications | Backend / product | M |
| Help desk verification procedure | Customer support operations | S |
| Detection rules | Fraud analytics / SOC | S |

## 7. Verification and testing

- **Policy check:** read back the SMS method configuration from the identity provider and confirm `state` is `disabled` for staff scope.
- **Unit tests:** `can_trust_sms_for` returns false when the signal reports a recent change and when the signal is unavailable for high-risk actions.
- **Integration tests:** in staging, simulate a recent SIM change from a stubbed provider and confirm password reset requires step-up and withdrawals are held.
- **Notification test:** change the phone number on a test account and confirm alerts reach the old email and device with a working freeze link.
- **Help desk exercise:** run an authorized, in-scope test call to confirm agents follow the verification procedure.

## 8. Detection and monitoring

**Log sources:** authentication and recovery logs, SMS provider delivery logs, carrier risk-signal responses, account settings change logs, payment and withdrawal logs.

**Key signals:**
- Password reset by SMS followed within minutes by new device login, MFA change and withdrawal attempt.
- SIM swap signal positive for a phone used in a recovery flow.
- Many recovery attempts for numbers on the same carrier within a short window (possible insider batch).

```spl
index=app_auth sourcetype=account_events
    event IN ("password_reset_sms","mfa_changed","email_changed","withdrawal_requested")
| bin _time span=2h
| stats values(event) AS events dc(device_id) AS devices BY user_id _time
| where mvfind(events,"password_reset_sms")>=0
    AND mvfind(events,"withdrawal_requested")>=0 AND devices>1
```

The index and sourcetype above are placeholders for your application event store.

**Expected false positives:** customers who lost or replaced their phone and immediately reset passwords, travellers switching SIMs, carriers migrating users from physical SIM to eSIM.

## 9. Incident response playbook

1. **Triage:** confirm with the customer through a channel other than the phone number (verified email, in-app message, branch visit) whether they lost mobile service.
2. **Contain:** freeze the account, revoke all sessions and tokens, block pending withdrawals and payee changes, and remove attacker-added factors.
3. **Eradicate:** advise the customer to contact their carrier to regain the number and set a PIN; mark the phone number as untrusted until confirmed.
4. **Recover:** restore the customer's access through a strong recovery path, reverse or recall transfers where possible, and file reports with law enforcement as appropriate.
5. **Lessons learned:** review which step accepted SMS as proof, tighten that flow, and share indicators with industry fraud groups.

## 10. Implementation checklist

- [ ] Inventory of all flows that send or accept SMS or voice codes
- [ ] Passkeys or FIDO2 and authenticator apps available to all users
- [ ] SMS and voice methods disabled for staff and admins in the identity provider
- [ ] SMS not accepted as the sole factor for recovery on high-value accounts
- [ ] SIM swap signal checked before trusting SMS where available
- [ ] Cool-down hold after recovery or factor changes
- [ ] Security change notifications to old channels with freeze link
- [ ] Help desk verification does not rely on SMS codes alone
- [ ] Customer guidance on carrier PINs and port-out protection published
- [ ] Detection for SMS reset followed by factor change and withdrawal
- [ ] Account freeze and recovery playbook tested

## 11. References

- NIST SP 800-63B Digital Identity Guidelines — Authentication and Lifecycle Management
- MITRE ATT&CK for Mobile — T1451 SIM Card Swap
- FCC Report and Order on SIM swap and port-out fraud protections (2023)
- CAMARA project SIM Swap API (GSMA Open Gateway)
- OWASP Multifactor Authentication Cheat Sheet
- OWASP Forgot Password Cheat Sheet
- Microsoft Entra ID documentation — Authentication methods policy
- FIDO Alliance passkey documentation
