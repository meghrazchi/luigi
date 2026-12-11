# Deepfake voice and video impersonation

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Whaling](../12-social-engineering/03-whaling.md), [Vishing](../12-social-engineering/04-vishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md)
> **Standards:** MITRE ATT&CK T1656 / T1566.004 / T1598 / CAPEC-407

## 1. Summary

Deepfake impersonation uses AI-cloned voices or synthetic video to pose as an executive, colleague, supplier or employee on a phone call, voicemail or video meeting, usually to authorize a payment, reset credentials or extract information. Cloning needs only a few seconds to minutes of public audio, so recognition of a familiar voice or face is no longer proof of identity. The control that matters most is process, not perception: high-risk requests (payments, banking changes, credential resets, data releases) must be verified through an independent, pre-registered channel no matter how convincing the requester looks or sounds.

## 2. How the attack works

The attacker collects audio and video of the target person from earnings calls, conference talks, podcasts, social media or previous calls, trains or prompts a voice or face synthesis model, and then contacts a victim who trusts that person.

In depth:
- **Voice cloning on calls and voicemail.** A cloned executive voice calls finance or a personal assistant with an urgent, confidential request — an acquisition payment, a supplier settlement, gift cards. Real-time voice conversion lets the attacker hold a live conversation.
- **Synthetic video meetings.** In a widely reported 2024 case in Hong Kong, an employee of an engineering firm transferred about USD 25 million after a video call in which the "CFO" and other colleagues were deepfakes. Attackers often join from external tenants or consumer accounts with display names copied from the real person.
- **Hybrid campaigns.** A spoofed or compromised email sets context ("expect a call from our counsel"), then a deepfake call applies pressure. Messaging apps (WhatsApp, Signal, Teams chat) are used to move the victim off monitored channels.
- **Employee and candidate impersonation.** Synthetic faces and voices are used in remote job interviews and in calls to the IT help desk to reset MFA for a real employee.
- **Senior official impersonation.** In 2025 the FBI warned of campaigns using AI-generated voice messages impersonating senior government officials to build rapport and harvest account access.

It matters because traditional training relied on "you will recognize the voice" and because the attack bypasses technical email controls entirely. Detection tools for synthetic media exist but are imperfect, so verification procedures carry the load.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Collect public audio and video of executive"] --> B["Generate cloned voice or face"]
    B --> C["Pretext email or chat sets context"]
    C --> D["Live call or video meeting with victim"]
    D --> E["Urgent payment or credential request"]
    E --> F["Funds transferred or account reset"]
    X["Restrict external Teams and consumer chat"] -.blocks.-> C
    V["Out-of-band callback to number on file"] -.blocks.-> E
    K["Dual approval and payment holds"] -.blocks.-> F
    T["Training: voice and face are not identity"] -.blocks.-> D
    D --> D1["Detect: external meeting organizer with executive display name"]
    F --> D2["Detect: new beneficiary plus urgent transfer"]
```

## 4. Threat model

- **Preconditions:** the impersonated person has enough public audio/video; the victim can move money, change records or reset access based on a call; verification relies on recognition rather than an independent channel; external users can reach staff over Teams, Zoom or consumer messaging.
- **Assets at risk / impact:** treasury funds and payment flows, payroll and supplier banking details, privileged accounts (via help desk resets), confidential deal information, and reputational damage from fake statements attributed to leaders.
- **Affected environments:** finance and treasury teams, executive assistants, IT help desks, HR and recruiting, any organization using Microsoft Teams, Zoom, Webex, Google Meet or phone-based approvals.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | Mandatory out-of-band callback to a pre-registered number for payments, bank detail changes and resets | Prevent | P1 |
| Process | Dual authorization and value thresholds in ERP/treasury systems | Prevent | P1 |
| Process | Shared verification phrases or challenge questions for executive–assistant pairs | Prevent | P2 |
| Collaboration | Restrict Teams external access to allowlisted domains; disable unmanaged (consumer) Teams chat | Prevent | P1 |
| Collaboration | Meeting lobby for external participants; external labels shown in UI | Prevent | P2 |
| Identity | Help desk resets require identity verification not based on voice | Prevent | P1 |
| People | Deepfake-aware training for finance, assistants, help desk and executives | Prevent | P2 |
| Exposure | Reduce unnecessary public executive audio; watermark official media | Prevent | P3 |
| Monitoring | Alerts on beneficiary changes and urgent out-of-cycle payments | Detect | P1 |
| Response | Bank recall and law-enforcement reporting playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every process where a voice or video call can trigger a material action: wire transfers, vendor bank changes, payroll changes, password/MFA resets, data releases, press statements.
- For each, record who can approve, the value thresholds and whether an independent callback exists today.
- Review Teams/Zoom external access settings: open federation, consumer accounts, anonymous meeting join, lobby bypass.
- Identify the executives with the most public audio/video and their assistants and finance contacts.

### Phase 2 — Implement

1. **Write a verification standard.** For any request to move money, change banking details, reset credentials or share restricted data: end the call, look up the requester's number in the HR directory or vendor master (never one supplied in the request), call back, and record the verification in the ticket or payment record.
2. **Enforce dual approval in the system of record.** Configure the ERP/treasury platform so new beneficiaries and payments above a threshold require a second approver who did not receive the original request, plus a holding period for first-time payees.
3. **Lock down external collaboration.** Limit federation to partner domains and block consumer Teams accounts.

```powershell
# Microsoft Teams: allow federation only with listed partner domains
$d1 = New-CsEdgeDomainPattern -Domain "partner1.example"
$d2 = New-CsEdgeDomainPattern -Domain "partner2.example"
$allow = New-CsEdgeAllowList -AllowedDomain $d1, $d2
Set-CsTenantFederationConfiguration -AllowedDomains $allow
# Block chats with unmanaged (consumer) Teams accounts
Set-CsTenantFederationConfiguration -AllowTeamsConsumer $false `
  -AllowTeamsConsumerInbound $false
Get-CsTenantFederationConfiguration |
  Select-Object AllowFederatedUsers, AllowedDomains, AllowTeamsConsumer
```

4. **Meeting hygiene.** Set meeting policies so external and anonymous participants wait in the lobby, and keep "External" labels visible; for Zoom/Webex use waiting rooms and authenticated join for internal meetings.
5. **Executive–assistant challenge.** Agree on rotating verification phrases stored in a password manager, used only for urgent off-hours requests.
6. **Help desk alignment.** Require the controls in [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md): no MFA reset based on a voice call alone.
7. **Train the targeted roles.** Run short scenario sessions for finance, assistants, HR and help desk using approved, consented sample synthetic audio, emphasizing urgency + secrecy + new channel as the warning pattern.
8. **Report and escalate.** Publish a single hotline or channel to report suspected impersonation and a policy that nobody is penalized for delaying a request to verify it.

### Phase 3 — Roll out

- **Pilot:** finance and treasury teams for the callback and dual-approval procedure; measure added time per payment.
- **Broad:** extend to HR/payroll, procurement and help desk; apply Teams federation restrictions after notifying partner-facing teams.
- **Enforce:** make the callback field mandatory in payment and vendor-change workflows; audit monthly.
- **Compatibility risks:** restricted federation breaks ad-hoc chats with new partners; lobby settings add friction for customer calls. **Rollback:** add domains to the allowlist through a request process rather than reopening federation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Verification standard and payment workflow changes | Finance / treasury controller | M |
| ERP dual-approval configuration | ERP administrators | M |
| Teams/Zoom external access and meeting policies | Collaboration team | S |
| Targeted training and exercises | Security awareness | S |
| Monitoring for payment anomalies | Fraud / SOC | M |

## 7. Verification and testing

- **Process test:** with leadership sign-off, run an authorized, in-scope tabletop or live exercise in which a tester (without synthetic media, or with consented synthetic audio) requests an urgent transfer; confirm staff end the call and call back the number on file.
- **System controls:** attempt to add a test beneficiary and release a payment in a test company code with a single user; confirm it requires a second approver.
- **Teams configuration:** run `Get-CsTenantFederationConfiguration` and confirm `AllowTeamsConsumer` is False and `AllowedDomains` contains only approved partners; from a test consumer account, confirm chat to an employee is refused.
- **Audit trail:** sample ten recent vendor bank changes and verify each has a documented callback.

## 8. Detection and monitoring

**Log sources:** ERP/treasury audit logs, bank payment portals, Microsoft 365 unified audit log (Teams meeting and chat events), email security logs, help desk ticketing, user reports.

**Key signals:**
- New beneficiary or bank detail change followed within hours by a high-value payment, especially outside normal cycles.
- External meeting organizers or chat senders whose display name matches an executive but whose domain is external.
- Requests that insist on secrecy, urgency and a channel switch.

```spl
index=erp sourcetype=<placeholder_payment_audit>
  (action="beneficiary_created" OR action="bank_details_changed" OR action="payment_released")
| stats earliest(_time) AS first_change latest(_time) AS last_payment
        values(action) AS actions sum(amount) AS total BY vendor_id
| where mvcount(actions) >= 2 AND (last_payment - first_change) < 86400 AND total > 50000
```

**Expected false positives:** legitimate onboarding of a new supplier with an immediate first payment, year-end settlements, and approved emergency payments.

## 9. Incident response playbook

1. **Triage:** confirm with the real person through a known channel that they did not make the request; capture call recordings, meeting IDs, phone numbers, chat logs and email headers.
2. **Contain:** if money moved, contact your bank immediately to request a recall and file with law enforcement (in the US, the FBI IC3; the Financial Fraud Kill Chain works best within 72 hours); freeze the affected vendor record; block the external tenant, domain or number.
3. **Scope:** check whether other staff were contacted by the same identity; review whether a mailbox was compromised to provide context.
4. **Eradicate:** if credentials were reset during the incident, revoke sessions and re-verify the account owner in person or via a verified identity process.
5. **Recover:** restore correct vendor/bank details, notify affected partners, and prepare communications if a fake executive statement circulated publicly.
6. **Lessons learned:** update the verification standard with the specific pretext and add it to training scenarios.

## 10. Implementation checklist

- [ ] Callback-to-number-on-file required for payments, bank changes and resets
- [ ] Dual approval and new-payee hold configured in ERP/treasury
- [ ] Teams federation limited to allowlisted domains; consumer Teams chat blocked
- [ ] External participants wait in the lobby; external labels visible
- [ ] Executive–assistant verification phrases in place
- [ ] Help desk forbids resets based on voice recognition
- [ ] Deepfake scenarios in training for finance, HR, assistants and help desk
- [ ] Alert on new beneficiary followed by high-value payment
- [ ] Single reporting channel for suspected impersonation
- [ ] Playbook includes bank recall and IC3 or local police reporting

## 11. References

- FBI IC3 Public Service Announcements on AI-enabled impersonation and business email compromise
- NSA, FBI and CISA — Contextualizing Deepfake Threats to Organizations (Cybersecurity Information Sheet, 2023)
- NIST AI 100-4 — Reducing Risks Posed by Synthetic Content
- Microsoft Learn — Manage external meetings and chat with people and organizations using Microsoft identities
- MITRE ATT&CK T1656 Impersonation
- MITRE ATT&CK T1566.004 Spearphishing Voice
