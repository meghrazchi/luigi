# Business email compromise (BEC)

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Whaling](../12-social-engineering/03-whaling.md), [Phishing](../12-social-engineering/01-phishing.md), [Email spoofing](../17-other/06-email-spoofing.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Pretexting](../12-social-engineering/06-pretexting.md)
> **Standards:** MITRE ATT&CK T1534 (Internal Spearphishing), T1114.003 (Email Collection: Email Forwarding Rule), T1564.008 (Hide Artifacts: Email Hiding Rules), T1656 (Impersonation)

## 1. Summary
In business email compromise, a spoofed or genuinely compromised executive or vendor account requests fraudulent payments or sensitive data. Often no malware is involved — just a convincing email changing bank details or requesting a wire — and compromised real mailboxes make it especially hard to catch. The control that matters most is **out-of-band verification and dual approval for payments and bank-detail changes, enforced in the AP system**, supported by DMARC, forwarding restrictions, and mailbox-compromise detection.

## 2. How the attack works
A spoofed or compromised executive or vendor account requests fraudulent payments or sensitive data.

Often no malware is involved — just a convincing email changing payment details or requesting a wire. Attackers who compromise a real mailbox read ongoing threads, set inbox rules to forward or hide replies, and insert themselves into a real invoice conversation at the right moment. Spoofed or lookalike domains are used when no account is compromised. Compromised real mailboxes make it especially hard to catch because the message passes every authentication check.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Compromise vendor or exec mailbox, or spoof domain"] --> A2["Create forwarding or hiding inbox rules"]
    A2 --> A3["Monitor real invoice threads"]
    A3 --> A4["Send bank-detail change or wire request"]
    A4 --> A5["AP pays attacker account"]
    C1["Phishing-resistant MFA, DMARC p=reject, lookalike monitoring"] -.blocks.-> A1
    C2["AutoForwardingMode Off"] -.blocks.-> A2
    C3["Hold period, callback to onboarding contact"] -.blocks.-> A4
    C4["Dual approval above threshold"] -.blocks.-> A5
    D1["Detect: New-InboxRule with ForwardTo or DeleteMessage"] -.detects.-> A2
    D2["Detect: MailItemsAccessed spikes, unusual ASN sign-in"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** payment or bank changes actionable on email alone; single approver; external auto-forwarding allowed; password-only mailboxes; weak audit logging.
- **Assets at risk / impact:** direct financial loss (often large and hard to recover), sensitive data (W-2/payroll), partner trust.
- **Affected environments:** Microsoft 365 / Google Workspace mail, AP/ERP systems, vendors' mailboxes outside your control.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Finance | Hold period on vendor bank changes; callback to contact recorded at onboarding; dual approval above threshold | Prevent | P1 |
| Email auth | DMARC `p=reject` on own domains; honour DMARC inbound; lookalike monitoring/registration | Prevent | P1 |
| Mail | Disable automatic external forwarding; reviewed exceptions list | Prevent | P1 |
| Identity | Phishing-resistant MFA for all mailboxes | Prevent | P1 |
| Logging | Unified audit log and mailbox auditing incl. `MailItemsAccessed` | Detect | P1 |
| Monitoring | Inbox-rule, access, and sign-in anomaly alerts | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Walk through the AP vendor-change and payment procedures: can an email alone trigger a change?
- `Get-HostedOutboundSpamFilterPolicy` and inventory mailboxes with external forwarding.
- Confirm audit log retention and that `MailItemsAccessed` is logged for all licensed users.

### Phase 2 — Implement
1. **DMARC.** Enforce DMARC `p=reject` on your domains and honour DMARC on inbound mail. Monitor for and register lookalike domains.
2. **Disable automatic external forwarding** and allow exceptions only through a reviewed list.
```powershell
Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
# Exceptions: create a separate policy scoped to an approved group
New-HostedOutboundSpamFilterPolicy -Name "Approved forwarding" -AutoForwardingMode On
New-HostedOutboundSpamFilterRule -Name "Approved forwarding" `
  -HostedOutboundSpamFilterPolicy "Approved forwarding" -FromMemberOf "sg-approved-forwarding"
```
3. **AP controls.** Put a hold period on vendor bank-detail changes, require a callback to the contact recorded at onboarding (never contact details from the request), and require dual approval above a set threshold.
4. **Audit and MFA.** Make sure the unified audit log and mailbox auditing (including `MailItemsAccessed`) are enabled, and require phishing-resistant MFA for all mailboxes.
```powershell
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true
Set-OrganizationConfig -AuditDisabled $false
Get-Mailbox -ResultSize Unlimited | Set-Mailbox -AuditEnabled $true -AuditOwner @{Add="MailItemsAccessed"}
```
5. **Vendor communications:** tell vendors in writing that bank changes are only accepted via the verified procedure.

### Phase 3 — Roll out
- **Pilot:** forwarding block after notifying users with existing rules; AP callback process in one business unit.
- **Broad:** all mailboxes; AP controls company-wide.
- **Enforce:** finance policy states payments made outside the process are a disciplinary matter. Rollback: exception policy for approved forwarding. Risk: shared mailboxes forwarding to partners — route through the exception list.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| AP hold, callback, dual approval | Finance controller / ERP admin | M |
| DMARC and lookalike monitoring | Messaging / brand protection | M |
| Forwarding restriction | Messaging team | S |
| Audit logging and MFA | M365 admin / identity team | S |
| Detections | SOC | M |

## 7. Verification and testing
- `Get-HostedOutboundSpamFilterPolicy | fl Name, AutoForwardingMode` shows `Off` for Default.
- `Get-AdminAuditLogConfig | fl UnifiedAuditLogIngestionEnabled` returns `True`.
- Create a test forwarding rule to an external address on a test mailbox: message must not be forwarded (NDR).
- Walk through the AP change-control procedure in an internal audit, including a simulated bank-change request.

## 8. Detection and monitoring
**Log sources:** unified audit log (Exchange), IdP sign-in logs, ERP/AP audit logs.
```kql
OfficeActivity
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| where Parameters has_any ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "DeleteMessage", "MoveToFolder")
| extend RuleParams = tostring(Parameters)
| where RuleParams has_any ("RSS", "Archive", "Conversation History", "invoice", "payment", "bank")
     or RuleParams has_any ("ForwardTo", "RedirectTo")
| project TimeGenerated, UserId, ClientIP, Operation, RuleParams
```
**Key signals:** `New-InboxRule`/`Set-InboxRule` with `ForwardTo`, `RedirectTo`, `DeleteMessage`, or moves to obscure folders (RSS, Archive, Conversation History); `MailItemsAccessed` spikes; sign-ins from unusual ASNs/hosting providers; vendor bank-change requests arriving by email.
**False positives:** users organising mail with rules; focus on forward/delete combinations and finance keywords.

## 9. Incident response playbook
1. **Triage:** determine whether a payment was made, and whether the compromised mailbox is internal or the vendor's.
2. **Contain:** if funds moved, contact your bank immediately to request a recall and file a report with law enforcement (in the US, IC3) — speed is critical; revoke sessions, reset credentials, remove malicious rules and forwarding.
3. **Eradicate:** remove OAuth app consents and attacker MFA methods; review `MailItemsAccessed` to scope data exposure; notify the vendor if their mailbox is compromised.
4. **Recover:** reconcile payments; restore legitimate vendor bank details verified by callback.
5. **Lessons learned:** close the process gap that allowed payment; evaluate breach-notification obligations for accessed data.

## 10. Implementation checklist
- [ ] Vendor bank-change hold period and onboarding-contact callback
- [ ] Dual approval above threshold
- [ ] DMARC `p=reject` on all owned domains; inbound DMARC honoured
- [ ] Lookalike domain monitoring
- [ ] External auto-forwarding disabled with reviewed exceptions
- [ ] Unified audit log and `MailItemsAccessed` enabled
- [ ] Phishing-resistant MFA for all mailboxes
- [ ] Inbox-rule and sign-in anomaly alerts live
- [ ] Bank recall and law-enforcement contacts in runbook
- [ ] Vendors notified of bank-change procedure

## 11. References
- FBI IC3: Business Email Compromise public service announcements
- Microsoft: Configure outbound spam policies (external email forwarding); Microsoft Purview Audit (MailItemsAccessed)
- Microsoft incident response playbook: Investigate and remediate compromised email accounts / inbox forwarding rules
- RFC 7489 (DMARC)
- NIST SP 800-177 Rev. 1, Trustworthy Email
