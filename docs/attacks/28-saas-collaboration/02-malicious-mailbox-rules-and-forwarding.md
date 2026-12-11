# Malicious mailbox rules and forwarding

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Adversary-in-the-middle session theft for SaaS](../28-saas-collaboration/05-adversary-in-the-middle-session-theft-for-saas.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Email spoofing](../17-other/06-email-spoofing.md)
> **Standards:** MITRE ATT&CK T1114.003 Email Collection: Email Forwarding Rule, T1564.008 Hide Artifacts: Email Hiding Rules

## 1. Summary

After compromising a mailbox, attackers create inbox rules and forwarding settings that silently copy mail to an external address or hide replies from the victim, so they can watch payment conversations and intercept security alerts. The rules keep working after the password is reset and are easy to miss in the user interface. The control that matters most is blocking automatic external forwarding at the tenant level, backed by alerting on every new rule that forwards, deletes or moves mail to obscure folders.

## 2. How the attack works

Mail platforms let users automate mail handling with inbox rules (server-side rules evaluated on delivery) and mailbox-level forwarding (for example Exchange `ForwardingSmtpAddress` or Gmail forwarding addresses). An attacker who has a session or token for the mailbox uses these features as built.

In depth:
- **Collection rules.** A rule forwards or redirects every message, or messages containing words like "invoice", "payment" or "wire", to an attacker-controlled external address. Mailbox forwarding does the same for all mail.
- **Hiding rules.** A rule moves messages from a specific counterpart, or replies containing "hacked", "phishing" or "suspicious", to RSS Feeds, Archive, Conversation History or Deleted Items and marks them read, so the victim never sees warnings or the real vendor's replies during a BEC.
- **Obscured names.** Rules are given names like "." or ".." so they are easy to overlook, and they can be created through Outlook, OWA, EWS, Graph or MAPI.
- **Transport-level abuse.** With admin access, attackers may create mail flow (transport) rules or journal rules that copy mail organization-wide.
- **Persistence.** Rules are stored server-side and continue after password resets, session revocation and MFA changes until deleted.

Rule creation is one of the most consistent signals of mailbox compromise and an early step in most BEC cases, so it is both a key control point and a key detection point.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains mailbox session or token"] --> B["Creates inbox rule or forwarding address"]
    B --> C["Mail copied to external address"]
    B --> D["Warnings and replies hidden from victim"]
    C --> E["Invoice and payment data harvested"]
    D --> F["BEC payment fraud succeeds unnoticed"]
    M["Phishing-resistant MFA and session controls"] -.blocks.-> A
    O["Outbound policy blocks auto-forwarding"] -.blocks.-> C
    R["Remote domain forwarding disabled"] -.blocks.-> C
    P["Payment change verification process"] -.blocks.-> F
    B --> D1["New-InboxRule and Set-Mailbox alerts"]
    C --> D2["Forwarding blocked NDR telemetry"]
```

## 4. Threat model

- **Preconditions:** the attacker controls a session, password or OAuth token for a mailbox; users or the API allow rule creation; external auto-forwarding is permitted or not monitored.
- **Assets at risk / impact:** confidential mail (contracts, invoices, HR, legal), password-reset and MFA notices, payment conversations leading to fraudulent transfers, reputational harm when the mailbox sends further phishing.
- **Affected environments:** Exchange Online and on-premises Exchange, Google Workspace Gmail, other hosted mail platforms supporting server-side filters and forwarding.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Tenant | Outbound spam policy auto-forwarding set to Off | Prevent | P1 |
| Tenant | Remote domain auto-forward disabled; allowlist exceptions only | Prevent | P1 |
| Tenant | Gmail: disable user automatic forwarding | Prevent | P1 |
| Identity | Phishing-resistant MFA and Conditional Access for mail access | Prevent | P1 |
| Audit | Mailbox auditing on, unified audit log retention adequate | Detect | P1 |
| Monitoring | Alert on rules that forward, redirect, delete or move to obscure folders | Detect | P1 |
| Process | Out-of-band verification for any payment-detail change | Prevent | P1 |
| Response | Rule and forwarding cleanup in compromise runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all mailboxes with forwarding set and all inbox rules with forward, redirect or delete actions.
- List mail flow (transport) rules and journal rules and confirm each has a documented owner.
- Identify business processes that legitimately need external forwarding (shared mailboxes to a ticketing vendor, for example).

```powershell
Get-Mailbox -ResultSize Unlimited |
  Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress } |
  Select-Object UserPrincipalName, ForwardingSmtpAddress, DeliverToMailboxAndForward
Get-Mailbox -ResultSize Unlimited | ForEach-Object {
  Get-InboxRule -Mailbox $_.UserPrincipalName |
    Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo -or $_.DeleteMessage } |
    Select-Object MailboxOwnerId, Name, ForwardTo, RedirectTo, DeleteMessage, MoveToFolder
}
```

### Phase 2 — Implement

1. **Block automatic external forwarding (Exchange Online).** Set the outbound spam filter policy to Off; create a separate policy with forwarding On only for approved senders.

```powershell
Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
New-HostedOutboundSpamFilterPolicy -Name "Approved-Forwarding" -AutoForwardingMode On
New-HostedOutboundSpamFilterRule -Name "Approved-Forwarding" `
  -HostedOutboundSpamFilterPolicy "Approved-Forwarding" `
  -From "svc-ticketing@contoso.example"
Set-RemoteDomain -Identity Default -AutoForwardEnabled $false
```

2. **Google Workspace.** In Admin console > Apps > Google Workspace > Gmail > End User Access, turn off "Allow users to automatically forward incoming email to another address"; use routing rules for approved exceptions.
3. **Ensure auditing.** Confirm mailbox auditing is on by default and the unified audit log is enabled; extend retention where licensing allows.

```powershell
Get-OrganizationConfig | Format-List AuditDisabled
Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled
```

4. **Alert policies.** Enable the Microsoft Defender default alerts for suspicious forwarding and inbox rule creation, and add custom SIEM detections (section 8).
5. **Protect the session.** Apply phishing-resistant MFA, Conditional Access and token protection so rules cannot be created from stolen sessions (see AiTM document).
6. **Govern transport rules.** Restrict Exchange admin roles that can create mail flow and journal rules, and alert on `New-TransportRule` and `Set-TransportRule`.
7. **Business process.** Require call-back verification on known numbers for any change to vendor bank details, independent of mail.

### Phase 3 — Roll out

- **Pilot:** turn forwarding Off for one business unit and watch for NDRs reporting blocked forwarding; document exceptions.
- **Broad:** apply tenant-wide with the exceptions policy in place; communicate that personal forwarding is no longer allowed.
- **Enforce:** quarterly review of the exceptions list and existing rules.
- **Compatibility risks:** users forwarding to personal mail, shared mailboxes feeding vendors and legacy apps relying on forwarding will fail. **Rollback:** set `AutoForwardingMode Automatic` or add the sender to the exceptions policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Forwarding and rule inventory | Messaging team | S |
| Outbound and remote domain policy | Messaging team | S |
| Gmail forwarding settings | Workspace admin | S |
| SIEM detections and alert tuning | SOC / detection engineering | M |
| Payment verification process | Finance operations | M |
| Exceptions governance | Messaging team / security | S |

## 7. Verification and testing

- Read back policies and confirm `AutoForwardingMode` is Off on Default and `AutoForwardEnabled` is false on the Default remote domain.

```powershell
Get-HostedOutboundSpamFilterPolicy | Format-Table Name, AutoForwardingMode
Get-RemoteDomain Default | Format-List AutoForwardEnabled
```

- With a test mailbox, create a rule forwarding to an external test address; confirm the message is blocked with an NDR and that an alert fires.
- In Google Workspace, confirm the forwarding option is unavailable in a test user's Gmail settings.
- Run the Phase 1 export monthly and confirm no unapproved forwarding remains.

## 8. Detection and monitoring

**Log sources:** Microsoft 365 unified audit log (`OfficeActivity` or `CloudAppEvents` in Sentinel), Exchange message trace, Google Workspace Gmail and admin audit logs.

**Key signals:**
- `New-InboxRule`, `Set-InboxRule` or `UpdateInboxRules` with `ForwardTo`, `RedirectTo`, `DeleteMessage` or moves to RSS Feeds / Conversation History.
- `Set-Mailbox` with `ForwardingSmtpAddress` to an external domain.
- Rule names that are one or two characters or only punctuation.
- Rule creation from an IP or ASN not seen before for the user.

```kusto
OfficeActivity
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardingSmtpAddress",
                            "DeleteMessage", "RSS Feeds", "Conversation History")
| project TimeGenerated, UserId, Operation, ClientIP, Parameters
| order by TimeGenerated desc
```

**Expected false positives:** users organizing mail into folders, approved shared-mailbox forwarding, assistants managing executive mail, vacation forwarding to an internal colleague.

## 9. Incident response playbook

1. **Triage:** confirm the rule or forwarding, its creation time, client IP and user agent; correlate with sign-in logs for the same window.
2. **Contain:** remove the rule and forwarding, revoke sessions and refresh tokens, reset credentials and re-register MFA; block the external recipient address.
3. **Scope:** message trace for mail forwarded to the external address; check for mail sent from the mailbox, other mailboxes with similar rules, and OAuth grants.
4. **Eradicate:** remove any malicious OAuth apps, transport rules or delegated mailbox permissions found.
5. **Recover:** alert finance to pending payments involving the mailbox's counterparts, notify affected external parties, assess notification obligations for forwarded personal data.
6. **Lessons learned:** close the gap that allowed the initial access, confirm forwarding block coverage, update detections for new hiding patterns.

## 10. Implementation checklist

- [ ] Existing forwarding and inbox rules inventoried and cleaned
- [ ] Outbound spam policy `AutoForwardingMode Off` on Default
- [ ] Exceptions policy for approved senders only
- [ ] Default remote domain `AutoForwardEnabled $false`
- [ ] Gmail user automatic forwarding disabled
- [ ] Mailbox auditing and unified audit log confirmed on
- [ ] SIEM alert on forwarding, redirect, delete and hiding rules
- [ ] Alert on transport and journal rule changes
- [ ] Phishing-resistant MFA for mailbox access
- [ ] Out-of-band verification of payment detail changes
- [ ] Compromise runbook includes rule, forwarding and token cleanup

## 11. References

- Microsoft Learn — Configuring and controlling external email forwarding in Microsoft 365
- Microsoft Learn — Alert classification for suspicious inbox manipulation rules
- Microsoft Learn — Responding to a compromised email account
- Google Workspace Admin Help — Disable automatic forwarding
- MITRE ATT&CK T1114.003 and T1564.008
- CIS Microsoft 365 Foundations Benchmark (Exchange Online section)
- CISA SCuBA Exchange Online secure configuration baseline
