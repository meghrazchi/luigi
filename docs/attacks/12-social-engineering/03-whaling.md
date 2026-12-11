# Whaling

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Vishing](../12-social-engineering/04-vishing.md), [Email spoofing](../17-other/06-email-spoofing.md)
> **Standards:** MITRE ATT&CK T1566 (Phishing), T1656 (Impersonation), T1583.001 (Acquire Infrastructure: Domains)

## 1. Summary
Whaling is spear phishing aimed at — or impersonating — executives, to gain high-value access or to pressure staff into authorizing fraudulent transfers. The authority gradient discourages employees from questioning an "urgent, confidential" request from the top. The control that matters most is **payment approval workflows enforced in the ERP that no one, including executives, can bypass**, complemented by impersonation detection and hardened executive accounts.

## 2. How the attack works
Spear phishing aimed at executives for high-value access or to authorize fraudulent transfers.

By impersonating a senior leader (display-name spoofing, lookalike domains, or a genuinely compromised executive mailbox), attackers pressure staff to bypass process: "urgent, confidential wire — don't discuss with anyone". The authority gradient discourages questioning. Executives themselves are also targeted directly because their accounts carry broad access and approval rights; their assistants and delegates are an indirect route.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Register lookalike domain or spoof exec display name"] --> A2["Urgent confidential request to finance or assistant"]
    A2 --> A3["Staff bypasses process under pressure"]
    A3 --> A4["Fraudulent payment or data release"]
    B1["Phish the executive directly"] --> B2["Executive mailbox compromised"]
    B2 --> A2
    C1["Typosquat monitoring and defensive registration"] -.blocks.-> A1
    C2["Transport rule tags external mail using exec names"] -.blocks.-> A2
    C3["ERP maker-checker, dual approval, callback, hold"] -.blocks.-> A4
    C4["FIDO2 keys and compliant device for execs and assistants"] -.blocks.-> B2
    D1["Detect: impersonation and transport-rule hits"] -.detects.-> A2
    D2["Detect: delegate and permission grants"] -.detects.-> B2
```

## 4. Threat model
- **Preconditions:** executive names and reporting lines public; payments releasable by one person or with executive exceptions; executives using weaker MFA or unmanaged devices.
- **Assets at risk / impact:** large financial transfers, M&A and strategic data, executive mailboxes and calendars, reputation.
- **Affected environments:** email, ERP/AP systems (SAP, Oracle, NetSuite), executive mobile devices, delegated mailboxes.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Finance | ERP maker-checker, dual approval above threshold, hold + verified callback on bank changes, no exec exception | Prevent | P1 |
| Email | Impersonation protection for exec display names; transport rule tagging external exec-name mail | Prevent/Detect | P1 |
| Brand | Typosquat monitoring (e.g., dnstwist on own brand), defensive registration | Prevent | P2 |
| Identity | FIDO2 keys and compliant-device CA for execs and assistants | Prevent | P1 |
| Identity | Regular mailbox delegation audits | Detect | P2 |
| People | Executive-specific training | Prevent | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Map ERP payment workflows: can one user create and release a payment? Are there executive overrides?
- List executives, assistants, and all mailbox delegates/permissions.
- Run a typosquat permutation scan against your own brand domains to see registered lookalikes.

### Phase 2 — Implement
1. **Protect executive identities in mail.** Use impersonation protection, monitor for typosquats with permutation tools such as dnstwist run against your own brand, and defensively register common variants.
```bash
# Defensive brand monitoring - your own domain only
dnstwist --registered --format csv example.com > lookalikes-$(date +%F).csv
```
2. **Payment controls in the ERP (SAP, Oracle, NetSuite):** maker-checker approval, dual approval above a threshold, and a hold period plus verified callback for any vendor bank-detail change. No executive exception — document that the CEO cannot waive it.
3. **Harden executive accounts.** Give executives and their assistants FIDO2 keys and compliant-device Conditional Access; audit mailbox delegation regularly.
```powershell
Get-Mailbox -Filter "CustomAttribute1 -eq 'Executive'" | ForEach-Object {
  Get-MailboxPermission $_.Identity | Where-Object { $_.User -notlike "NT AUTHORITY*" -and -not $_.IsInherited }
  Get-MailboxFolderPermission "$($_.Identity):\Calendar"
}
```
4. **Mail-flow rule** that flags external mail whose display name matches an executive.
```powershell
New-TransportRule -Name "External sender using exec name" -FromScope NotInOrganization `
  -HeaderMatchesMessageHeader From -HeaderMatchesPatterns "Jane Doe","John Roe" `
  -PrependSubject "[EXTERNAL - VERIFY] " -SetAuditSeverity Medium
```
5. **Executive training:** short briefings on whaling and their role in never asking staff to bypass process.

### Phase 3 — Roll out
- **Pilot:** transport rule in audit (`-Mode Audit`) to measure hits from legitimate external namesakes.
- **Broad:** enforce tagging; issue FIDO2 keys to the executive team and assistants.
- **Enforce:** ERP workflow changes after Finance sign-off. Rollback: transport rule disable. Risk: slower urgent payments — define a documented emergency path that still requires two people.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| ERP payment controls | CFO / finance systems | M |
| Impersonation and transport rules | Messaging team | S |
| Typosquat monitoring and registrations | Brand protection / legal | S |
| Executive FIDO2 and CA | Identity team | S |
| Delegation audits | Messaging / IAM | S |

## 7. Verification and testing
- Send a test message from an external test mailbox using an executive's display name and confirm it gets tagged.
- Review the ERP workflow configuration to confirm no single user can create and release a payment; test in a non-production client.
- Confirm executives' sign-in logs show FIDO2 and compliant devices only.
- Run an authorized, pre-approved tabletop where finance receives a simulated urgent executive request and follows the callback procedure.

## 8. Detection and monitoring
**Log sources:** mail transport and impersonation logs, ERP audit logs, unified audit log.
```kql
OfficeActivity
| where Operation in ("Add-MailboxPermission","Add-MailboxFolderPermission","Set-Mailbox")
| where Parameters has_any ("FullAccess","SendAs","GrantSendOnBehalfTo","Editor","Delegate")
| where OfficeObjectId in~ (_GetWatchlist('Executives') | project SearchKey)
| project TimeGenerated, UserId, Operation, OfficeObjectId, Parameters
```
**Key signals:** transport-rule and impersonation hits, payment-change exceptions in ERP audit logs, new mailbox delegate or permission grants (`Add-MailboxPermission`, `Add-MailboxFolderPermission`), newly registered lookalike domains.
**False positives:** new assistants being granted access, external contacts sharing an executive's name.

## 9. Incident response playbook
1. **Triage:** establish whether money moved or data was released, and whether the executive's mailbox is compromised or only spoofed.
2. **Contain:** if a transfer occurred, contact the bank immediately to recall/freeze funds and report to law enforcement; revoke sessions and reset the executive's credentials if compromised.
3. **Eradicate:** remove rogue delegates, rules, and consents; take down lookalike domains via registrar abuse processes.
4. **Recover:** reconcile accounts; notify affected partners.
5. **Lessons learned:** brief finance and executives on the exact lure; close any workflow exceptions used.

## 10. Implementation checklist
- [ ] ERP maker-checker and dual approval above threshold
- [ ] Bank-detail change hold + verified callback, no executive exception
- [ ] Impersonation protection lists all executives
- [ ] Transport rule tags external exec-name mail
- [ ] Typosquat monitoring scheduled; key variants registered
- [ ] Executives and assistants on FIDO2 + compliant device
- [ ] Quarterly mailbox delegation audit
- [ ] Delegation-change alert in SIEM
- [ ] Bank recall contacts in IR runbook

## 11. References
- FBI IC3: Business Email Compromise public service announcements
- Microsoft Defender for Office 365: Anti-phishing policies; Exchange Online mail flow rules
- NIST SP 800-53 Rev. 5: AC-5 (Separation of Duties)
- dnstwist project documentation
- CISA: Phishing Guidance: Stopping the Attack Cycle at Phase One
