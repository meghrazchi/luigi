# QR code phishing (quishing)

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Smishing](../12-social-engineering/05-smishing.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [Mobile device management gaps](../20-mobile/10-mobile-device-management-gaps.md)
> **Standards:** MITRE ATT&CK T1566.001 / T1566.002 / CAPEC-98

## 1. Summary

QR code phishing ("quishing") hides a phishing URL inside a QR code — in an email body, a PDF attachment, a parking meter sticker or a printed flyer — so the victim scans it with a personal phone and lands on a credential or payment harvesting page. It works because the URL is an image that many mail filters did not decode, and because the phone that opens it usually sits outside corporate web filtering and endpoint protection. The control that matters most is making stolen credentials useless off-device: phishing-resistant MFA plus Conditional Access that requires a compliant or managed device for corporate sign-ins.

## 2. How the attack works

The attacker encodes a malicious URL as a QR code and delivers it in a context that prompts the victim to scan it — "re-validate your MFA", "review the shared document", "pay your parking fine", "your package is held".

In depth:
- **Email quishing.** The QR code is embedded as an inline image or inside a PDF/DOCX attachment with little or no other text, so there is no clickable link for URL rewriting (Safe Links) to inspect. Lures commonly impersonate Microsoft 365 MFA re-registration, DocuSign, HR benefits or payroll notices.
- **Device hop.** Scanning moves the session from a managed laptop to an unmanaged phone. The phone often has no secure web gateway, no EDR and a small screen that hides the full URL, so lookalike domains are hard to spot.
- **AiTM back end.** Many quishing campaigns land on adversary-in-the-middle kits that proxy the real sign-in page and capture both the password and the session cookie, defeating push and OTP MFA.
- **Evasion layers.** Redirect chains through trusted services (open redirects, URL shorteners, cloud storage), CAPTCHA gates and geo or user-agent filtering keep sandboxes from reaching the final page. Some campaigns split the QR code into two images or render it with text characters to defeat image decoders.
- **Physical quishing.** Stickers placed over legitimate QR codes on parking meters, restaurant tables or EV chargers redirect to fake payment pages.

Quishing rose sharply from 2023 as attackers adapted to improved link scanning. It matters because it targets the weakest seam in most programs: personal mobile devices reaching corporate identity providers.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Email or poster with QR code lure"] --> B["Victim scans with phone"]
    B --> C["Redirect chain to phishing page"]
    C --> D["Credentials and session token captured"]
    D --> E["Attacker signs in to M365 or SSO"]
    E --> F["Mailbox access, BEC, data theft"]
    M["Mail filter with QR decoding and image analysis"] -.blocks.-> A
    U["User training: never scan codes in email to sign in"] -.blocks.-> B
    W["Mobile web protection and DNS filtering"] -.blocks.-> C
    P["Phishing-resistant MFA"] -.blocks.-> D
    CA["Conditional Access: compliant device required"] -.blocks.-> E
    A --> D1["Detect: QR URL in EmailUrlInfo"]
    E --> D2["Detect: risky sign-in from new device after QR mail"]
```

## 4. Threat model

- **Preconditions:** users receive external email or encounter printed codes; mail filtering does not decode QR images (or the code is in an attachment it skips); corporate sign-in is possible from unmanaged devices; MFA methods are phishable (password + push, SMS, OTP).
- **Assets at risk / impact:** M365/Google Workspace and SSO accounts, mailbox contents, OAuth tokens, payment card data (physical quishing), and follow-on BEC or internal phishing from the compromised mailbox.
- **Affected environments:** any email platform; Microsoft Entra ID, Okta and Google identities; BYOD mobile fleets; public-facing locations with printed QR codes (car parks, stores, events).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Phishing-resistant MFA (FIDO2/passkeys, Windows Hello for Business, certificate-based auth) | Prevent | P1 |
| Identity | Conditional Access requiring compliant or hybrid-joined device for corporate apps | Prevent | P1 |
| Email | Mail filter with QR code extraction from body and attachments (Defender for Office 365, other SEG) | Prevent/Detect | P1 |
| Email | Quarantine or banner for external mail that is image-only with a QR code and MFA/credential keywords | Prevent | P2 |
| Mobile | Mobile threat defense / web protection on managed phones (Defender for Endpoint on iOS/Android) | Prevent | P2 |
| Network | Protective DNS for newly registered and lookalike domains | Prevent | P2 |
| People | Training and simulations including QR lures; easy "report phish" button | Prevent | P2 |
| Physical | Tamper-evident QR signage and periodic inspection of public codes | Prevent | P3 |
| Monitoring | Hunting for QR-sourced URLs and risky sign-ins | Detect | P1 |
| Response | Session revocation and mailbox rule review playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Confirm whether your mail filter decodes QR codes in message bodies, inline images and PDF/Office attachments; check vendor release notes rather than assuming.
- Pull sign-in logs for the last 30 days and measure how many successful corporate sign-ins come from unmanaged or unknown mobile devices.
- Inventory MFA methods in use (Entra "Authentication methods activity" report, Okta factor reports) and the share of users with only phishable factors.
- Review recent user-reported phish for image-only messages and QR attachments.
- List physical locations where the organization publishes QR codes (payment, menus, signage).

### Phase 2 — Implement

1. **Require phishing-resistant MFA for sensitive apps and admins.** In Entra ID, create Conditional Access with the built-in **Phishing-resistant MFA** authentication strength; in Okta, use authentication policies requiring phishing-resistant authenticators (FastPass, FIDO2).
2. **Block corporate access from unmanaged phones.** Require **Require device to be marked as compliant** (or app protection policy for mobile apps) so a password and token captured on a phone cannot be replayed from attacker infrastructure.

```json
{
  "displayName": "CA - Require compliant device for M365",
  "state": "enabledForReportingButNotEnforced",
  "conditions": {
    "users": { "includeUsers": ["All"], "excludeGroups": ["<break-glass-group-id>"] },
    "applications": { "includeApplications": ["Office365"] },
    "clientAppTypes": ["all"]
  },
  "grantControls": {
    "operator": "OR",
    "builtInControls": ["compliantDevice", "domainJoinedDevice"]
  }
}
```

3. **Turn on QR-aware mail protection.** In Defender for Office 365, keep Safe Links and Safe Attachments policies (Standard/Strict preset security policies) applied to all recipients; QR code URLs extracted from messages appear in `EmailUrlInfo` with `UrlLocation == "QRCode"`. For other gateways, enable the vendor's image/QR analysis feature.
4. **Flag image-only external mail with credential lures.** An Exchange Online transport rule can prepend a warning when external mail mentions MFA or password re-validation.

```powershell
New-TransportRule -Name "Warn - external MFA re-validation lure" `
  -FromScope NotInOrganization `
  -SubjectOrBodyContainsWords "scan the QR","MFA","2FA","re-authenticate","password expires" `
  -ApplyHtmlDisclaimerLocation Prepend `
  -ApplyHtmlDisclaimerText "<p><b>Caution:</b> IT never asks you to scan a QR code to sign in.</p>" `
  -ApplyHtmlDisclaimerFallbackAction Wrap
```

5. **Protect managed phones.** Deploy Defender for Endpoint (or another MTD) to enrolled iOS/Android devices with web protection enabled, and protective DNS for all corporate Wi-Fi.
6. **Train for the pattern.** Teach one rule: IT never asks you to scan a QR code to sign in or reset MFA. Include QR lures in phishing simulations (Attack simulation training supports QR code payloads).
7. **Physical codes.** Use tamper-evident printing, include the destination domain in text beside the code, and inspect public codes on a schedule.

### Phase 3 — Roll out

- **Pilot:** run the compliant-device Conditional Access policy in report-only mode for two weeks and review the "Report-only" results to find BYOD users who would be blocked.
- **Broad:** offer app protection policies (MAM) for BYOD users of Outlook and Teams, then enforce; enforce phishing-resistant MFA for admins first, then finance and executives, then everyone.
- **Enforce:** move policies from report-only to On; keep the transport rule warning for external mail.
- **Compatibility risks:** blocking unmanaged devices affects contractors and kiosk users; legacy apps may not support compliant-device checks. **Rollback:** switch the policy back to report-only; keep break-glass accounts excluded.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Conditional Access and authentication strengths | Identity team | M |
| Mail filter QR configuration and transport rule | Messaging team | S |
| Mobile threat defense rollout | Endpoint / mobility team | M |
| Training and QR simulations | Security awareness | S |
| Hunting queries and alerts | SOC / detection engineering | S |
| Physical QR signage controls | Facilities | S |

## 7. Verification and testing

- **Conditional Access:** use the Entra **What If** tool for a test user on an unmanaged iOS device; expect the compliant-device policy to apply and block.
- **MFA strength:** confirm a test account in the pilot group cannot complete sign-in with password + push only.
- **Mail filter:** in an authorized simulation (Attack simulation training or your vendor's test feature), send a QR payload and confirm the URL is extracted and visible in message trace or `EmailUrlInfo`.
- **Transport rule:** send a benign external test message containing the trigger words and verify the warning banner.
- **Mobile protection:** from a managed test phone, browse to the vendor's documented test URL for web protection and confirm the block page.

## 8. Detection and monitoring

**Log sources:** Defender for Office 365 (`EmailEvents`, `EmailUrlInfo`, `UrlClickEvents`), Entra ID sign-in logs, Okta System Log, mobile threat defense alerts, user-reported phish mailbox.

**Key signals:**
- Inbound external messages whose only URL comes from a QR code, especially with MFA, payroll or document-share subjects.
- A recipient of such a message signing in shortly after from a new device, new ASN or anonymizing infrastructure.
- New inbox rules or MFA method registration right after the suspicious sign-in.

```kql
let qrMail = EmailUrlInfo
    | where Timestamp > ago(1d) and UrlLocation == "QRCode"
    | join kind=inner (EmailEvents
        | where EmailDirection == "Inbound" and DeliveryAction == "Delivered")
        on NetworkMessageId
    | project MailTime = Timestamp, Recipient = tolower(RecipientEmailAddress),
              SenderFromAddress, Subject, UrlDomain;
qrMail
| join kind=inner (AADSignInEventsBeta
    | where Timestamp > ago(1d) and ErrorCode == 0
    | project SignInTime = Timestamp, Recipient = tolower(AccountUpn),
              IPAddress, DeviceName, IsManaged, Country)
    on Recipient
| where SignInTime between (MailTime .. MailTime + 2h) and IsManaged != 1
| project MailTime, SignInTime, Recipient, SenderFromAddress, Subject, UrlDomain, IPAddress, Country
```

**Expected false positives:** legitimate QR codes in event invitations, marketing newsletters and vendor invoices; users who genuinely sign in from personal phones after reading mail.

## 9. Incident response playbook

1. **Triage:** identify all recipients of the campaign (same sender, subject or QR destination domain) and who signed in afterwards; check `UrlClickEvents` and proxy/DNS logs where available.
2. **Contain:** purge the messages from mailboxes (Threat Explorer / Content search purge); block the sender and destination domains; for affected users, reset passwords and **revoke sessions** (Entra "Revoke sessions" / `Revoke-MgUserSignInSession`, Okta "Clear user sessions").
3. **Eradicate:** remove attacker-added MFA methods, inbox rules, forwarding and OAuth app consents; check for new devices registered to the user.
4. **Recover:** re-enroll the user with a phishing-resistant method; review mailbox audit logs for data accessed or sent; warn contacts if internal phishing was sent from the account.
5. **Lessons learned:** add the lure to simulations, tune filters for the template, and track how many affected users lacked compliant-device enforcement.

## 10. Implementation checklist

- [ ] Phishing-resistant MFA required for admins, finance and executives
- [ ] Conditional Access requires compliant device or app protection for corporate apps
- [ ] Mail filter confirmed to decode QR codes in bodies and attachments
- [ ] Safe Links and Safe Attachments (or equivalent) applied to all users
- [ ] Transport rule warns on external MFA re-validation lures
- [ ] Mobile threat defense with web protection on managed phones
- [ ] Protective DNS blocks newly registered and lookalike domains
- [ ] QR lures included in phishing simulations and training
- [ ] Hunting query for QR-sourced URLs joined with sign-ins scheduled
- [ ] Playbook covers message purge, session revocation and MFA method review
- [ ] Public-facing QR codes inspected and tamper-evident

## 11. References

- CISA — Phishing Guidance: Stopping the Attack Cycle at Phase One
- Microsoft Learn — Conditional Access authentication strengths
- Microsoft Learn — Microsoft Defender for Office 365 Safe Links and Safe Attachments
- Microsoft Learn — Advanced hunting schema: EmailUrlInfo table
- FTC consumer alert on QR code scams
- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management
- MITRE ATT&CK T1566 Phishing
