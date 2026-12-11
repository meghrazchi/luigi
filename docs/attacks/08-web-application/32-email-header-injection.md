# Email header injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [CRLF injection and response splitting](../08-web-application/25-crlf-injection-and-response-splitting.md), [OS command injection](../08-web-application/09-os-command-injection.md), [Phishing](../12-social-engineering/01-phishing.md), [Email spoofing](../17-other/06-email-spoofing.md), [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md)
> **Standards:** CWE-93 / CAPEC-134 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Email header injection occurs when an application places user input (a name, email address or subject) into the headers of an outgoing message without rejecting line breaks, so the input adds new headers such as extra `Bcc` recipients or replaces the body. It turns contact forms, invitations and "share this" features into open spam and phishing relays that send from the organization's trusted, SPF/DKIM-aligned infrastructure. The control that matters most is using a mail library that builds headers structurally and rejects CR/LF, combined with strict validation of addresses and a fixed recipient for contact forms.

## 2. How the attack works

Internet mail (RFC 5322) separates headers with CRLF and ends the header block with an empty line. If an application builds the header block by concatenating strings — for example passing user text as the `From`, `Reply-To` or `Subject` header to PHP `mail()` or writing raw SMTP lines — a carriage return or line feed in the input starts a new header.

In depth:
- **Recipient injection.** Additional `To`, `Cc` or `Bcc` headers make the form send messages to arbitrary addresses, turning it into a spam relay.
- **Body and MIME injection.** An empty line ends the headers early, so injected text becomes the body; injected `Content-Type` headers can add HTML or attachments.
- **Sender spoofing.** Overriding `From` or `Reply-To` makes messages appear to come from trusted staff, and because they leave the organization's real mail servers they pass SPF, DKIM and DMARC.
- **Command-line variants.** PHP `mail()` passes its fifth argument to the local sendmail binary; unsanitized values there have historically led to argument injection and file writes, which is why that parameter must never contain user input.
- **SMTP command injection.** Code that speaks SMTP directly and writes user input into `MAIL FROM`/`RCPT TO` lines can be made to issue extra SMTP commands.

Impact is primarily abuse of the sender's reputation: blocklisting of mail servers, phishing of customers from a legitimate domain, and cost or quota exhaustion on transactional email providers.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits form with line breaks in a field"] --> B["App concatenates input into mail headers"]
    B --> C["Mail transfer agent parses extra headers"]
    C --> D["Message sent to attacker-chosen recipients"]
    D --> E["Spam or phishing from trusted domain"]
    V["Reject CR and LF and validate addresses"] -.blocks.-> A
    L["Structured mail library API"] -.blocks.-> B
    F["Fixed recipient and server-side templates"] -.blocks.-> C
    R["Rate limits and CAPTCHA on public forms"] -.blocks.-> D
    C --> D1["Outbound recipient-count anomalies"]
    E --> D2["Bounce, complaint and blocklist alerts"]
```

## 4. Threat model

- **Preconditions:** user input reaches a header value or the SMTP envelope; the code or library does not reject CR/LF; the feature is reachable by unauthenticated or low-trust users; outbound mail is sent from the organization's reputable infrastructure.
- **Assets at risk / impact:** sending-domain and IP reputation, customer trust (phishing from a genuine domain), email provider quotas and costs, confidentiality if internal messages can be redirected via `Bcc`.
- **Affected environments:** contact, feedback, invite, "email a friend", password reset and notification features; PHP `mail()`, Python `smtplib` with hand-built messages, Java/Jakarta Mail, .NET `System.Net.Mail`/MailKit, Node `nodemailer`; transactional email APIs fed raw headers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Use structured mail APIs that reject CR/LF in header values | Prevent | P1 |
| Code | Validate addresses with a parser; reject `\r`, `\n` and multiple addresses | Prevent | P1 |
| Design | Contact forms send to a fixed internal recipient; user address only in body or validated `Reply-To` | Prevent | P1 |
| Code | Never pass user input to sendmail arguments (PHP `mail()` fifth parameter) | Prevent | P1 |
| Abuse | Rate limits, CAPTCHA and authentication on public mail features | Prevent | P2 |
| Mail infra | Outbound relay limits on recipients per message and per sender | Prevent | P2 |
| Mail infra | SPF, DKIM, DMARC on sending domains; separate subdomain for transactional mail | Detect | P2 |
| Monitoring | Alerts on outbound volume, recipient count, bounces and complaints | Detect | P2 |
| Response | Suspend feature and provider key; delisting playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every code path that sends mail: grep for `mail(`, `smtplib`, `SmtpClient`, `MimeMessage`, `nodemailer`, `sendmail`, and calls to transactional email SDKs.
- For each, trace which header values (From, Reply-To, To, Subject, display names) and envelope values come from users.
- Flag any raw-header construction (string templates containing `\r\n`, `additional_headers` built from input) and any use of PHP `mail()` with a fifth parameter.
- Review outbound relay and email-provider settings: per-message recipient limits, rate limits, suppression lists, alerting.

### Phase 2 — Implement

1. **Use structured message objects.** Python's `email.message.EmailMessage` with the default policy raises `ValueError` if a header value contains CR or LF.

```python
from email.message import EmailMessage
from email.headerregistry import Address
import smtplib

def send_contact(name: str, reply_to: str, subject: str, body: str) -> None:
    for v in (name, reply_to, subject):
        if "\r" in v or "\n" in v:
            raise ValueError("line breaks not allowed in header fields")
    msg = EmailMessage()
    msg["From"] = Address("Website", "noreply", "example.com")
    msg["To"] = "support@example.com"            # fixed recipient
    msg["Reply-To"] = Address(display_name=name, addr_spec=reply_to)
    msg["Subject"] = subject[:150]
    msg.set_content(body)
    with smtplib.SMTP("smtp.internal.example.com", 587) as s:
        s.starttls()
        s.send_message(msg)
```

2. **Validate addresses with a parser,** not a regex, and require exactly one address.

```java
// Jakarta Mail: strict parsing, single address only
InternetAddress[] parsed = InternetAddress.parse(userEmail, true);
if (parsed.length != 1 || userEmail.matches(".*[\\r\\n].*")) {
    throw new IllegalArgumentException("invalid address");
}
parsed[0].validate();
message.setReplyTo(parsed);
message.setRecipient(Message.RecipientType.TO, new InternetAddress("support@example.com"));
```

3. **PHP:** prefer a maintained library (Symfony Mailer, PHPMailer) over `mail()`; if `mail()` must stay, never place user input in `additional_headers` or `additional_params`, and validate with `filter_var($email, FILTER_VALIDATE_EMAIL)` plus an explicit CR/LF rejection.
4. **Fixed recipients:** contact and feedback forms always send to a configured internal address; "email a friend" features should be removed or restricted to authenticated users with strict rate limits.
5. **Server-side templates:** keep subject and body templates on the server and insert user text only into the body, HTML-escaped where the body is HTML.
6. **Abuse controls:** per-IP and per-account rate limits, CAPTCHA on anonymous forms, and outbound limits at the relay or provider (maximum recipients per message, messages per minute).
7. **Sending domain hygiene:** send transactional mail from a dedicated subdomain with SPF, DKIM and DMARC so abuse is contained and visible in DMARC reports.

### Phase 3 — Roll out

- **Pilot:** ship validation in log-only mode on the highest-traffic forms to measure how many legitimate submissions contain line breaks (usually only in the body, which is fine).
- **Broad:** migrate all senders to structured APIs; enforce validation and rate limits.
- **Enforce:** add SAST rules that fail on raw header concatenation and on PHP `mail()` with user-controlled headers.
- **Compatibility risks:** internationalized addresses and display names need RFC 2047/6532-aware libraries; overly strict regexes reject valid users. **Rollback:** keep validation behind a flag, but never revert to raw concatenation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Mail-sending code inventory | AppSec | S |
| Migrate to structured mail APIs and validation | Application developers | M |
| Form redesign with fixed recipients | Product / application developers | S |
| Relay and provider rate limits | Messaging / IT operations | S |
| SPF, DKIM, DMARC for sending subdomain | Messaging / DNS team | M |
| Outbound abuse monitoring | SOC | S |

## 7. Verification and testing

- **Unit tests:** submit header fields containing `\r`, `\n` and encoded variants and assert the request is rejected and no message is queued; submit multiple comma-separated addresses and assert rejection.

```python
import pytest

@pytest.mark.parametrize("bad", ["a@example.com\nX: y", "a@example.com\r\n", "Name\rX"])
def test_header_fields_reject_line_breaks(bad, outbox):
    with pytest.raises(ValueError):
        send_contact(name=bad, reply_to="a@example.com", subject="hi", body="text")
    assert outbox == []
```

- **Recipient test:** inspect captured messages in a test SMTP sink (for example MailHog or a mock provider) and assert the only envelope recipient is the configured address.
- **Static analysis:** Semgrep rule flags `mail(` with non-constant headers and string-built headers.
- **Config check:** confirm provider/relay recipient limits and rate limits are active; DMARC record published with reporting.
- **Authorized testing:** in-scope DAST in staging, with outbound mail captured by a sink, not delivered.

## 8. Detection and monitoring

**Log sources:** MTA logs (Postfix, Exchange message tracking), transactional email provider event webhooks, application logs for validation failures, DMARC aggregate reports, blocklist monitoring.

**Key signals:**
- Messages from web application senders with more than one envelope recipient or recipients outside expected domains.
- Spikes in outbound volume, bounces or spam complaints from the application sender.
- Validation failures for line breaks in header fields from the same source.

```kql
// Exchange Online / Defender for Office 365 outbound from the app sender
EmailEvents
| where EmailDirection == "Outbound"
| where SenderFromAddress == "noreply@example.com"
| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress)
    by bin(Timestamp, 15m)
| where Recipients > 50
```

**Expected false positives:** legitimate notification bursts (newsletters, incident notices), marketing campaigns sharing the sender, and bulk password resets after a forced reset.

## 9. Incident response playbook

1. **Triage:** confirm abuse from MTA/provider logs — recipient counts, destinations, subjects — and identify the vulnerable form or endpoint.
2. **Contain:** disable the form or feature, rotate or suspend the email provider API key used, and purge queued messages.
3. **Scope:** list all abusive messages sent, their recipients and content; check whether internal mailboxes were targeted or `Bcc`ed.
4. **Eradicate:** deploy structured header construction and validation; add regression tests and SAST rules.
5. **Recover:** request delisting from blocklists, warm reputation back up, and warn customers if phishing was sent in the organization's name.
6. **Lessons learned:** add per-sender outbound limits and alerting, and include all mail-sending features in threat modeling.

## 10. Implementation checklist

- [ ] All mail-sending code paths inventoried
- [ ] Structured mail APIs used; no raw header concatenation
- [ ] CR and LF rejected in every user-supplied header field
- [ ] Addresses validated with a parser and limited to one
- [ ] Contact forms send to fixed internal recipients
- [ ] No user input in PHP `mail()` additional headers or parameters
- [ ] Rate limits and CAPTCHA on anonymous mail features
- [ ] Relay/provider limits on recipients per message and per minute
- [ ] SPF, DKIM, DMARC on the transactional sending subdomain
- [ ] Alerts on outbound volume, recipients, bounces and complaints
- [ ] Unit tests cover line-break and multi-address inputs

## 11. References

- MITRE CWE-93: Improper Neutralization of CRLF Sequences ('CRLF Injection')
- MITRE CAPEC-134: Email Injection
- OWASP Web Security Testing Guide — Testing for IMAP SMTP Injection (WSTG-INPV-10)
- OWASP Input Validation Cheat Sheet (email address validation)
- RFC 5322 — Internet Message Format
- RFC 5321 — Simple Mail Transfer Protocol
- PHP manual — `mail()` function security notes
- Python documentation — `email.message.EmailMessage` and `email.policy`
- M3AAWG Sender Best Common Practices
