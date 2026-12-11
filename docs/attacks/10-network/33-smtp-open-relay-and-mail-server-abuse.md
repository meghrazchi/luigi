# SMTP open relay and mail server abuse

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Email spoofing](../17-other/06-email-spoofing.md), [Phishing](../12-social-engineering/01-phishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Email header injection](../08-web-application/32-email-header-injection.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md), [Password spraying](../09-authentication-session/03-password-spraying.md)
> **Standards:** CWE-284 / MITRE ATT&CK T1566, T1114.003, T1110.003 / RFC 5321, RFC 6409, RFC 5598

## 1. Summary

Mail server abuse covers attackers using your own mail infrastructure to send their mail: open relays that forward mail for anyone, anonymous internal relay connectors reachable from too many hosts, compromised mailbox or SMTP AUTH credentials used to blast spam and phishing, and web forms or applications that can be turned into mail cannons. Because the messages leave from your legitimate servers, they pass SPF and DKIM and inherit your domain's reputation, so the damage includes blocklisting of your mail, convincing internal phishing, and data leakage. This entry covers the server side; sender authentication for your domain (SPF, DKIM, DMARC) is covered in [Email spoofing](../17-other/06-email-spoofing.md). The control that matters most is a strict relay policy: relay only for authenticated users over TLS on the submission port and for a small, explicit list of internal sender IPs, with outbound rate limits and monitoring.

## 2. How the attack works

SMTP (RFC 5321) was designed for cooperative hosts; a server decides per message whether to accept mail for local recipients and whether to relay mail onward to other domains. Misconfigured relay decisions and weak submission controls are what attackers exploit.

In depth:
- **Open relay.** A server that accepts mail from any source to any external destination lets spammers and phishers launder mail through it. Classic open relays are rarer today, but they reappear through misconfigured appliances, test servers, printers/scanners with mail gateways, and cloud VMs with default MTA settings.
- **Over-broad internal relay.** Many organizations allow anonymous relay for applications, printers and monitoring systems. When the allowed range is an entire internal network (or `0.0.0.0/0` by mistake), any compromised internal host can send authenticated-looking mail as any internal user, which is a powerful phishing and BEC tool.
- **Credential abuse.** Stolen mailbox passwords, often obtained via password spraying against legacy SMTP AUTH or IMAP endpoints that do not support MFA, let attackers submit mail through your servers or cloud tenant. Outbound spam from a compromised account commonly triggers provider sending limits and blocklisting.
- **Application and form abuse.** Contact forms, "share this" features and notification services that let users control recipients or headers are used to send spam or phishing with your branding (see email header injection).
- **Reconnaissance.** SMTP `VRFY` and `EXPN` commands, and differing `RCPT TO` responses, reveal valid mailbox names for later spraying and phishing.
- **Server-side persistence.** Attackers with mailbox or admin access create forwarding or transport rules to silently copy mail outward (ATT&CK T1114.003).

Consequences include your IPs and domains landing on blocklists (disrupting legitimate business mail), highly credible phishing that passes all authentication checks, and incident costs from investigating misuse.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker finds SMTP service or stolen mailbox creds"] --> B1["Unauthenticated relay attempt to external domain"]
    A --> B2["Compromised internal host uses anonymous relay"]
    A --> B3["SMTP AUTH with sprayed or stolen password"]
    B1 --> C["Server accepts and relays mail"]
    B2 --> C
    B3 --> C
    C --> D["Spam and phishing sent with your reputation"]
    C --> E["Forwarding rules exfiltrate mail"]
    R["Relay only for authenticated or allowlisted senders"] -.blocks.-> B1
    N["Anonymous relay limited to named IPs and sender domains"] -.blocks.-> B2
    M["Disable legacy SMTP AUTH and require MFA"] -.blocks.-> B3
    L["Outbound rate limits and queue alerts"] -.blocks.-> D
    F["Block external auto-forwarding"] -.blocks.-> E
    C --> DET["Detect: queue growth, per-sender volume, relay denied logs"]
```

## 4. Threat model

- **Preconditions:** an MTA accepts relay from unauthenticated or overly broad sources; or SMTP AUTH is available without MFA and credentials are weak or stolen; or an application lets untrusted users control recipients.
- **Assets at risk / impact:** sending reputation of IPs and domains, deliverability of legitimate mail, trust of internal users and partners (phishing from real internal addresses), mailbox contents via forwarding, cloud tenant sending quotas.
- **Affected environments:** Postfix, Exim, Sendmail, Microsoft Exchange Server receive connectors, Exchange Online and Google Workspace SMTP relay services, mail-enabled appliances (MFPs, UPS, monitoring), application servers with local MTAs, cloud VMs, and transactional email services (API keys).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| MTA | Relay only for SASL-authenticated users and explicit `mynetworks` | Prevent | P1 |
| MTA | Submission on 587/465 with TLS and AUTH; no AUTH on port 25 | Prevent | P1 |
| MTA | Anonymous internal relay restricted to named host IPs | Prevent | P1 |
| Identity | Disable legacy SMTP AUTH; MFA and modern auth for mailboxes | Prevent | P1 |
| MTA | Disable `VRFY`/`EXPN`; uniform RCPT responses where feasible | Prevent | P2 |
| Network | Block outbound TCP 25 except from mail gateways | Prevent | P1 |
| Outbound | Per-sender rate limits and outbound spam filtering | Prevent/Detect | P2 |
| Tenant | Block automatic external forwarding by default | Prevent | P2 |
| Monitoring | Queue size, per-sender volume, blocklist monitoring | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every system that speaks SMTP: mail gateways, Exchange servers, app servers with local MTAs, appliances, cloud relays and transactional email accounts.
- Run an authorized, in-scope external open-relay test against each internet-facing MTA, and an internal test from a non-allowlisted subnet.
- Export relay configuration: Postfix `postconf mynetworks smtpd_relay_restrictions smtpd_recipient_restrictions`; Exchange receive connectors with `RemoteIPRanges` and permission groups.
- Check whether SMTP AUTH (basic auth) is still enabled for cloud mailboxes and which accounts use it.
- Check outbound TCP 25 egress from non-mail hosts at the firewall.
- Check your sending IPs and domains against major blocklists.

### Phase 2 — Implement

1. **Postfix relay policy.** Relay only for local networks you explicitly name and authenticated users; offer AUTH only after TLS on the submission port.

```text
# /etc/postfix/main.cf
mynetworks = 127.0.0.0/8 [::1]/128 10.30.5.10/32 10.30.5.11/32
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination
smtpd_recipient_restrictions = reject_unauth_pipelining, reject_non_fqdn_recipient, reject_unknown_recipient_domain
smtpd_helo_required = yes
disable_vrfy_command = yes
smtpd_tls_security_level = may
# no AUTH on port 25 (Postfix does not allow trailing comments)
smtpd_sasl_auth_enable = no
anvil_rate_time_unit = 60s
smtpd_client_message_rate_limit = 100
```

```text
# /etc/postfix/master.cf (submission service)
submission inet n - y - - smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_tls_auth_only=yes
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
```

2. **Exchange Server receive connectors.** Keep the default frontend connector for inbound mail only; create a dedicated relay connector scoped to specific application IPs, and review any connector granting anonymous relay rights.

```powershell
Get-ReceiveConnector | Select-Object Name, Bindings, RemoteIPRanges, PermissionGroups, AuthMechanism
# Narrow an existing relay connector to named hosts only
Set-ReceiveConnector "Internal App Relay" -RemoteIPRanges 10.30.5.10,10.30.5.11
# Find connectors where Anonymous Logon can relay to any recipient
Get-ReceiveConnector | Get-ADPermission |
  Where-Object { $_.ExtendedRights -like "*ms-Exch-SMTP-Accept-Any-Recipient*" -and $_.User -like "*ANONYMOUS LOGON*" } |
  Select-Object Identity, User
```

3. **Exchange Online / Microsoft 365.** Disable SMTP client authentication tenant-wide and enable it only for named service mailboxes that still need it; prefer an IP- or certificate-scoped inbound connector for application relay; block automatic external forwarding in the outbound spam policy.

```powershell
Set-TransportConfig -SmtpClientAuthenticationDisabled $true
Set-CASMailbox -Identity svc-scanner@contoso.com -SmtpClientAuthenticationDisabled $false
Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off
```

4. **Google Workspace.** In the SMTP relay service, allow only addresses in your domains, require SMTP authentication or restrict to specific IPs, and require TLS.
5. **Egress control.** Block outbound TCP 25 at the firewall for all hosts except the mail gateways, so compromised hosts and misconfigured apps cannot send mail directly.
6. **Applications.** Never let users set recipients, `From`, or headers on server-sent mail; use fixed templates, validated recipient lists and per-user/day rate limits; protect forms with bot controls.
7. **Outbound limits and filtering.** Apply per-sender message and recipient rate limits on gateways and enable outbound spam scanning so compromised accounts are throttled automatically.
8. **Sender authentication.** Keep SPF, DKIM and DMARC aligned so only your authorized relays can send for your domains (details in [Email spoofing](../17-other/06-email-spoofing.md)).

### Phase 3 — Roll out

- **Pilot:** narrow relay ranges on one MTA after logging which internal hosts actually relay (Postfix logs, Exchange protocol logs) for two weeks.
- **Broad:** migrate devices and applications to authenticated submission or dedicated relay connectors; disable SMTP AUTH tenant-wide with per-mailbox exceptions.
- **Enforce:** outbound port 25 block; configuration audits flag any relay range wider than /32 entries or anonymous accept-any-recipient grants.
- **Compatibility risks:** printers/scanners and legacy apps that only support anonymous SMTP on port 25, monitoring tools with hard-coded relays. **Rollback:** keep the previous connector or `mynetworks` value in configuration management for quick revert; add individual IPs rather than reopening subnets.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SMTP sender inventory | Messaging team | M |
| MTA relay hardening | Messaging team | S |
| Disable legacy SMTP AUTH and enforce MFA | Identity / M365 admin | M |
| Outbound port 25 egress block | Network security | S |
| Application mail hardening | Application developers | M |
| Monitoring and blocklist alerts | SOC / messaging team | S |

## 7. Verification and testing

- Authorized relay test from an external host and from a non-allowlisted internal host: `RCPT TO` an external domain returns `554 5.7.1 Relay access denied` (Postfix) or `550 5.7.54` (Exchange, unable to relay).
- `postconf -n` shows the expected `mynetworks`, `smtpd_relay_restrictions` and `disable_vrfy_command = yes`; submission requires TLS before AUTH is advertised.
- `Get-TransportConfig | Select SmtpClientAuthenticationDisabled` returns `True`; only listed mailboxes have overrides.
- Firewall test from a workstation: outbound TCP 25 to the internet is blocked.
- Application tests confirm user input cannot change recipients or headers.
- Your sending IPs and domains are absent from blocklists.

## 8. Detection and monitoring

**Log sources:** MTA logs (Postfix/Exim maillog, Exchange message tracking and SMTP protocol logs), Microsoft 365 message trace and unified audit log, Google Workspace email log search, firewall logs for TCP 25, blocklist monitoring services.

**Key signals:**
- Sudden spikes in messages or distinct external recipients per sender or per client IP.
- Mail queue growth with many deferred messages to external domains (a compromised account or relay).
- Bursts of `Relay access denied` from a single source (relay probing) or SMTP AUTH failures (spraying).
- New inbox forwarding or transport rules to external addresses; restricted-sender events in Microsoft 365.

```spl
index=mail sourcetype=postfix_syslog "status=sent"
| rex "from=<(?<sender>[^>]+)>"
| rex "to=<[^@]+@(?<rcpt_domain>[^>]+)>"
| where NOT match(rcpt_domain, "(?i)contoso\.com$")
| bin _time span=15m
| stats count AS msgs dc(rcpt_domain) AS domains BY _time sender
| where msgs > 200 OR domains > 50
```

**Expected false positives:** newsletters and bulk notifications from approved systems, quarter-end invoice runs, mailing-list expansion, and legitimate migrations.

## 9. Incident response playbook

1. **Triage:** identify the sending path (open relay, internal relay host, or authenticated account), the volume, recipients and content.
2. **Contain:** close the relay or remove the IP from the relay allowlist; block or disable the compromised account and revoke sessions; purge queued malicious messages.
3. **Eradicate:** reset credentials and enforce MFA; remove malicious forwarding and transport rules; clean the compromised internal host or application.
4. **Recover:** request delisting from blocklists after the cause is fixed; notify recipients or partners if phishing was sent from your domain; monitor deliverability.
5. **Lessons learned:** tighten relay scope, retire legacy SMTP AUTH exceptions, and lower outbound rate limits where abuse went unnoticed.

## 10. Implementation checklist

- [ ] All SMTP-sending systems inventoried
- [ ] No open relay externally or internally (authorized test passed)
- [ ] Anonymous relay limited to named host IPs on a dedicated connector
- [ ] Submission on 587/465 with TLS-only AUTH; no AUTH on port 25
- [ ] Legacy SMTP AUTH disabled tenant-wide with named exceptions
- [ ] MFA enforced for all mailboxes
- [ ] `VRFY`/`EXPN` disabled
- [ ] Outbound TCP 25 blocked except from mail gateways
- [ ] Per-sender outbound rate limits and outbound spam filtering enabled
- [ ] Automatic external forwarding blocked by default
- [ ] Alerts on volume spikes, queue growth and relay probing
- [ ] Blocklist monitoring for sending IPs and domains

## 11. References

- RFC 5321 Simple Mail Transfer Protocol; RFC 6409 Message Submission for Mail; RFC 8314 Cleartext Considered Obsolete (use of TLS for email submission)
- RFC 2505 Anti-Spam Recommendations for SMTP MTAs
- Postfix documentation: SMTP relay and access control (`smtpd_relay_restrictions`), SASL and TLS howtos
- Microsoft Learn: Receive connectors in Exchange Server; Enable or disable SMTP AUTH in Exchange Online; Configure outbound spam policies
- Google Workspace Admin Help: SMTP relay service settings
- M3AAWG Best Common Practices for outbound abuse and mailbox provider guidance
- CIS Controls v8 — Control 9 Email and Web Browser Protections
