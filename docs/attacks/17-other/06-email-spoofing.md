# Email spoofing

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Whaling](../12-social-engineering/03-whaling.md)
> **Standards:** CWE-290 (Authentication Bypass by Spoofing) / CWE-345 / MITRE ATT&CK T1566 (Phishing), T1656 (Impersonation) / CAPEC-98 (Phishing) / RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC)

## 1. Summary

SMTP lets any sender claim any "From" address, so without enforced sender authentication anyone can send mail that appears to come from your domain. Attackers use this for phishing and business email compromise, and use lookalike domains or display-name tricks to get past weak checks. The control that matters most is publishing and enforcing SPF, DKIM and DMARC at `p=reject` for every domain you own (including non-sending ones), plus gateway impersonation protection for inbound mail.

## 2. How the attack works

Forged sender addresses impersonate trusted senders because sending-domain authentication is missing or lax. Without enforced SPF, DKIM and DMARC, anyone can send mail "from" a domain and receivers have no policy telling them to reject it. Attackers exploit this for phishing and BEC: invoices "from" the CFO, password resets "from" IT, payment-change requests "from" suppliers. Where the exact domain is protected, attackers switch to lookalike domains (character substitutions, extra words, different TLDs) or display-name spoofing (a trusted name with an unrelated address), which slip past weak checks and user attention.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker sends mail with forged From domain"] --> A2["Receiving gateway evaluates sender"]
    A2 --> A3["Mail delivered to inbox as trusted sender"]
    A3 --> A4["User acts on fraudulent request"]
    A5["Attacker registers lookalike domain"] --> A2
    A6["Display name of executive with external address"] --> A3
    C1["SPF -all and DKIM 2048-bit signing"] -.blocks.-> A2
    C2["DMARC p=reject with strict alignment"] -.blocks.-> A3
    C3["Parked domains: SPF -all, DMARC reject, null MX"] -.blocks.-> A1
    C4["Gateway impersonation protection and external tagging"] -.blocks.-> A6
    C5["Lookalike monitoring via CT logs and registration feeds"] -.blocks.-> A5
    C6["Out-of-band verification for payment changes"] -.blocks.-> A4
    D1["Detect: DMARC aggregate reports with failing sources"] -.monitors.-> A1
    D2["Detect: gateway spoof and impersonation verdicts"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** domain lacks DMARC enforcement (`p=none` or missing), SPF ends in `~all`/`?all`, or DKIM unsigned; receivers do not apply impersonation checks; users trust display names.
- **Assets at risk / impact:** funds (BEC wire fraud), credentials (phishing), brand reputation and deliverability, partner and customer trust.
- **Affected environments:** all owned domains (including parked and non-sending), Microsoft 365, Google Workspace, on-premises mail gateways, third-party senders (marketing, ticketing, HR platforms).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| DNS | SPF ending in `-all` listing only authorized senders | Prevent | P1 |
| Mail flow | DKIM signing (2048-bit) for all outbound mail and third-party senders | Prevent | P1 |
| DNS | DMARC moved `p=none` → `quarantine` → `reject` with `rua` reporting | Prevent | P1 |
| DNS | Non-sending/parked domains: `v=spf1 -all`, DMARC reject, null MX | Prevent | P1 |
| Transport | MTA-STS and TLS-RPT for inbound transport security | Prevent | P2 |
| Gateway | Anti-spoofing and user/domain impersonation protection; external tagging | Prevent/Detect | P1 |
| Brand | Lookalike-domain monitoring (CT logs, registration feeds) and gateway blocks | Detect | P2 |
| Process | Out-of-band verification for payment and bank-detail changes | Prevent | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every registered domain, including parked, legacy and regional domains.
- Query current SPF, DKIM selectors and DMARC records for each.
- Publish DMARC `p=none` with `rua` (if absent) and collect aggregate reports for several weeks to identify all legitimate sending sources (marketing, CRM, ticketing, payroll).
- Review gateway anti-phishing policy configuration and whether external tagging is on.

### Phase 2 — Implement

1. **SPF and DKIM.** Publish SPF ending in `-all` (stay under the 10 DNS-lookup limit); sign all outbound mail with 2048-bit DKIM, including third-party senders using your domain with aligned selectors.
2. **DMARC progression.** Move from `p=none` to `p=quarantine` (optionally with `pct`) to `p=reject`, using aggregate reports to fix legitimate senders first.

```dns
example.com.         TXT "v=spf1 include:_spf.mailprovider.example -all"
_dmarc.example.com.  TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s"
parked.example.net.  TXT "v=spf1 -all"
parked.example.net.  MX  0 .
_dmarc.parked.example.net. TXT "v=DMARC1; p=reject; sp=reject"
```

3. **MTA-STS and TLS-RPT** for inbound transport.

```dns
_mta-sts.example.com.    TXT "v=STSv1; id=20261201T000000"
_smtp._tls.example.com.  TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
```

```text
# https://mta-sts.example.com/.well-known/mta-sts.txt
version: STSv1
mode: enforce
mx: mail.example.com
max_age: 604800
```

4. **Gateway protection (Microsoft Defender for Office 365 example).** Enable anti-phishing policies with user and domain impersonation protection, spoof intelligence, and external tagging.

```powershell
Set-ExternalInOutlook -Enabled $true
Set-AntiPhishPolicy -Identity "Office365 AntiPhish Default" `
  -EnableSpoofIntelligence $true -EnableMailboxIntelligenceProtection $true `
  -EnableTargetedDomainsProtection $true -EnableOrganizationDomainsProtection $true `
  -EnableTargetedUserProtection $true -TargetedUsersToProtect "CEO;ceo@example.com","CFO;cfo@example.com" `
  -TargetedUserProtectionAction Quarantine -HonorDmarcPolicy $true
```

5. **Lookalike monitoring.** Monitor certificate transparency and domain-registration feeds for lookalikes of your brands and block them at the gateway; consider defensive registration of the most obvious variants.
6. **Process control.** Require out-of-band verification (known phone number) for any payment, bank-detail or payroll change requested by email.

### Phase 3 — Roll out

- **Pilot:** DMARC `quarantine` with `pct=25` on one domain once reports show legitimate sources aligned.
- **Broad:** raise to `pct=100`, then `p=reject`; apply reject immediately to parked domains.
- **Enforce:** new sending services must be onboarded with SPF/DKIM alignment before go-live (change control).
- **Compatibility risks:** forgotten third-party senders get rejected; mail forwarding and mailing lists break SPF (rely on DKIM alignment, ARC on intermediaries). Rollback: temporarily lower to `quarantine` while fixing the sender.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain inventory and DNS records | DNS / messaging team | S |
| DMARC report analysis and sender alignment | Messaging team | M |
| Third-party sender DKIM onboarding | Service owners | M |
| Gateway impersonation and tagging | Email security | S |
| Lookalike monitoring | Threat intelligence / brand protection | M |
| Payment verification process | Finance | S |

## 7. Verification and testing

- `dig +short TXT _dmarc.example.com` and `dig +short TXT example.com` show the expected records; DMARC aggregate reports show passing alignment for all legitimate sources.
- Send test mail from each legitimate source to a mailbox and inspect `Authentication-Results` headers for `spf=pass`, `dkim=pass`, `dmarc=pass`.
- Verify parked domains return the null MX and reject policies.
- CI check on the DNS-as-code repository:

```bash
#!/bin/sh
for d in $(cat domains.txt); do
  dmarc=$(dig +short TXT "_dmarc.$d" | tr -d '"')
  echo "$dmarc" | grep -q 'p=reject' || echo "FAIL $d: DMARC not reject"
  dig +short TXT "$d" | grep -q 'v=spf1.*-all' || echo "FAIL $d: SPF not -all"
done
```

- Authorized, in-scope phishing simulation using a lookalike domain you own to confirm gateway tagging and user reporting.

## 8. Detection and monitoring

- **Log sources:** DMARC aggregate (`rua`) and TLS-RPT reports, gateway message trace and threat logs (for example Defender for Office 365 `EmailEvents`), CT log monitoring, user-reported phishing.
- **Key signals:** failing sources using your domain in DMARC reports, spoof/impersonation verdicts at the gateway, newly issued certificates on lookalike domains, inbound mail from newly registered lookalike domains.

```kusto
// KQL (Defender for Office 365): inbound impersonation and spoof detections
EmailEvents
| where Timestamp > ago(1d) and EmailDirection == "Inbound"
| where DetectionMethods has_any ("Impersonation", "Spoof")
| summarize Count = count(), Recipients = dcount(RecipientEmailAddress)
    by SenderFromDomain, SenderDisplayName, DeliveryAction
| order by Count desc
```

- **Expected false positives:** newly onboarded legitimate SaaS senders not yet aligned, forwarded mail, partners with similar names.

## 9. Incident response playbook

1. **Triage:** identify the spoofed or lookalike domain, recipients and whether anyone acted (clicked, replied, paid).
2. **Contain:** purge the messages from mailboxes; block the sender domain/IP at the gateway; if payment was made, contact the bank immediately for recall.
3. **Eradicate:** for a lookalike domain, file abuse/takedown requests with the registrar and host; tighten DMARC if the exact domain was spoofed.
4. **Recover:** reset credentials of users who entered them; notify partners or customers targeted with your domain.
5. **Lessons learned:** add the pattern to impersonation protection lists; reinforce payment verification and user training.

## 10. Implementation checklist

- [ ] Inventory of all owned domains, including parked
- [ ] SPF ending in `-all` on every sending domain
- [ ] 2048-bit DKIM signing for all outbound and third-party senders
- [ ] DMARC `rua` reporting collected and analyzed
- [ ] DMARC at `p=reject` with alignment on all domains
- [ ] Parked domains: `v=spf1 -all`, DMARC reject, null MX
- [ ] MTA-STS (enforce) and TLS-RPT published
- [ ] Gateway impersonation protection for executives and domains
- [ ] External sender tagging enabled
- [ ] Lookalike-domain monitoring via CT logs and registration feeds
- [ ] Out-of-band verification for payment and bank-detail changes
- [ ] Alerts on spoof/impersonation verdicts and DMARC failures

## 11. References

- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 7505 (Null MX), RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT)
- NIST SP 800-177 Rev. 1, Trustworthy Email
- CISA BOD 18-01 (Enhance Email and Web Security)
- Microsoft documentation: Anti-phishing policies in Microsoft Defender for Office 365; Set up DMARC
- M3AAWG Email Authentication Recommended Best Practices
