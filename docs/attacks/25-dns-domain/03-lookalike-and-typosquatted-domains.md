# Lookalike and typosquatted domains

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md)
> **Standards:** MITRE ATT&CK T1583.001 Acquire Infrastructure: Domains / CAPEC-630 TypoSquatting / CAPEC-631 SoundSquatting / CAPEC-632 Homograph Attack via Homoglyphs

## 1. Summary

Attackers register domains that look like an organization's real domain. These can be misspellings (`exmaple.com`), added words (`example-login.com`), different TLDs (`example.co`), or Unicode homoglyphs that look identical to the real name. They use them for phishing, invoice fraud, malware delivery and credential harvesting. The attacker owns these domains outright, so the organization cannot fix them in its own DNS. Defense combines proactive monitoring, defensive registration, email and web controls that treat lookalikes as untrusted, and phishing-resistant authentication that a lookalike origin cannot fool. The most important control is continuous monitoring of new registrations and certificates that resemble your brand, tied to a fast takedown process.

## 2. How the attack works

Registering a domain is cheap and almost instant, and nobody checks whether a name resembles an existing brand. An attacker picks a name that a busy reader will take for the real one, gets a free TLS certificate, and configures SPF, DKIM and DMARC so its email passes authentication. The domain is then used for spoofed login pages, supplier-payment fraud or malicious downloads.

In depth:
- **Typosquatting** (CAPEC-630): character omission, transposition, duplication or adjacent-key substitution, plus missing dots such as `wwwexample.com`.
- **Soundsquatting** (CAPEC-631): homophones such as "for"/"four".
- **Homoglyph and IDN** (CAPEC-632): Unicode characters from other scripts, for example Cyrillic letters that look like Latin ones, registered as punycode (`xn--...`). Browsers apply IDN display policies and show punycode for suspicious mixed-script names, but some single-script lookalikes still render convincingly.
- **Combosquatting and TLD swaps:** brand plus a word (`example-support.com`, `example-sso.net`) or another TLD. These are now among the most common forms.
- **Why DMARC does not help here:** SPF, DKIM and DMARC protect your exact domain from spoofing. A lookalike domain has its own valid records, so its mail passes authentication. Defenses must judge the domain name itself.
- **Real-world context:** BEC fraud reported to the FBI IC3 frequently relies on lookalike domains of suppliers or executives, and AiTM phishing kits sit on lookalike domains that proxy the real login page.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker registers lookalike domain"] --> B["Obtains TLS certificate and sets up mail auth"]
    B --> C["Sends phishing or invoice email, or posts links"]
    C --> D["User trusts familiar-looking name"]
    D --> E["Credentials, MFA codes or payments captured"]
    R["Defensive registration of high-risk variants"] -.blocks.-> A
    M["New registration and CT monitoring"] -.blocks.-> B
    T["Registrar and hosting takedown"] -.blocks.-> C
    G["Mail gateway lookalike and new-domain rules"] -.blocks.-> C
    W["DNS filter for newly registered domains"] -.blocks.-> D
    F["FIDO2 passkeys bound to real origin"] -.blocks.-> E
    P["Payment change verification out of band"] -.blocks.-> E
    B --> S1["CT log alert on brand-like name"]
    C --> S2["Mail alert on lookalike sender"]
```

## 4. Threat model

- **Preconditions:** the attacker can register a name that resembles the brand (the variant is not owned defensively), obtain a certificate and hosting, and reach users or partners through email, SMS, ads or search results.
- **Assets at risk / impact:** employee and customer credentials, payments (fraudulent invoices or changed bank details), brand reputation, malware entry points, and partner trust.
- **Affected environments:** corporate email (Microsoft 365, Google Workspace), web browsing, customer-facing login portals, supplier payment processes, mobile and SMS channels, and search advertising.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Brand | Monitoring of newly registered domains and CT logs for brand variants | Detect | P1 |
| Brand | Defensive registration of high-risk variants and key TLDs | Prevent | P2 |
| Brand | Takedown process (registrar abuse, hosting abuse, UDRP/URS) | Respond | P1 |
| Email | DMARC `p=reject` on own domains, including parked ones | Prevent | P1 |
| Email | Gateway rules: external-sender tagging, lookalike and new-domain detection | Prevent/Detect | P1 |
| Email | Impersonation protection (Defender for Office 365 anti-phishing, Google Workspace equivalent) | Prevent | P1 |
| Web | Protective DNS / secure web gateway blocking newly registered domains | Prevent | P2 |
| Identity | Phishing-resistant MFA (FIDO2/WebAuthn passkeys) | Prevent | P1 |
| Process | Out-of-band verification for payment and bank detail changes | Prevent | P1 |
| Awareness | Training on checking sender domains and reporting | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List all brands, product names, and primary and email domains, plus key supplier and partner domains that attackers may imitate.
- Generate a variant list for each (typos, homoglyphs, TLD swaps, common combo words) and check which are registered, by whom, and whether they have MX records or web content.
- Check DMARC policy on all owned domains, including non-sending ones.
- Review whether the mail gateway tags external senders, scores lookalikes and enforces the payment-change verification policy.

### Phase 2 — Implement

1. **Monitor variants.** Generate permutations of your own domains and check them on a schedule, or subscribe to a brand-protection or newly-registered-domain feed and to a Certificate Transparency monitor.

```python
import string

def own_domain_variants(label: str, tld: str) -> set[str]:
    """Typo variants of YOUR domain label, for monitoring only."""
    out = set()
    for i in range(len(label)):
        out.add(label[:i] + label[i + 1:])                      # omission
        out.add(label[:i] + label[i] + label[i:])               # duplication
        if i < len(label) - 1:
            out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])  # swap
        for c in string.ascii_lowercase + string.digits:
            out.add(label[:i] + c + label[i + 1:])               # substitution
    out.discard(label)
    variants = {f"{v}.{tld}" for v in out if v}
    variants |= {f"{label}.{t}" for t in ("net", "org", "co", "io", "info")}
    return variants
```

2. **Register the riskiest variants defensively.** Register close typos of login and email domains and your brand in major and country TLDs. Park them with DMARC reject, a null MX and an empty SPF policy so they cannot be spoofed either.

```text
; Parked, non-sending defensive domain
exmaple.com.         3600 IN MX  0 .
exmaple.com.         3600 IN TXT "v=spf1 -all"
_dmarc.exmaple.com.  3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
*._domainkey.exmaple.com. 3600 IN TXT "v=DKIM1; p="
```

3. **Harden email.** Enforce DMARC `p=reject` on your own domains. In Microsoft Defender for Office 365 anti-phishing policies, enable user and domain impersonation protection for executives, finance staff, your domains and key partner domains. Enable mailbox intelligence and the first-contact safety tip. Tag external mail.

```powershell
Set-AntiPhishPolicy -Identity "Office365 AntiPhish Default" `
  -EnableTargetedDomainsProtection $true `
  -TargetedDomainsToProtect "example.com","partner-example.com" `
  -EnableOrganizationDomainsProtection $true `
  -EnableMailboxIntelligenceProtection $true `
  -TargetedDomainProtectionAction Quarantine `
  -EnableFirstContactSafetyTips $true
Set-ExternalInOutlook -Enabled $true
```

4. **Filter at DNS and web.** Configure protective DNS or the secure web gateway to block or warn on newly registered and newly observed domains (commonly the first 30 days), and add confirmed lookalikes to the blocklist.

5. **Use phishing-resistant authentication.** Deploy FIDO2 security keys or passkeys. WebAuthn binds credentials to the relying party ID, so a lookalike origin cannot use them.

6. **Set up takedown.** Document evidence collection (screenshots, headers, WHOIS/RDAP, CT entries), registrar and host abuse contacts, and when to use UDRP or URS through counsel. Report phishing URLs to browser safe-browsing services.

7. **Make payment verification mandatory.** Require call-back verification, using a number on file, for any change to supplier bank details.

### Phase 3 — Roll out

- **Pilot:** run monitoring for the primary domain and tune out benign matches such as unrelated businesses with similar names.
- **Broad:** extend to all brands and key suppliers; enable gateway impersonation protection in quarantine mode for targeted users.
- **Enforce:** block newly registered domains at DNS for managed devices, and make the takedown SLA part of security operations metrics.
- **Compatibility risks:** blocking newly registered domains can break legitimate new SaaS or partner domains, so provide a fast allowlist request path. Impersonation protection can quarantine legitimate partner mail. Review the quarantine during the pilot.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Variant monitoring and CT alerts | Security operations / threat intel | M |
| Defensive registrations and parking records | DNS team with legal / brand | M |
| Mail gateway impersonation policies | Messaging team | S |
| Protective DNS new-domain blocking | Network security | S |
| Takedown process and UDRP/URS | Legal with security operations | M |
| Payment-change verification policy | Finance / accounts payable | S |

## 7. Verification and testing

- **Parked domains:** confirm the null MX, SPF `-all` and DMARC reject are published for every defensive domain.

```bash
for d in exmaple.com example.co; do
  echo "== $d"; dig +short MX "$d"; dig +short TXT "$d"; dig +short TXT "_dmarc.$d"
done
```

- **Gateway:** in an authorized test, send mail from a controlled test lookalike domain to a test mailbox and confirm impersonation detection, tagging or quarantine.
- **DNS filter:** resolve a known test newly-registered domain category entry from a managed device and confirm a block or warning.
- **Monitoring:** confirm the CT monitor alerts on a certificate issued for a controlled test variant domain.
- **Phishing simulation:** run authorized simulations using lookalike sender domains and measure reporting rates.

## 8. Detection and monitoring

**Log sources:** email security logs (Defender for Office 365 `EmailEvents`, Google Workspace email logs), protective DNS / proxy logs, CT monitor output, brand-protection feed, and user phishing reports.

**Key signals:**
- Inbound mail from a sender domain on the lookalike watchlist, or a first-contact domain with a small edit distance from your own or a supplier's domain.
- Users resolving or visiting domains on the lookalike watchlist.
- New certificates or registrations for brand-like names.

```kusto
let lookalikes = _GetWatchlist('LookalikeDomains') | project Domain = tolower(SearchKey);
EmailEvents
| where EmailDirection == "Inbound"
| extend Sender = tolower(SenderFromDomain)
| where Sender in (lookalikes)
| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress),
            Subjects = make_set(Subject, 5) by Sender, DeliveryAction
| order by Messages desc
```

The `LookalikeDomains` watchlist is a placeholder that your monitoring pipeline fills.

**Expected false positives:** unrelated legitimate businesses with similar names, the organization's own marketing or regional domains not yet listed as owned, and partner domains that differ by one character.

## 9. Incident response playbook

1. **Triage:** confirm the domain is not owned by the organization or a partner. Capture WHOIS/RDAP, DNS, CT entries, screenshots and any phishing emails.
2. **Contain:** block the domain at the mail gateway, protective DNS and proxy; purge delivered messages (for example with Defender for Office 365 Threat Explorer remediation); add it to the watchlist.
3. **Scope:** find recipients who clicked or replied. Check sign-in logs for affected users and any payment instructions acted upon.
4. **Eradicate:** reset credentials and revoke sessions for users who submitted credentials. Recall or freeze fraudulent payments through the bank. Submit abuse reports to the registrar, host and CA, and report to safe-browsing services.
5. **Recover:** notify affected customers or partners if they were targeted, and consider registering the variant once it is released.
6. **Lessons learned:** add the variant pattern to monitoring, extend defensive registrations, and update training with the real example.

## 10. Implementation checklist

- [ ] Inventory of brands, owned domains and key partner domains
- [ ] Variant monitoring and Certificate Transparency alerts running
- [ ] High-risk variants registered defensively and parked (null MX, SPF `-all`, DMARC reject)
- [ ] DMARC `p=reject` on all owned domains, including non-sending ones
- [ ] Mail gateway impersonation protection enabled for executives, finance and partner domains
- [ ] External-sender tagging and first-contact safety tips enabled
- [ ] Protective DNS blocks newly registered domains on managed devices
- [ ] FIDO2 / passkey MFA for workforce and high-risk customer accounts
- [ ] Out-of-band verification for supplier bank detail changes
- [ ] Documented takedown process with registrar, host and UDRP/URS paths
- [ ] Lookalike sender detection query scheduled in the SIEM
- [ ] Authorized phishing simulations using lookalike domains

## 11. References

- MITRE ATT&CK T1583.001 — Acquire Infrastructure: Domains
- MITRE CAPEC-630 TypoSquatting, CAPEC-631 SoundSquatting, CAPEC-632 Homograph Attack via Homoglyphs
- Unicode Technical Standard #39 — Unicode Security Mechanisms (confusables)
- Unicode Technical Report #36 — Unicode Security Considerations
- RFC 7489 — Domain-based Message Authentication, Reporting, and Conformance (DMARC)
- RFC 7505 — A "Null MX" No Service Resource Record
- M3AAWG Protecting Parked Domains Best Common Practices
- Microsoft Learn — Anti-phishing policies in Microsoft Defender for Office 365
- ICANN — Uniform Domain-Name Dispute-Resolution Policy (UDRP)
- NSA and CISA — Selecting a Protective DNS Service
