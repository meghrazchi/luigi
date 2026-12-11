# Domain and registrar account hijacking

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Phishing](../12-social-engineering/01-phishing.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md)
> **Standards:** MITRE ATT&CK T1584.001 Compromise Infrastructure: Domains

## 1. Summary

Domain hijacking is when an attacker takes control of a registered domain. They can transfer it away, change its authoritative name servers, or edit records at the DNS host, usually by compromising the registrar or DNS-provider account or by socially engineering the registrar's support staff. With control of the domain, the attacker can redirect web traffic and email, obtain valid TLS certificates and impersonate the organization completely. The controls that matter most are registry lock (the `server*Prohibited` EPP statuses) on critical domains, plus phishing-resistant MFA on a small set of dedicated registrar and DNS accounts.

## 2. How the attack works

A domain's resolution depends on a chain of trust: the registry (for example the `.com` operator) publishes the domain's NS records and, if DNSSEC is used, its DS records. The registrar is the account through which the registrant changes those. The DNS host serves the actual records. Compromise at any of these points gives control of the domain.

In depth:
- **Registrar account takeover.** The attacker gets in through phished or reused credentials, a compromised email inbox used for password resets, or a support agent persuaded to reset access. Inside the account they change NS records, contact details, or request a transfer.
- **Unauthorized transfer.** The domain is moved to another registrar using the EPP authorization code (authInfo). Recovery then requires a dispute process with the registrar and registry, which can take days.
- **DNS-provider tampering.** The attacker edits A or MX records in the DNS hosting console without touching the registration. This was the pattern in state-linked campaigns described in CISA Emergency Directive 19-01 (DNS infrastructure tampering), where attackers redirected mail and VPN hostnames and obtained certificates for them.
- **Why it matters.** Changing DNS lets an attacker pass domain validation at public CAs, receive the organization's inbound email (including password-reset emails for other services), and serve credential-harvesting pages on the real hostname. Users and most security tools cannot tell the difference.
- **Weak points.** Typical weak points are shared registrar logins, SMS-based MFA, expired or unmonitored contact email addresses, no registry lock, and no monitoring of NS or DS changes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker phishes or socially engineers registrar access"] --> B["Logs in to registrar or DNS provider account"]
    B --> C["Changes NS, DS or records, or starts transfer"]
    C --> D["Registry publishes attacker name servers"]
    D --> E["Traffic and mail resolve to attacker"]
    E --> F["CA issues certificate, credentials and mail captured"]
    M["Phishing-resistant MFA on dedicated accounts"] -.blocks.-> B
    P["Registrar support verification PIN"] -.blocks.-> A
    RL["Registry lock serverUpdateProhibited"] -.blocks.-> C
    CL["clientTransferProhibited plus authInfo control"] -.blocks.-> C
    CAA["CAA with accounturi binding"] -.blocks.-> F
    C --> S1["NS and DS change monitor"]
    F --> S2["Certificate Transparency alert"]
```

## 4. Threat model

- **Preconditions:** the attacker can authenticate to the registrar or DNS host (stolen credentials, compromised recovery email, weak MFA, support social engineering), and no registry lock or change-approval process stops the change.
- **Assets at risk / impact:** all services under the domain (web, email, VPN, SSO, APIs); inbound email confidentiality; brand trust; issuance of valid certificates to the attacker; extended outage while ownership is disputed.
- **Affected environments:** any registered domain, at any registrar (GoDaddy, Cloudflare Registrar, MarkMonitor, CSC, Gandi and others) and any DNS host (Route 53, Azure DNS, Cloudflare, NS1, self-hosted BIND). The highest risk is on the primary corporate, email and SSO domains.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Registry | Registry lock (`serverUpdateProhibited`, `serverTransferProhibited`, `serverDeleteProhibited`) | Prevent | P1 |
| Registrar | Registrar lock (`clientTransferProhibited`, `clientUpdateProhibited`, `clientDeleteProhibited`) | Prevent | P1 |
| Identity | FIDO2/WebAuthn MFA, named accounts, no shared logins | Prevent | P1 |
| Identity | Registrar SSO with conditional access where supported | Prevent | P2 |
| Registrar | Support verification PIN and out-of-band change approval | Prevent | P2 |
| Contacts | Role-based registrant email on a separate, protected domain | Prevent | P2 |
| DNS | DNSSEC signing with DS at the registry | Prevent/Detect | P2 |
| PKI | CAA records limiting CAs (with `accounturi` where supported) | Prevent | P2 |
| Monitoring | NS, DS, registrar status and expiry monitoring | Detect | P1 |
| Monitoring | Certificate Transparency monitoring | Detect | P1 |
| Response | Pre-agreed registrar escalation contacts and recovery playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every registered domain: registrar, account, expiry, auto-renew state, EPP status codes, NS, DS, and who can log in.
- Check the current EPP statuses through RDAP or WHOIS. Flag critical domains that lack `clientTransferProhibited` or any `server*` lock.
- Review registrar and DNS-host accounts: shared credentials, MFA type, API keys, recovery email addresses (and whether those addresses sit on the same domain).
- Identify the critical domains: the primary brand domain, email, SSO/IdP, VPN and payment hostnames.

```bash
# Read-only checks of registration and delegation state
whois example.com | grep -iE "Registrar:|Domain Status|Registry Expiry"
dig +short NS example.com
dig +short DS example.com
dig +short CAA example.com
```

### Phase 2 — Implement

1. **Consolidate.** Move critical domains to a small number of enterprise registrars that offer registry lock, SSO, audit logs and named-account support. Enable auto-renew with a valid payment method and alerts.

2. **Lock domains.** Enable registrar lock on all domains. Request registry lock for critical ones; changes then require a manual, out-of-band verification between registrar and registry.

3. **Harden accounts.** Use individual named accounts with FIDO2 security keys or passkeys, remove SMS and email OTP fallback where the registrar allows, rotate and scope API tokens, and set a support PIN. Registrant and admin contacts should be role mailboxes on a domain other than the one they protect.

4. **Protect the authInfo code.** Generate the transfer authorization code only when a transfer is planned, and treat it as a secret.

5. **Sign the zone.** Enable DNSSEC at the DNS host and publish the DS record at the registrar. This protects resolvers from forged answers. It does not stop an attacker who controls the registrar account, because they can replace the DS record too, so pair it with registry lock.

6. **Restrict certificate issuance.** Publish CAA records naming only your CAs, and bind them to your ACME account where the CA supports RFC 8657.

```text
example.com.  3600 IN CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456"
example.com.  3600 IN CAA 0 issue "digicert.com"
example.com.  3600 IN CAA 0 issuewild ";"
example.com.  3600 IN CAA 0 iodef "mailto:pki-alerts@example.net"
```

7. **Monitor delegation.** Run a scheduled job that compares NS, DS and EPP status with an approved baseline and alerts on any drift.

```python
import dns.resolver

BASELINE = {
    "example.com": {"ns": {"ns1.dnshost.net.", "ns2.dnshost.net."}},
}

def check_delegation():
    alerts = []
    for domain, expected in BASELINE.items():
        ns = {r.to_text().lower() for r in dns.resolver.resolve(domain, "NS")}
        if ns != expected["ns"]:
            alerts.append(f"{domain}: NS drift {sorted(ns)}")
        try:
            dns.resolver.resolve(domain, "DS")
        except dns.resolver.NoAnswer:
            alerts.append(f"{domain}: DS record missing")
    return alerts
```

### Phase 3 — Roll out

- **Pilot:** apply MFA, registrar lock and monitoring to all domains; trial registry lock on one critical domain and rehearse an authorized change to measure the turnaround.
- **Broad:** registry lock on all critical domains; DNSSEC and CAA rollout by zone.
- **Enforce:** quarterly access review of registrar and DNS accounts; changes only through change tickets.
- **Compatibility risks:** registry lock slows urgent changes, so document the unlock procedure and contacts. A DNSSEC key rollover or DS mismatch makes the domain unresolvable for validating resolvers, so roll back by removing the DS record at the registrar first. CAA records that are too strict can block legitimate renewals.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain inventory and registrar consolidation | DNS / network team with legal | M |
| Registry and registrar locks | DNS / network team | S |
| Account hardening (FIDO2, SSO, support PIN) | Identity / IAM team | S |
| DNSSEC and CAA deployment | DNS team with PKI owner | M |
| Delegation and CT monitoring | Security operations | S |

## 7. Verification and testing

- **Lock status:** RDAP/WHOIS output for each critical domain shows `serverTransferProhibited`, `serverUpdateProhibited`, `serverDeleteProhibited` and the `client*` statuses.
- **DNSSEC:** `delv example.com` or `dig +dnssec example.com SOA` returns validated answers (the `ad` flag from a validating resolver). Use an online DNSSEC analyzer to confirm the chain from the parent zone.
- **Account controls:** export the registrar user list and confirm every user has FIDO2 MFA and no shared accounts exist.
- **Monitoring test:** temporarily change a record in a non-critical test domain and confirm the drift alert fires.
- **Tabletop:** walk through a hijack scenario with the registrar's escalation contact and measure how long it takes to recover.

## 8. Detection and monitoring

**Log sources:** registrar audit logs, DNS-host audit logs (CloudTrail for Route 53, Azure Activity Log, Cloudflare audit logs), the delegation monitor, Certificate Transparency monitors, and IdP sign-in logs for registrar SSO.

**Key signals:**
- NS or DS changes, a transfer request, or contact-email changes on any domain.
- Route 53 `ChangeResourceRecordSets` on apex, MX or NS records, `DisableHostedZoneDNSSEC`, or `DeleteHostedZone` from an unexpected principal.
- New certificates for your domains from a CA not listed in CAA, or outside your issuance pipeline.

```spl
index=aws sourcetype=aws:cloudtrail eventSource="route53.amazonaws.com"
  eventName IN ("ChangeResourceRecordSets","DisableHostedZoneDNSSEC","DeleteHostedZone","DeactivateKeySigningKey")
| eval actor='userIdentity.arn'
| search NOT actor IN ("arn:aws:iam::111122223333:role/dns-pipeline")
| stats count values(eventName) AS actions BY actor, sourceIPAddress
```

The role ARN above is a placeholder for your approved DNS pipeline principal.

**Expected false positives:** planned migrations between DNS providers, scheduled DNSSEC key rollovers, and certificate renewals by newly onboarded teams.

## 9. Incident response playbook

1. **Triage:** compare current NS, DS, and the A and MX records for key hostnames against the baseline. Check registrar status and audit logs. Determine whether the change happened at the registry, registrar or DNS host.
2. **Contain:** contact the registrar's emergency or abuse line through pre-agreed contacts. Request a freeze or reversal and registry lock. Revoke registrar sessions and API keys and reset credentials from a clean device.
3. **Protect users:** if mail was redirected, assume password-reset emails for third-party services were intercepted. Rotate those accounts. Warn users and partners about possible phishing on the legitimate hostname.
4. **Revoke certificates:** search CT logs for certificates issued during the hijack window and ask the issuing CAs to revoke them.
5. **Eradicate:** restore the correct NS, DS and records. Investigate how the account was compromised (phishing, compromised recovery inbox, support social engineering) and close that path.
6. **Recover and learn:** confirm resolution from several networks, watch for residual traffic to attacker infrastructure, and add registry lock and monitoring to any domain that lacked them.

## 10. Implementation checklist

- [ ] Complete domain inventory with registrar, expiry, EPP status, NS and DS
- [ ] Auto-renew enabled with expiry alerts for every domain
- [ ] Registrar lock (`clientTransferProhibited` and related) on all domains
- [ ] Registry lock (`server*Prohibited`) on critical domains
- [ ] Named registrar and DNS accounts with FIDO2 MFA, no shared logins
- [ ] Support PIN and out-of-band change approval configured
- [ ] Registrant contacts on a separate, protected domain
- [ ] DNSSEC enabled with DS at the registry; rollover procedure documented
- [ ] CAA records published, with `accounturi` where supported
- [ ] NS, DS and status drift monitoring with alerting
- [ ] Certificate Transparency monitoring for all domains
- [ ] Registrar emergency contacts and recovery playbook rehearsed

## 11. References

- CISA Emergency Directive 19-01 — Mitigate DNS Infrastructure Tampering
- ICANN SSAC SAC040 — Measures to Protect Domain Registration Services Against Exploitation or Misuse
- ICANN — EPP Status Codes: What Do They Mean, and Why Should I Know?
- RFC 5731 — EPP Domain Name Mapping (status values and authInfo)
- RFC 8659 — DNS Certification Authority Authorization (CAA) Resource Record
- RFC 8657 — CAA Record Extensions for Account URI and ACME Method Binding
- RFC 4033 — DNS Security Introduction and Requirements
- NIST SP 800-81-2 — Secure Domain Name System (DNS) Deployment Guide
- MITRE ATT&CK T1584.001 — Compromise Infrastructure: Domains
