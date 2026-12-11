# Expired domain reuse

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Domain and registrar account hijacking](../25-dns-domain/02-domain-and-registrar-account-hijacking.md), [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md), [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md)
> **Standards:** CWE-672 / MITRE ATT&CK T1583.001

## 1. Summary

Expired domain reuse happens when an organization lets a domain lapse (or depends on someone else's domain that lapses) and a third party re-registers it. Every system that still trusts that name, such as email-based account recovery, script includes, SPF includes, nameserver delegations, OAuth redirect URIs, package maintainer emails and allowlists, now trusts the new owner. Because the new owner legitimately controls DNS, they can also get valid TLS certificates and receive mail. The control that matters most is a complete, owned domain inventory with auto-renew and registrar lock, plus a policy of keeping retired domains registered and parked instead of letting them expire.

## 2. How the attack works

Domain names are leased, not owned. When a registration expires and passes through the registry's grace and redemption periods, it is released and anyone can register it, often within seconds through "drop-catching" services. The new owner inherits all residual trust placed in the name.

In depth:
- **Email-based account takeover.** Former employee, vendor or acquired-company addresses remain as login or recovery emails on SaaS accounts, code hosting, package registries and cloud consoles. The new owner sets up MX records, requests password resets and takes over accounts.
- **Software supply chain.** Package maintainers whose email domain expired can have their registry accounts recovered by whoever re-registers it; scripts and update channels that fetch from a lapsed domain serve the new owner's content.
- **Web includes and links.** Pages, mobile apps and documentation that load JavaScript, fonts, analytics or iframes from an expired domain execute whatever the new owner serves.
- **DNS and mail dependencies.** NS records pointing to nameservers under a lapsed domain hand control of the delegated zone to the new owner. SPF `include:` mechanisms referencing an expired domain let the new owner authorize senders for your domain.
- **Identity and allowlists.** OAuth/OIDC redirect URIs, SAML ACS URLs, CORS allowlists, firewall allowlists by name and webhook destinations that reference the lapsed domain.
- **Residual traffic.** Old marketing domains still receive user traffic, mail and API calls that may contain personal data or credentials.

Why it matters: the attacker needs no exploit and no breach, only a registration fee. Public research has repeatedly found expired domains still referenced by thousands of sites, package registries and government systems, and expired nameserver domains enabling takeover of whole zones.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Owned or depended-on domain expires"] --> B["Domain released after redemption period"]
    B --> C["Third party re-registers domain"]
    C --> D["New owner sets DNS, MX and gets TLS cert"]
    D --> E["Residual trust used: password resets, script includes, NS, SPF"]
    E --> F["Account takeover, code execution or mail spoofing"]
    I["Domain inventory with auto-renew and registrar lock"] -.blocks.-> A
    K["Keep retired domains registered and parked"] -.blocks.-> B
    X["Dependency scan for third-party domains"] -.blocks.-> E
    M["Remove stale emails, includes, NS and SPF references"] -.blocks.-> E
    A --> D1["Expiry date monitoring via RDAP"]
    D --> D2["CT and RDAP change alerts on watched domains"]
```

## 4. Threat model

- **Preconditions:** a domain the organization owned or relies on is not renewed; some system still references the name (email identity, URL, DNS record, allowlist); the registry releases it for public registration.
- **Assets at risk / impact:** user and admin accounts on third-party services, package registry accounts and downstream users, website visitors (script injection), mail authentication for the primary domain, delegated DNS zones, and personal data in residual traffic.
- **Affected environments:** all organizations with multiple domains, especially after mergers, rebrands, campaign microsites and vendor offboarding; open-source maintainers; SaaS tenants with external collaborators.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Central domain inventory with named owner and registrar for every domain | Prevent | P1 |
| Registrar | Auto-renew, multi-year terms, valid billing and contacts, registrar/registry lock | Prevent | P1 |
| Governance | Retire-don't-release policy: keep retired domains registered and parked | Prevent | P1 |
| DNS / Mail | Parked domains publish null MX, SPF `-all` and DMARC `p=reject` | Prevent | P2 |
| Identity | Remove or migrate accounts using retired or third-party-domain emails | Prevent | P1 |
| Code | Scan code, configs and DNS for references to domains you do not control | Detect | P2 |
| DNS | Validate NS targets and SPF includes resolve to live, owned domains | Detect | P2 |
| Monitoring | RDAP expiry and registrant-change alerts on owned and critical third-party domains | Detect | P2 |
| Response | Recovery playbook (registrar dispute, account recovery, reference removal) | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Build the domain inventory from registrar accounts, DNS providers, finance (renewal invoices), certificate inventories, CT logs for your organization name, and acquisitions lists. Flag domains with no owner or expiring within 90 days.
- Extract every external domain referenced by your estate: `<script src>` and other includes, CSP allowlists, SPF includes, NS records, OAuth redirect URIs, webhook targets, package manifests (`author`, `maintainers` emails), and mobile app configs.
- List accounts in SaaS, code hosting, cloud and package registries whose email domain is not a current corporate domain.
- Check registration status and expiry for each referenced third-party domain.

### Phase 2 — Implement

1. **Lock down renewals.** Enable auto-renew and transfer lock at the registrar, register critical domains for multiple years, use a role-based contact mailbox, and keep payment methods current. Managed in code where the registrar supports it:

```hcl
resource "aws_route53domains_registered_domain" "corp" {
  domain_name   = "example.com"
  auto_renew    = true
  transfer_lock = true
  admin_privacy      = true
  registrant_privacy = true
  tech_privacy       = true
}
```

Request registry lock from the registrar for the most critical domains (see [Domain and registrar account hijacking](../25-dns-domain/02-domain-and-registrar-account-hijacking.md)).

2. **Park retired domains instead of letting them lapse.** Keep them registered, point them at a minimal zone that refuses mail and declares no senders:

```dns
$ORIGIN retired-brand.example.
@           IN MX   0 .                      ; null MX, RFC 7505
@           IN TXT  "v=spf1 -all"
_dmarc      IN TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
*._domainkey IN TXT "v=DKIM1; p="
@           IN CAA  0 issue ";"              ; no CA may issue
```

If a web redirect is needed, serve it from infrastructure you own and drop the CAA restriction only for the CA you use.

3. **Monitor expiry with RDAP.** Run a scheduled job over the inventory and over critical third-party dependencies:

```python
import datetime, requests

def expiry(domain: str) -> datetime.datetime | None:
    r = requests.get(f"https://rdap.org/domain/{domain}", timeout=10)
    r.raise_for_status()
    for ev in r.json().get("events", []):
        if ev.get("eventAction") == "expiration":
            return datetime.datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
    return None

def check(domains, warn_days=60):
    now = datetime.datetime.now(datetime.timezone.utc)
    for d in domains:
        exp = expiry(d)
        if exp is None or (exp - now).days < warn_days:
            print(f"ALERT {d} expires {exp}")
```

4. **Remove stale references.** Migrate or delete accounts using retired-domain emails; require corporate-domain emails and SSO for organization members on code hosting and package registries; remove dead SPF includes and NS records; self-host third-party scripts or use Subresource Integrity (`integrity` attribute) with a strict CSP.
5. **Offboarding gates.** Add "domain references" to vendor offboarding, M&A integration and brand-retirement checklists; nobody may let a domain expire without a reference scan and security sign-off.
6. **CI scan.** Fail builds that introduce new external script hosts or SPF includes not on an approved list.

### Phase 3 — Roll out

- **Pilot:** inventory and lock the top revenue and identity domains first (primary brand, mail domains, SSO domains).
- **Broad:** bring every domain under one or two registrar accounts with SSO/MFA; park all retired domains; start RDAP monitoring.
- **Enforce:** policy that domains may only be dropped after security approval; quarterly reference scans; account email-domain rules in SaaS and package registries.
- **Compatibility risks:** consolidating registrars may require transfers that reset locks or briefly change nameservers; null MX on a domain still used for legacy mail will bounce messages. **Rollback:** keep previous zone files and transfer authorization records; stage null MX after confirming no inbound mail in logs.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain inventory and registrar consolidation | IT / domain management | M |
| Parking zones and mail records | DNS / messaging team | S |
| Reference scanning and CI gate | AppSec / DevOps | M |
| Account email-domain cleanup | Identity / SaaS admins | M |
| RDAP monitoring and alerts | Security operations | S |

## 7. Verification and testing

- **Registrar:** export the domain list and assert every domain has auto-renew on, transfer lock on and expiry more than 12 months away for critical names.
- **Parking records:** check the published records for each retired domain.

```bash
for d in $(cat retired_domains.txt); do
  echo "== $d"
  dig +short MX "$d"            # expect: 0 .
  dig +short TXT "$d"           # expect: v=spf1 -all
  dig +short TXT "_dmarc.$d"    # expect: p=reject
done
```

- **References:** the CI scan finds no includes, SPF mechanisms or NS targets under domains that are unregistered or not on the approved list.
- **Accounts:** identity reports show zero members on code hosting and registries with non-corporate email domains (or documented exceptions).

## 8. Detection and monitoring

**Log sources:** RDAP/WHOIS monitoring output, registrar audit logs, Certificate Transparency monitors, CSP violation reports, mail logs (SPF evaluation results), DNS resolution failure metrics.

**Key signals:**
- A watched domain entering expiry, redemption, or changing registrant or nameservers.
- New certificates in CT for a retired or third-party dependency domain.
- SPF `include:` or NS target that returns NXDOMAIN or a new, unknown nameserver.
- Password-reset emails sent to retired-domain addresses by SaaS providers.

```yaml
title: Password reset requested for account with retired email domain
status: experimental
logsource:
  product: saas_audit      # placeholder: SaaS/IdP audit log source
detection:
  selection:
    event_type: password_reset_requested
    target_email|endswith:
      - '@retired-brand.example'
      - '@old-vendor.example'
  condition: selection
level: high
falsepositives:
  - Legacy service accounts still being migrated
```

**Expected false positives:** planned registrar transfers, renewals that update the event timeline, routine certificate renewals on domains you still own.

## 9. Incident response playbook

1. **Triage:** confirm the domain was re-registered by a third party (RDAP registrant, nameservers, new CT entries) and list every system that references it.
2. **Contain:** remove or disable references immediately: SPF includes, NS delegations, script tags, OAuth redirect URIs, allowlists; disable accounts tied to the domain's emails and invalidate their sessions.
3. **Eradicate:** change login and recovery emails on affected accounts; rotate credentials and tokens obtained through those accounts; review package releases and repositories for tampering.
4. **Recover:** pursue recovery through the registrar's or registry's dispute process (UDRP where trademark applies) if needed; notify downstream users if malicious packages or scripts were served.
5. **Lessons learned:** close the inventory gap that allowed the lapse; add the domain to the parked set if recovered; update offboarding checklists.

## 10. Implementation checklist

- [ ] Complete domain inventory with owner and registrar per domain
- [ ] Auto-renew, multi-year terms and transfer lock on all domains
- [ ] Registry lock on critical domains
- [ ] Retired domains kept registered and parked (null MX, SPF `-all`, DMARC reject, CAA deny)
- [ ] RDAP expiry and registrant-change monitoring
- [ ] Reference scan of includes, CSP, SPF, NS, OAuth redirects and webhooks
- [ ] CI gate on new external script hosts and SPF includes
- [ ] Accounts using retired or third-party email domains migrated
- [ ] SRI and CSP on remaining third-party scripts
- [ ] Domain retirement requires security sign-off
- [ ] Alert on password resets to retired domains
- [ ] IR playbook for re-registered dependency domains

## 11. References

- ICANN Expired Registration Recovery Policy (ERRP) and registrar renewal guidance
- RFC 7505 A "Null MX" No Service Resource Record
- RFC 7480–7484 and RFC 9082/9083 Registration Data Access Protocol (RDAP)
- M3AAWG and UK NCSC guidance on protecting parked domains
- W3C Subresource Integrity specification
- OWASP Third-Party JavaScript Management Cheat Sheet
- MITRE ATT&CK T1583.001 Acquire Infrastructure: Domains
- MITRE CWE-672: Operation on a Resource after Expiration or Release
