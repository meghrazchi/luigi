# DNS, domains & certificates

[← All categories](../README.md) · Part III — Specialized domains · 8 attacks

DNS, domain and certificate attacks target the naming and trust layer that tells users, browsers and mail servers which systems genuinely belong to an organization. They matter because whoever controls a name, a DNS record or a certificate for it can serve content, receive email, pass origin checks and obtain browser-trusted TLS under the organization's identity, which turns into phishing, session theft, interception and data exposure. The common root cause is weak lifecycle management of names and trust: records that outlive the resources they point to, registrar and DNS accounts with weak protection, domains allowed to lapse, permissive zone and resolver configuration, and no monitoring of what is registered or issued in the organization's name.

```mermaid
flowchart TD
    ROOT["DNS, domains and certificates"]
    ROOT --> REC["Stale or dangling records"]
    ROOT --> OWN["Domain ownership and control"]
    ROOT --> RES["Resolution and zone behavior"]
    ROOT --> PKI["Certificate trust"]
    REC --> R1["Subdomain takeover"]
    REC --> R2["Dangling DNS records"]
    OWN --> O1["Domain and registrar account hijacking"]
    OWN --> O2["Expired domain reuse"]
    OWN --> O3["Lookalike and typosquatted domains"]
    RES --> S1["DNS rebinding"]
    RES --> S2["DNS zone transfer and data leakage"]
    PKI --> P1["Certificate mis-issuance and rogue certificates"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Subdomain takeover](01-subdomain-takeover.md) | High | Subdomain takeover happens when a DNS record (usually a CNAME) still points a subdomain such as `promo.example.com` at a third-party resource, like a storage bucket, app hosting slot, CDN endpoint or SaaS page, that the organization has deleted or never claimed. |
| [Domain and registrar account hijacking](02-domain-and-registrar-account-hijacking.md) | Critical | Domain hijacking is when an attacker takes control of a registered domain. |
| [Lookalike and typosquatted domains](03-lookalike-and-typosquatted-domains.md) | High | Attackers register domains that look like an organization's real domain. |
| [Dangling DNS records](04-dangling-dns-records.md) | High | A dangling DNS record is any record in an organization's zone that still points to infrastructure the organization no longer controls. |
| [DNS rebinding](05-dns-rebinding.md) | High | DNS rebinding abuses the gap between the name a client trusts and the IP address it actually connects to. |
| [Expired domain reuse](06-expired-domain-reuse.md) | High | Expired domain reuse happens when an organization lets a domain lapse (or depends on someone else's domain that lapses) and a third party re-registers it. |
| [Certificate mis-issuance and rogue certificates](07-certificate-mis-issuance-and-rogue-certificates.md) | High | A rogue certificate is a certificate for your domain that you did not request, either issued by a publicly trusted CA because someone passed domain validation (through DNS hijack, subdomain takeover, BGP hijack or a CA error), or issued by an untrusted or private CA that has been installed into clients' trust stores. |
| [DNS zone transfer and data leakage](08-dns-zone-transfer-and-data-leakage.md) | Medium | DNS zone transfer (AXFR/IXFR) is the mechanism secondary nameservers use to copy a zone from the primary. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
