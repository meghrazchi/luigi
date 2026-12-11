# Subdomain takeover

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** MITRE ATT&CK T1584.001 Compromise Infrastructure: Domains / OWASP WSTG-CONF-10 Test for Subdomain Takeover

## 1. Summary

Subdomain takeover happens when a DNS record (usually a CNAME) still points a subdomain such as `promo.example.com` at a third-party resource, like a storage bucket, app hosting slot, CDN endpoint or SaaS page, that the organization has deleted or never claimed. Anyone who registers that resource name on the provider then serves content under the organization's trusted hostname. That hostname can be used for phishing, cookie theft, CSP or CORS bypass, and certificate issuance. The control that matters most is lifecycle coupling: delete the DNS record before or together with the resource it points to. Where providers offer it, use domain-ownership verification such as Azure `asuid`/`_dnsauth` TXT records or GitHub Pages verified domains, so another tenant cannot attach your hostname.

## 2. How the attack works

Many hosting platforms route requests by the `Host` header. A customer creates a resource with a provider-assigned name (for example `<name>.azurewebsites.net`, a bucket website endpoint, `<user>.github.io`, a SaaS help-center host), then adds a CNAME from their own subdomain to it. If the resource is later deleted but the CNAME stays, the provider's edge still receives traffic for `promo.example.com` and has no tenant bound to it. On platforms that let any customer claim a free resource name, or attach an arbitrary custom hostname without proving DNS control, an attacker can claim the orphaned name and the platform starts serving the attacker's content for the victim's subdomain.

In depth:
- **Common fingerprints.** The subdomain resolves via CNAME to a provider host that returns NXDOMAIN or a generic "no such app / bucket / site" page. That is the signal both defenders and attackers look for.
- **Why it is worse than a random phishing domain.** The page is on a real subdomain of the brand, so it passes user scrutiny. It may receive cookies scoped to `.example.com`, and it may be listed in CSP `script-src`, CORS allowlists, OAuth redirect URIs or SPF includes.
- **Certificate issuance.** Once the attacker controls content on the subdomain, they can pass HTTP-based domain validation at a public CA and obtain a valid TLS certificate for it.
- **Root causes.** Teams deprovision cloud or SaaS resources without touching DNS, DNS is owned by a different team than hosting, and no inventory links records to resources.
- **Real-world context.** Bug-bounty programs regularly report takeovers of large brands' subdomains. Cloud providers have added verification tokens and DNS alias features specifically to reduce the issue.

This file covers takeover of a subdomain through an unclaimed third-party resource. Wider stale records (released IPs, NS delegations, MX) are covered in [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Team deletes cloud or SaaS resource"] --> B["CNAME for subdomain left in zone"]
    B --> C["Attacker finds CNAME to unclaimed provider name"]
    C --> D["Attacker claims same resource name on provider"]
    D --> E["Provider serves attacker content on victim subdomain"]
    E --> F["Phishing, cookie theft, CSP bypass, TLS cert issuance"]
    L["Decommission runbook removes DNS first"] -.blocks.-> B
    I["IaC couples record and resource lifecycle"] -.blocks.-> B
    V["Domain verification TXT asuid or _dnsauth"] -.blocks.-> D
    AL["Cloud DNS alias records"] -.blocks.-> D
    CK["Host-only cookies and tight CSP CORS lists"] -.blocks.-> F
    B --> S1["Scheduled dangling CNAME scan"]
    E --> S2["CT log alert for unexpected certificate"]
```

## 4. Threat model

- **Preconditions:** a DNS record in an organization zone points to a third-party hostname; the backing resource is deleted, expired or never created; the provider allows another customer to claim that name or attach the custom hostname without proving control.
- **Assets at risk / impact:** brand trust and user credentials through convincing phishing; session cookies scoped to the parent domain; integrity of pages that load scripts from the subdomain; OAuth flows that trust redirect URIs on it; the organization's ability to deny issuing TLS certificates for its names.
- **Affected environments:** AWS (S3 website endpoints, Elastic Beanstalk, CloudFront historically), Azure (App Service, Front Door, CDN, Traffic Manager, Blob static websites), Google Cloud Storage, GitHub Pages, Heroku, and SaaS platforms (help desks, landing-page builders, e-commerce storefronts) that support custom domains.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | Decommission runbook: delete DNS record before deleting the resource | Prevent | P1 |
| IaC | Manage record and resource in the same Terraform/Bicep stack | Prevent | P1 |
| Provider | Domain-ownership verification (`asuid`, `_dnsauth`, GitHub verified domains) | Prevent | P1 |
| DNS | Cloud alias records (Route 53 alias, Azure DNS alias) instead of CNAMEs | Prevent | P2 |
| Inventory | Asset inventory mapping every record to an owner and resource | Prevent | P1 |
| Web | Host-only cookies; no wildcard subdomains in CSP, CORS, OAuth redirect lists | Prevent | P2 |
| Monitoring | Scheduled dangling-CNAME scan of all zones | Detect | P1 |
| Monitoring | Certificate Transparency monitoring for the organization's domains | Detect | P2 |
| Monitoring | Microsoft Defender for App Service dangling DNS alerts (Azure) | Detect | P2 |
| Response | Takedown playbook: remove record, contact provider, revoke certs | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every public zone (Route 53, Azure DNS, Cloudflare, on-prem BIND) and list all CNAME, ALIAS and A records whose targets are third-party hostnames.
- For each target, record the provider, the owning team and the backing resource ID. Flag targets that return NXDOMAIN, or that serve the provider's "not found" page, from an authorized, in-scope check.
- Review where subdomains are trusted: cookie `Domain=` attributes, CSP `script-src`/`connect-src`, CORS allowlists, OAuth redirect URIs, SPF `include:` mechanisms.
- Review decommission procedures: does any ticket template require DNS cleanup?

### Phase 2 — Implement

1. **Reverse the decommission order.** Remove or repoint the DNS record first, wait for TTL expiry, then delete the resource. Add this as a mandatory checklist item in change tickets.

2. **Couple lifecycles in IaC.** Declare the record in the same stack as the resource so that `destroy` removes both. On Azure App Service, publish the `asuid` verification TXT record so only your subscription can bind the hostname.

```hcl
resource "azurerm_dns_txt_record" "asuid" {
  name                = "asuid.promo"
  zone_name           = azurerm_dns_zone.main.name
  resource_group_name = azurerm_resource_group.dns.name
  ttl                 = 300
  record { value = azurerm_linux_web_app.promo.custom_domain_verification_id }
}

resource "azurerm_dns_cname_record" "promo" {
  name                = "promo"
  zone_name           = azurerm_dns_zone.main.name
  resource_group_name = azurerm_resource_group.dns.name
  ttl                 = 300
  record              = azurerm_linux_web_app.promo.default_hostname
}

resource "azurerm_app_service_custom_hostname_binding" "promo" {
  hostname            = "promo.example.com"
  app_service_name    = azurerm_linux_web_app.promo.name
  resource_group_name = azurerm_resource_group.app.name
  depends_on          = [azurerm_dns_txt_record.asuid]
}
```

3. **Use alias records where possible.** A Route 53 alias to a CloudFront distribution or load balancer, or an Azure DNS alias record set to a Public IP, Front Door or Traffic Manager profile, references the resource itself. Note: S3 bucket names are global, so an alias to an S3 website endpoint does not stop someone re-creating a deleted bucket. Remove the record with the bucket.

```hcl
resource "aws_route53_record" "promo" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "promo.example.com"
  type    = "A"
  alias {
    name                   = aws_cloudfront_distribution.promo.domain_name
    zone_id                = aws_cloudfront_distribution.promo.hosted_zone_id
    evaluate_target_health = false
  }
}
```

4. **Use provider verification features.** Use Azure Front Door `_dnsauth` TXT validation, GitHub Pages "verified domains" at the organization level, and the equivalent ownership checks of SaaS vendors before you add a CNAME.

5. **Scan continuously.** Run a scheduled job over exported zones that flags CNAMEs whose targets no longer resolve.

```python
import dns.resolver  # dnspython

def dangling_cnames(records):
    """records: iterable of (name, cname_target) from your zone export."""
    findings = []
    for name, target in records:
        try:
            dns.resolver.resolve(target, "A")
        except dns.resolver.NXDOMAIN:
            findings.append((name, target, "NXDOMAIN"))
        except dns.resolver.NoAnswer:
            findings.append((name, target, "NOANSWER"))
    return findings
```

6. **Reduce blast radius.** Set cookies host-only (omit `Domain=`) unless sharing is required. Replace `*.example.com` in CSP, CORS and OAuth configurations with explicit hostnames.

### Phase 3 — Roll out

- **Pilot:** run the scanner in report-only mode on one zone and triage the findings with hosting owners.
- **Broad:** cover all zones; open tickets automatically for findings; publish verification TXT records for existing Azure and Front Door bindings.
- **Enforce:** block merges to DNS IaC that add a third-party CNAME without an owner tag; make DNS cleanup a gate for closing decommission tickets.
- **Compatibility risks:** deleting a record that is still in use causes an outage. Confirm with the owner and keep the old value in version control for rollback.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Zone export and inventory mapping | DNS / network team | M |
| IaC lifecycle coupling and verification TXT records | Platform / cloud engineering | M |
| Dangling CNAME scanner and ticketing | Security engineering | S |
| Decommission runbook update | IT service management | S |
| Cookie, CSP and CORS tightening | Application teams | M |

## 7. Verification and testing

- **Scanner regression:** in a test zone, create a CNAME to a deliberately non-existent provider hostname and confirm the scanner reports it within one cycle.
- **IaC test:** in a sandbox, run `terraform destroy` on the hosting stack and confirm the CNAME and `asuid` records are removed in the same plan.
- **Verification check:** confirm `asuid.<sub>` or `_dnsauth.<sub>` TXT records exist for each bound hostname.

```bash
dig +short CNAME promo.example.com
dig +short TXT asuid.promo.example.com
dig +short TXT _dnsauth.promo.example.com
```

- **Authorized testing:** include subdomain-takeover checks (OWASP WSTG-CONF-10) in in-scope external attack-surface assessments. Do not claim resources on providers outside an agreed test plan.

## 8. Detection and monitoring

**Log sources:** DNS provider audit logs (CloudTrail `ChangeResourceRecordSets`, Azure Activity Log), cloud resource deletion events, Certificate Transparency monitors, Microsoft Defender for Cloud alerts, scanner output.

**Key signals:**
- A hosting resource is deleted while a DNS record still references its hostname.
- A new certificate appears in CT logs for a subdomain, issued outside your certificate pipeline.
- Defender for App Service alert for dangling DNS entries.

```kusto
// Azure: App Service deletions; join to DNS inventory to find orphaned records
AzureActivity
| where OperationNameValue =~ "MICROSOFT.WEB/SITES/DELETE"
| where ActivityStatusValue =~ "Success"
| extend SiteName = tostring(split(_ResourceId, "/")[-1])
| join kind=inner (
    _GetWatchlist('DnsCnameInventory')   // placeholder watchlist: Hostname, Target
    | extend SiteName = tostring(split(Target, ".")[0])
  ) on SiteName
| project TimeGenerated, Caller, SiteName, Hostname, Target
```

**Expected false positives:** planned migrations where DNS is repointed shortly after deletion, and short-lived preview environments with low TTLs.

## 9. Incident response playbook

1. **Triage:** confirm the subdomain serves content you do not own. Capture the page, response headers and the resolving chain (`dig`), and check CT logs for certificates issued for it.
2. **Contain:** delete or repoint the DNS record immediately. If you still need the hostname, re-create the resource under your own tenant.
3. **Escalate to provider:** report the abusive resource to the hosting provider's abuse channel. Request revocation of any certificates issued during the takeover window through the CA's problem-reporting process.
4. **Scope:** review whether cookies scoped to the parent domain, OAuth redirects, CSP or CORS trusted the subdomain. Check for phishing traffic and credential submissions.
5. **Eradicate:** rotate sessions or tokens that may have been exposed; remove wildcard trust; scan all zones for similar records.
6. **Recover and learn:** add the provider fingerprint to the scanner, update the decommission runbook, and record ownership for every remaining third-party CNAME.

## 10. Implementation checklist

- [ ] All public zones exported and every third-party CNAME mapped to an owner and resource
- [ ] Decommission runbook requires DNS removal before resource deletion
- [ ] DNS records and resources managed in the same IaC stack
- [ ] Azure `asuid` / `_dnsauth` TXT verification records published for bound hostnames
- [ ] Route 53 / Azure DNS alias records used where supported
- [ ] GitHub Pages and SaaS custom domains verified at the organization level
- [ ] Scheduled dangling-CNAME scanner running with auto-ticketing
- [ ] Certificate Transparency monitoring for all organization domains
- [ ] Cookies host-only by default; no wildcard subdomains in CSP, CORS, OAuth lists
- [ ] Alerts for resource deletions that leave DNS references
- [ ] Takedown and certificate-revocation steps in the IR playbook

## 11. References

- OWASP Web Security Testing Guide — WSTG-CONF-10 Test for Subdomain Takeover
- Microsoft Learn — Prevent dangling DNS entries and avoid subdomain takeover
- Microsoft Learn — Azure DNS alias records overview
- Microsoft Learn — Map an existing custom DNS name to Azure App Service (domain verification ID)
- AWS documentation — Choosing between alias and non-alias records (Amazon Route 53)
- GitHub Docs — Verifying your custom domain for GitHub Pages
- MITRE ATT&CK T1584.001 — Compromise Infrastructure: Domains
- RFC 6962 — Certificate Transparency
