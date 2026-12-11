# Dangling DNS records

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [DNS zone transfer and data leakage](../25-dns-domain/08-dns-zone-transfer-and-data-leakage.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md)
> **Standards:** MITRE ATT&CK T1584.001 Compromise Infrastructure: Domains

## 1. Summary

A dangling DNS record is any record in an organization's zone that still points to infrastructure the organization no longer controls. Examples are an A record to a released cloud IP, an NS delegation to a deleted hosted zone or abandoned DNS provider, an MX record to a cancelled mail service, an SPF `include:` of a retired vendor, or a CNAME to a domain that has expired. Whoever later gets that IP, zone, mail tenant or domain receives traffic, email or authentication trust meant for the organization. The control that matters most is continuous reconciliation of every DNS record against an authoritative inventory of owned assets, backed by IaC that removes records when the asset is released.

## 2. How the attack works

DNS records are cheap to create and rarely cleaned up, but the things they point to are often shared, pooled resources. Cloud providers recycle public IPv4 addresses to other customers, managed DNS services let anyone create a hosted zone for any name, and mail and SaaS providers let new tenants claim custom domains. When the organization releases the resource but leaves the record, the record now vouches for someone else's infrastructure.

In depth:
- **Stale A/AAAA to recycled cloud IPs.** A VM or load balancer is deleted and its elastic or public IP returns to the provider pool. Other customers can be allocated that address, sometimes deliberately by cycling allocations, and then receive the hostname's traffic. They may pass HTTP-based certificate validation for it.
- **Dangling NS delegation.** A subdomain is delegated (`dev.example.com NS ...`) to a managed DNS provider, then the hosted zone is deleted. If the provider lets another account create a zone for the same name on those name servers, that account controls every record under the subdomain. Lame delegations (name servers that answer REFUSED or SERVFAIL) are the warning sign.
- **Stale MX and mail authentication.** An MX record still points to a decommissioned mail provider, or SPF includes a vendor the organization no longer uses. A new tenant at that provider could receive mail for the domain or send mail that passes SPF.
- **CNAMEs and SPF includes to expired domains.** A record references a third-party domain that has lapsed. Anyone can re-register it (see [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md)).
- **Other record types:** SRV records for retired services, TXT verification tokens for SaaS tenants no longer owned, and `_acme-challenge` CNAME delegations to retired validation services.

Takeover of a subdomain through an unclaimed hosting resource (bucket, app slot, SaaS page) is covered separately in [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md). This file covers the wider lifecycle problem across all record types.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Asset released: IP, zone, mail tenant or domain"] --> B["DNS record still references it"]
    B --> C["Third party acquires recycled IP, zone or tenant"]
    C --> D["Traffic, mail or delegation now reaches third party"]
    D --> E["Phishing on trusted host, mail interception, SPF pass, cert issuance"]
    IAC["IaC couples record and asset lifecycle"] -.blocks.-> B
    REC["Daily reconciliation of records vs owned assets"] -.blocks.-> B
    AL["Alias records and retained IP pools"] -.blocks.-> C
    DS["Reusable delegation sets and NS audits"] -.blocks.-> C
    MAIL["MX and SPF review with DMARC reject"] -.blocks.-> E
    B --> S1["Alert: record target not in asset inventory"]
    C --> S2["Alert: lame delegation or new cert in CT"]
```

## 4. Threat model

- **Preconditions:** a record in an organization zone references an IP, name server, mail host or domain that the organization has released; the provider re-assigns or allows re-registration of that resource; nobody reconciles DNS against inventory.
- **Assets at risk / impact:** trust in organization hostnames (phishing, cookie scope, CSP/CORS allowlists); inbound email confidentiality; outbound email reputation (SPF passes for an attacker); entire delegated subdomains; issuance of valid certificates for organization names.
- **Affected environments:** public zones on Route 53, Azure DNS, Google Cloud DNS, Cloudflare and on-prem BIND/Windows DNS; AWS Elastic IPs and Azure/GCP public IPs; managed DNS delegations; Microsoft 365, Google Workspace and other mail or SaaS providers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| IaC | Records declared with the asset they reference; destroy removes both | Prevent | P1 |
| Inventory | Daily reconciliation: every A/AAAA IP owned, every NS zone exists, every MX/SPF vendor active | Detect | P1 |
| DNS | Alias records (Route 53 alias, Azure DNS alias) to cloud resources | Prevent | P1 |
| Network | Keep public IPs in reserved pools or BYOIP ranges before reassigning names | Prevent | P2 |
| DNS | Route 53 reusable delegation sets; remove NS delegation before deleting zone | Prevent | P2 |
| Email | MX and SPF review on vendor offboarding; DMARC `p=reject` | Prevent | P1 |
| Process | Decommission checklist covering DNS, verification TXT and SPF entries | Prevent | P1 |
| Monitoring | Lame-delegation and expired-target checks; CT monitoring | Detect | P2 |
| Response | Record removal and certificate revocation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all zones and classify records by target type: owned IP, cloud resource, delegated name server, mail host, third-party domain.
- Build the owned-asset list: elastic and public IPs from every cloud account (`aws ec2 describe-addresses`, `az network public-ip list`), load balancer IPs, BYOIP ranges, on-prem public ranges, and active hosted zones and mail tenants.
- Flag A/AAAA records whose IPs are not in the owned list, NS delegations whose name servers answer REFUSED or SERVFAIL for the child zone, MX hosts of retired providers, and SPF `include:` or CNAME targets on domains that do not resolve or are near expiry.

```bash
# Read-only delegation health check for a delegated child zone
for ns in $(dig +short NS dev.example.com); do
  printf "%s: " "$ns"
  dig +norec +noall +comments @"$ns" dev.example.com SOA | grep -o "status: [A-Z]*"
done
# Healthy: NOERROR with an SOA answer. REFUSED or SERVFAIL = lame, investigate.
```

### Phase 2 — Implement

1. **Reconcile A/AAAA records against owned IPs.** Run this daily and open a ticket for every record whose address is not owned.

```python
import boto3, ipaddress

def owned_ips(regions):
    ips = set()
    for r in regions:
        ec2 = boto3.client("ec2", region_name=r)
        ips |= {a["PublicIp"] for a in ec2.describe_addresses()["Addresses"]}
        for page in ec2.get_paginator("describe_network_interfaces").paginate():
            for ni in page["NetworkInterfaces"]:
                assoc = ni.get("Association", {})
                if "PublicIp" in assoc:
                    ips.add(assoc["PublicIp"])
    return ips

def dangling_a_records(records, owned, owned_ranges):
    """records: (name, ip) pairs from zone export; owned_ranges: on-prem/BYOIP CIDRs."""
    nets = [ipaddress.ip_network(c) for c in owned_ranges]
    return [(n, ip) for n, ip in records
            if ip not in owned and not any(ipaddress.ip_address(ip) in net for net in nets)]
```

2. **Prefer alias records.** Point apex and service names at load balancers, CloudFront or Azure resources with Route 53 alias or Azure DNS alias record sets. When an Azure resource referenced by an alias is deleted, the record set becomes empty instead of dangling.

```bash
az network dns record-set a create \
  --resource-group rg-dns --zone-name example.com --name app \
  --target-resource "/subscriptions/<sub-id>/resourceGroups/rg-app/providers/Microsoft.Network/publicIPAddresses/pip-app"
```

3. **Keep IPs until DNS is gone.** Release an elastic or public IP only after every record referencing it is removed and the TTL has expired. For long-lived public services, use BYOIP or reserved addresses that are never returned to a shared pool.

4. **Manage delegations safely.** Use Route 53 reusable delegation sets so name servers are stable. Delete the NS delegation in the parent zone before deleting the child hosted zone, and keep both in the same IaC stack.

```hcl
resource "aws_route53_zone" "dev" {
  name              = "dev.example.com"
  delegation_set_id = aws_route53_delegation_set.main.id
}

resource "aws_route53_record" "dev_ns" {
  zone_id = aws_route53_zone.parent.zone_id
  name    = "dev.example.com"
  type    = "NS"
  ttl     = 300
  records = aws_route53_zone.dev.name_servers
}
```

5. **Clean up mail records on vendor offboarding.** Remove MX, SPF `include:`, DKIM selector CNAMEs and verification TXT records for retired mail or marketing vendors. Keep DMARC at `p=reject` so leftover SPF trust cannot be abused to send unauthenticated mail from the domain. Publish a null MX (`MX 0 .`) on domains that do not receive mail.

6. **Watch third-party domain dependencies.** For CNAME and SPF targets on domains you do not own, track the expiry of those domains and the contract status of the vendor.

7. **Update the decommission checklist.** Every asset retirement ticket must list the DNS records, verification tokens and SPF entries to remove, and record who confirmed it.

### Phase 3 — Roll out

- **Pilot:** run reconciliation in report-only mode for one cloud account and one zone, and validate the findings with service owners.
- **Broad:** cover all accounts, subscriptions and zones; auto-ticket findings with owner tags.
- **Enforce:** CI policy checks on DNS IaC reject A records with literal IPs that are not in the owned-IP list, and reject NS records without a matching managed zone. DNS cleanup is a gate for closing decommission tickets.
- **Compatibility risks:** some records point to partner-owned IPs on purpose, so allowlist them with an owner and review date. Removing an MX or SPF entry too early can disrupt mail, so stage changes and monitor DMARC aggregate reports.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Zone export and owned-asset inventory | DNS team with cloud platform | M |
| Reconciliation job and ticketing | Security engineering | M |
| Alias record and delegation-set migration | Cloud platform engineering | M |
| Mail record cleanup and DMARC | Messaging team | S |
| Decommission checklist and CI policy | IT service management / DevOps | S |

## 7. Verification and testing

- **Reconciliation test:** add a test record pointing to an address outside the owned list in a test zone and confirm the job flags it.
- **IaC test:** destroy a sandbox stack containing an elastic IP, a hosted zone and their records, and confirm the plan removes the records in the same run.
- **Delegation health:** every delegated child zone returns `NOERROR` with an SOA from each listed name server (see the Phase 1 check).
- **Mail records:** confirm SPF includes only active vendors and that every MX host belongs to a current tenant.

```bash
dig +short TXT example.com | grep "v=spf1"
dig +short MX example.com
dig +short TXT _dmarc.example.com
```

- **Authorized assessment:** include dangling-record checks in in-scope external attack-surface reviews. Do not try to acquire released resources outside an agreed test plan.

## 8. Detection and monitoring

**Log sources:** CloudTrail (`ReleaseAddress`, `DisassociateAddress`, `DeleteHostedZone`, `ChangeResourceRecordSets`), Azure Activity Log (public IP and DNS zone deletions), reconciliation job output, DMARC aggregate reports, and Certificate Transparency monitors.

**Key signals:**
- An IP is released while a DNS record still references it.
- A hosted zone is deleted while the parent still holds its NS delegation.
- DMARC reports show SPF-passing mail from unexpected sources via an old `include:`.
- New certificates for organization hostnames from outside the issuance pipeline.

```spl
index=aws sourcetype=aws:cloudtrail eventName IN ("ReleaseAddress","DeleteHostedZone")
| eval released_ip='requestParameters.publicIp'
| lookup dns_a_records_lookup ip AS released_ip OUTPUT hostname
| where isnotnull(hostname)
| table _time, eventName, userIdentity.arn, released_ip, hostname
```

`dns_a_records_lookup` is a placeholder lookup built from the daily zone export. Note that `ReleaseAddress` for VPC addresses may log only the allocation ID, so map allocation IDs to IPs in the lookup as well.

**Expected false positives:** planned migrations where DNS changes shortly after the release, and IPs intentionally moved to another owned account.

## 9. Incident response playbook

1. **Triage:** identify the record, its target and the current owner of that target (IP WHOIS, name server responses, mail provider). Check whether it serves content, accepts mail or has a certificate in CT logs.
2. **Contain:** remove or correct the record immediately. For a dangling delegation, remove the NS records in the parent zone. For mail, remove the MX record or the SPF include.
3. **Scope:** determine how long the record was dangling and what used the hostname (cookies, OAuth redirects, API clients, partners sending mail). Review DMARC reports for mail sent under the domain.
4. **Eradicate:** ask CAs to revoke certificates issued to third parties during the window. Rotate any secrets or tokens that clients may have sent to the hostname. Report abusive content to the provider.
5. **Recover:** re-point the name to owned infrastructure if it is still needed, and confirm resolution and mail flow.
6. **Lessons learned:** fix the decommission path that missed the record, and add the pattern to the reconciliation rules and CI policy.

## 10. Implementation checklist

- [ ] All zones exported and records classified by target type
- [ ] Owned-asset inventory of IPs, zones and mail tenants across all clouds
- [ ] Daily reconciliation job with auto-ticketing
- [ ] Alias records used for cloud-resource targets
- [ ] IPs released only after referencing records are removed
- [ ] Route 53 reusable delegation sets; NS delegations removed before zone deletion
- [ ] Lame-delegation check for every delegated subdomain
- [ ] MX, SPF, DKIM and verification records reviewed on vendor offboarding
- [ ] DMARC `p=reject` and null MX on non-mail domains
- [ ] Expiry tracking for third-party domains referenced in CNAME or SPF
- [ ] CI policy rejecting unowned literal IPs and orphan NS records
- [ ] Alerts on IP release or zone deletion with live DNS references
- [ ] Certificate Transparency monitoring and revocation steps in the IR playbook

## 11. References

- Microsoft Learn — Prevent dangling DNS entries and avoid subdomain takeover
- Microsoft Learn — Azure DNS alias records overview
- AWS documentation — Amazon Route 53 alias records and reusable delegation sets
- AWS documentation — Elastic IP addresses and Bring your own IP addresses (BYOIP)
- RFC 1912 — Common DNS Operational and Configuration Errors (lame delegation)
- RFC 7208 — Sender Policy Framework (SPF)
- RFC 7489 — DMARC
- RFC 7505 — A "Null MX" No Service Resource Record
- NIST SP 800-81-2 — Secure Domain Name System (DNS) Deployment Guide
- MITRE ATT&CK T1584.001 — Compromise Infrastructure: Domains
