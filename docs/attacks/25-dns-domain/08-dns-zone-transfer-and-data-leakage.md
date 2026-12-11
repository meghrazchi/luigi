# DNS zone transfer and data leakage

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md), [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [DNS rebinding](../25-dns-domain/05-dns-rebinding.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md)
> **Standards:** CWE-200 / MITRE ATT&CK T1590.002 / CAPEC-291

## 1. Summary

DNS zone transfer (AXFR/IXFR) is the mechanism secondary nameservers use to copy a zone from the primary. If a server allows transfers to anyone, a single query hands out a complete map of hostnames, internal addresses, service records and sometimes secrets in TXT records. Related leaks come from publishing internal names in public zones, NSEC zone walking on DNSSEC-signed zones, version banners, and verbose TXT records. The control that matters most is restricting zone transfers to named secondaries authenticated with TSIG keys, combined with split-horizon DNS so internal records never appear on public servers.

## 2. How the attack works

DNS is designed to be queried, but a zone's full contents are meant to be visible only to its own secondaries. Leaks give an attacker a target list without any scanning noise.

In depth:
- **Open AXFR/IXFR.** BIND, Windows DNS, PowerDNS and appliances can be configured to allow transfers to any requester. Older defaults and copy-pasted configs (for example `allow-transfer { any; };`, or Windows "To any server") still appear on the internet, and on internal Active Directory DNS servers where any domain host can pull the whole AD-integrated zone.
- **Split-horizon failures.** Internal hostnames (`vpn-admin`, `jenkins`, `db01`) and RFC 1918 addresses published in the public zone reveal architecture and feed DNS rebinding and SSRF targeting.
- **DNSSEC zone walking.** Plain NSEC records prove non-existence by naming the next existing name, which lets anyone enumerate a signed zone. NSEC3 hashes names (offline cracking is still possible for guessable names); online signing with minimal "white lie" or compact denial responses avoids enumeration.
- **TXT and other record leakage.** Verification tokens, internal notes, outdated SPF includes revealing vendors, and occasionally secrets or keys placed in TXT records.
- **Server fingerprinting and reverse zones.** `version.bind` / `hostname.bind` CHAOS queries reveal software versions; full PTR zones for internal ranges reveal naming conventions.
- **Unauthenticated dynamic updates.** The write-side twin of transfer misconfiguration: `allow-update { any; };` or Windows "Nonsecure and secure" dynamic updates let anyone add or change records.

Why it matters: the information alone is reconnaissance (MITRE T1590.002), but it shortens every later stage: phishing pretexts, finding forgotten admin hosts, targeting dangling records, and choosing exploits by server version. Public research has repeatedly found a notable share of authoritative servers on the internet still permitting AXFR to anyone.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Requester sends AXFR or IXFR to authoritative server"] --> B["Server does not check requester"]
    B --> C["Full zone returned"]
    C --> D["Internal hosts, IPs and TXT data disclosed"]
    D --> E["Targeted attacks on exposed hosts"]
    W["NSEC zone walking on signed zone"] --> D
    T["allow-transfer limited to secondaries with TSIG"] -.blocks.-> B
    WIN["Windows zone transfers off or to listed servers only"] -.blocks.-> B
    S["Split-horizon: internal records only on internal DNS"] -.blocks.-> D
    N["NSEC3 or online signing with minimal denial"] -.blocks.-> W
    H["Record hygiene: no secrets in TXT, hide version"] -.blocks.-> D
    B --> D1["Alert on AXFR from unknown source"]
```

## 4. Threat model

- **Preconditions:** an authoritative or internal DNS server reachable by the attacker permits transfers to unauthenticated or overly broad sources; or public zones contain internal or sensitive data; or the zone uses plain NSEC.
- **Assets at risk / impact:** confidentiality of network topology, hostnames and internal addressing; disclosure of tokens or secrets in TXT records; integrity of zones if dynamic updates are open; increased likelihood and precision of follow-on attacks.
- **Affected environments:** self-hosted BIND, PowerDNS, Knot and NSD servers; Windows DNS and Active Directory-integrated zones; DNS appliances and IPAM systems; hybrid setups syncing to cloud DNS; managed DNS with secondary transfer features.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authoritative DNS | `allow-transfer` limited to secondaries and TSIG key | Prevent | P1 |
| Authoritative DNS | Global default `allow-transfer { none; };`, per-zone exceptions | Prevent | P1 |
| Windows DNS | Zone transfers disabled or "Only to the following servers" | Prevent | P1 |
| Authoritative DNS | `allow-update { none; };` or TSIG/GSS-TSIG; Windows "Secure only" updates | Prevent | P1 |
| Architecture | Split-horizon: internal names on internal resolvers only | Prevent | P1 |
| DNSSEC | NSEC3 (iterations 0, no salt) or online signing with minimal denial | Prevent | P2 |
| Hygiene | No secrets in TXT, remove stale tokens, hide `version.bind` | Prevent | P2 |
| Network | Firewall TCP/53 on authoritative servers to known secondaries where feasible | Prevent | P3 |
| Monitoring | Log and alert on transfer requests and refusals | Detect | P2 |
| Response | Leak assessment and record cleanup playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every authoritative server (primary, secondaries, hidden primaries, appliances, DCs running DNS) and every zone they serve.
- Review transfer and update settings: BIND `allow-transfer`, `allow-update`, `update-policy`; Windows zone properties (Zone Transfers and Dynamic updates); PowerDNS `allow-axfr-ips` and `disable-axfr`.
- From an authorized external host, verify each public authoritative server refuses transfers (see section 7).
- Export public zones and flag internal names, RFC 1918 addresses, stale verification tokens and anything that looks like a secret.
- Check DNSSEC denial type (NSEC vs NSEC3) for signed zones.

### Phase 2 — Implement

1. **BIND: deny by default, allow named secondaries with TSIG.** Generate a key with `tsig-keygen -a hmac-sha256 xfr-example > /etc/bind/xfr-example.key` and reference it:

```text
include "/etc/bind/xfr-example.key";

options {
    allow-transfer { none; };
    allow-update   { none; };
    version "not disclosed";
    hostname none;
};

zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.db";
    allow-transfer { key xfr-example; };
    also-notify { 203.0.113.53 key xfr-example; };
};
```

On the secondary, add `server 198.51.100.53 { keys { xfr-example; }; };` and `primaries { 198.51.100.53 key xfr-example; };` in the zone.

2. **Windows DNS.** Disable transfers on AD-integrated zones that do not need them (AD replication does not use zone transfers), and limit others to specific servers. Require secure dynamic updates:

```powershell
# Disable transfers entirely
Set-DnsServerPrimaryZone -Name "corp.example.com" -SecureSecondaries NoTransfer

# Or allow only listed secondaries
Set-DnsServerPrimaryZone -Name "dmz.example.com" `
  -SecureSecondaries TransferToSecureServers -SecondaryServers "10.10.1.53","10.20.1.53"

# Secure-only dynamic updates for AD-integrated zones
Set-DnsServerPrimaryZone -Name "corp.example.com" -DynamicUpdate Secure

Get-DnsServerZone | Select-Object ZoneName, ZoneType, SecureSecondaries, DynamicUpdate
```

3. **PowerDNS Authoritative.** Set `allow-axfr-ips=` to the secondaries only (or `disable-axfr=yes` where no secondaries exist) and use per-domain TSIG via `pdnsutil` for permitted transfers.
4. **Split-horizon.** Serve internal names only from internal resolvers (BIND `view` with `match-clients`, Windows split-brain zones, cloud private hosted zones). Remove internal records from public zones.
5. **DNSSEC denial.** Prefer online signing with minimal denial where the provider supports it; otherwise use NSEC3 with RFC 9276 parameters:

```text
dnssec-policy "standard-nsec3" {
    nsec3param iterations 0 optout no salt-length 0;
};
zone "example.com" { type primary; file "example.com.db"; dnssec-policy "standard-nsec3"; };
```

NSEC3 only slows enumeration of guessable names; do not treat any public zone as secret.
6. **Record hygiene.** Never put secrets in DNS. Remove domain-verification TXT tokens once verification is complete where the service allows it, and prune stale SPF includes and service records.
7. **Network restriction.** Where architecture permits, restrict TCP/53 on primaries to known secondaries (UDP/53 must stay open for queries).
8. **Config as code.** Manage zones and server config in version control with a CI lint that fails on `allow-transfer { any; }`, `allow-update { any; }` or RFC 1918 addresses in public zone files.

### Phase 3 — Roll out

- **Pilot:** apply TSIG-protected transfers to one primary/secondary pair; confirm serial numbers stay in sync after NOTIFY.
- **Broad:** roll out to all zones; switch global defaults to `none`; migrate Windows zones to `NoTransfer` or listed servers.
- **Enforce:** CI lint blocks unsafe configs; quarterly external transfer checks.
- **Compatibility risks:** third-party secondary DNS providers, monitoring tools or IPAM sync jobs that rely on AXFR will break until they are given a TSIG key or listed IP; removing internal names from public zones can break VPN or remote clients that relied on them. **Rollback:** re-add the specific secondary IP or key, never revert to `any`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Transfer and update restrictions (BIND, PowerDNS) | DNS / network team | S |
| Windows DNS zone settings | Directory services team | S |
| Split-horizon redesign | Network architecture | M |
| DNSSEC denial configuration | DNS team | S |
| Record hygiene and CI lint | DNS team / DevOps | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Transfer refusal:** from an authorized host that is not a secondary, a transfer attempt must fail; from a secondary with the key, it must succeed.

```bash
dig AXFR example.com @ns1.example.com            # expect: "Transfer failed."
dig AXFR example.com @ns1.example.com -k /etc/bind/xfr-example.key   # from secondary: succeeds
dig CH TXT version.bind @ns1.example.com +short  # expect: "not disclosed" or refused
named-checkconf -z /etc/bind/named.conf
```

- **Windows:** `Get-DnsServerZone` shows `SecureSecondaries` as `NoTransfer` or `TransferToSecureServers` and `DynamicUpdate` as `Secure` for AD zones.
- **Zone content:** the CI lint finds no private addresses or disallowed TXT patterns in public zone files.
- **DNSSEC:** `dig +dnssec` on a non-existent name returns NSEC3 records (or minimal denial), not plain NSEC chains.

## 8. Detection and monitoring

**Log sources:** BIND `xfer-out` and `security` log categories, Windows DNS Server audit and analytical logs, PowerDNS logs, Zeek `dns.log`, firewall logs for TCP/53.

**Key signals:**
- AXFR or IXFR requests from any source that is not a listed secondary.
- Transfer refusals (repeated refusals suggest reconnaissance); successful transfers to unknown addresses are high severity.
- CHAOS-class `version.bind` queries, and high-volume sequential queries against non-existent names (zone walking).
- Dynamic update requests refused or accepted from unexpected clients.

```spl
index=dns sourcetype=zeek_dns (qtype_name=AXFR OR qtype_name=IXFR)
| search NOT id.orig_h IN ("203.0.113.53", "10.10.1.53", "10.20.1.53")
| stats count values(query) AS zones values(rcode_name) AS results BY id.orig_h id.resp_h
| sort - count
```

**Expected false positives:** new secondaries or DNS provider IP changes not yet allowlisted, internal DNS monitoring tools, authorized security scans.

## 9. Incident response playbook

1. **Triage:** confirm whether a transfer succeeded (server logs, Zeek), which zones were transferred and to which address.
2. **Contain:** apply `allow-transfer { none; }` or `NoTransfer` immediately on the affected server, then re-add legitimate secondaries with TSIG; block the source at the firewall.
3. **Eradicate:** review the leaked zone for sensitive data; rotate any secrets or tokens found in records; remove internal records from public zones; if dynamic updates were open, audit for added or changed records and restore from the known-good zone in version control.
4. **Recover:** increase monitoring on hosts revealed by the leak, especially admin and legacy systems; prioritize patching and dangling-record cleanup for them.
5. **Lessons learned:** add the server to the config-as-code pipeline and CI lint; include the check in periodic external attack-surface reviews.

## 10. Implementation checklist

- [ ] Inventory of all authoritative and internal DNS servers and zones
- [ ] Global `allow-transfer { none; }` and per-zone TSIG-protected exceptions
- [ ] Windows zones set to `NoTransfer` or `TransferToSecureServers`
- [ ] `allow-update { none; }` or TSIG / Windows `Secure` dynamic updates
- [ ] PowerDNS `allow-axfr-ips` / `disable-axfr` configured
- [ ] Split-horizon: no internal names or RFC 1918 addresses in public zones
- [ ] NSEC3 with iterations 0 or minimal-denial online signing
- [ ] No secrets in TXT records; stale verification tokens removed
- [ ] `version.bind` and `hostname.bind` hidden
- [ ] CI lint for unsafe transfer/update settings and private addresses
- [ ] Alerts on AXFR/IXFR from non-secondaries
- [ ] Quarterly authorized external transfer check

## 11. References

- RFC 5936 DNS Zone Transfer Protocol (AXFR) and RFC 1995 Incremental Zone Transfer (IXFR)
- RFC 8945 Secret Key Transaction Authentication for DNS (TSIG)
- RFC 5155 DNSSEC Hashed Authenticated Denial of Existence (NSEC3) and RFC 9276 NSEC3 parameter guidance
- BIND 9 Administrator Reference Manual (`allow-transfer`, `allow-update`, `tsig-keygen`, `dnssec-policy`)
- Microsoft Learn: DnsServer PowerShell module (`Set-DnsServerPrimaryZone`)
- PowerDNS Authoritative Server documentation (`allow-axfr-ips`, `disable-axfr`)
- NIST SP 800-81-2 Secure Domain Name System (DNS) Deployment Guide
- MITRE ATT&CK T1590.002 Gather Victim Network Information: DNS; CAPEC-291; CWE-200
