# DNS tunneling

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [Fileless malware](../11-malware-endpoint/08-fileless-malware.md)
> **Standards:** MITRE ATT&CK T1071.004, T1572, T1048

## 1. Summary

DNS tunneling smuggles data and command-and-control (C2) traffic inside DNS queries and responses, using the fact that DNS is almost always allowed out of a network. Malware encodes data into subdomain labels of an attacker-controlled domain and receives instructions in record data. The most important control is forcing all DNS through controlled internal resolvers (blocking direct DNS and unmanaged DoH egress) so that every query is logged, filtered by a DNS firewall and analysable for tunneling patterns.

## 2. How the attack works

Data and command-and-control are smuggled inside DNS queries and responses to bypass egress controls.

Because DNS is almost always allowed outbound, malware encodes data into subdomain labels and receives replies in records, creating a covert channel for exfiltration or C2 even on restrictive networks. The queries traverse the organization's own recursive resolvers to the attacker's authoritative name server for a domain they control, so even networks that block direct outbound traffic leak through the resolver chain. Tunneled traffic tends to produce many unique, long, high-entropy subdomains under a single registered domain, heavy use of TXT, NULL or CNAME records, and steady query volume from one host. Encrypted DNS (DoH) from endpoints can bypass the corporate resolver entirely if not controlled.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Malware on endpoint encodes data in subdomain labels"] --> A2["Query sent directly or via corporate resolver"]
    A2 --> A3["Resolver recurses to attacker authoritative server"]
    A3 --> A4["Attacker decodes data and replies with commands in TXT or NULL"]
    C1["Block direct DNS 53 and 853 and public DoH from clients"] -.blocks.-> A2
    C2["DNS firewall RPZ with threat feeds and newly registered domain blocking"] -.blocks.-> A3
    C3["EDR blocks malware execution"] -.blocks.-> A1
    D1["Detect: entropy, label length, unique subdomain counts"] -.detects.-> A3
    D2["Detect: Sysmon Event 22 process attribution, GuardDuty DNSDataExfiltration"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Code execution on an internal host; outbound DNS resolution of external domains permitted (directly or via resolver); no inspection of query content or volume.
- **Assets at risk / impact:** Confidential data exfiltrated at low bandwidth over long periods; persistent C2 enabling further compromise; evasion of proxies and DLP.
- **Affected environments:** Corporate endpoints and servers, segmented server networks that still resolve external names, cloud workloads using VPC resolvers, OT networks with DNS access, any browser able to use DoH.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Egress firewall | Allow 53/853 only from designated resolvers | Prevent | P1 |
| Browser policy | Control DoH (`DnsOverHttpsMode`, Firefox canary domain) | Prevent | P1 |
| Proxy | Block known public DoH endpoints | Prevent | P2 |
| Resolver | DNS firewall (RPZ, Route 53 Resolver DNS Firewall, Umbrella, Cloudflare Gateway) | Prevent | P1 |
| Resolver | Block newly registered / uncategorized domains where feasible | Prevent | P3 |
| Logging | Full query logging with client attribution | Detect | P1 |
| Analytics | Entropy, label length, unique-subdomain, TXT/NULL ratio detections | Detect | P1 |
| Endpoint | Sysmon Event ID 22 / EDR DNS telemetry | Detect | P2 |
| Process | Domain sinkhole and host isolation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run firewall reports for outbound UDP/TCP 53 and TCP 853 from any source other than approved resolvers.
- Identify DoH usage: proxy logs for known DoH hostnames, browser policy state.
- Confirm resolver query logging is on and retained, with client IP visibility (forwarders can hide the original client).
- Baseline normal query volume per host and typical record-type mix.

### Phase 2 — Implement

1. Egress: allow TCP/UDP 53 and 853 only from designated internal resolvers; block direct DNS from clients at the firewall.

```bash
# Only the internal resolver may talk DNS to the Internet
iptables -A FORWARD -s 10.0.0.53/32 -p udp --dport 53 -j ACCEPT
iptables -A FORWARD -s 10.0.0.53/32 -p tcp --dport 53 -j ACCEPT
iptables -A FORWARD -p udp --dport 53 -j LOG --log-prefix "DNS-EGRESS-DROP "
iptables -A FORWARD -p udp --dport 53 -j DROP
iptables -A FORWARD -p tcp -m multiport --dports 53,853 -j DROP
```

2. Control DoH: block known public DoH endpoints at the proxy, set Chrome/Edge policy `DnsOverHttpsMode` to `off` (or to your resolver via `DnsOverHttpsTemplates`), and answer NXDOMAIN for Firefox's canary domain `use-application-dns.net`. Windows registry equivalent for Chrome:

```text
HKLM\SOFTWARE\Policies\Google\Chrome
  DnsOverHttpsMode (REG_SZ) = off
HKLM\SOFTWARE\Policies\Microsoft\Edge
  DnsOverHttpsMode (REG_SZ) = off
```

For Firefox managed deployments, also set the `DNSOverHTTPS` enterprise policy with `Enabled: false` and `Locked: true`.

3. Add a DNS firewall: BIND/Infoblox RPZ, AWS Route 53 Resolver DNS Firewall, Cisco Umbrella, or Cloudflare Gateway with threat-intel feeds. BIND RPZ:

```conf
options {
    response-policy { zone "rpz.local"; };
};
zone "rpz.local" {
    type primary;
    file "/etc/bind/db.rpz.local";
    allow-query { none; };
};
// db.rpz.local entries, e.g.:  badtunnel.example  CNAME .   (returns NXDOMAIN)
// Canary:  use-application-dns.net  CNAME .
```

4. AWS: associate a Route 53 Resolver DNS Firewall rule group using AWS Managed Domain Lists with every VPC, with `BLOCK` action and `NXDOMAIN` response.
5. Log every query (Route 53 Resolver query logging, BIND `querylog`, Windows DNS analytic log, Zeek `dns.log`) and compute per-domain unique-subdomain counts, label length, entropy, and TXT/NULL record ratios.
6. Deploy Sysmon with Event ID 22 (DNSEvent) enabled to attribute queries to processes on Windows endpoints.

### Phase 3 — Roll out

- **Pilot:** Put egress rules in log-only mode for two weeks to find devices hard-coded to public resolvers (appliances, IoT, developer machines).
- **Broad:** Re-point exceptions to internal resolvers; enable DoH policies via GPO/MDM; enable DNS firewall in alert mode, then block.
- **Enforce:** Switch firewall rules to DROP; make DNS firewall blocking; alert on any `DNS-EGRESS-DROP`.
- **Compatibility risks:** Appliances with hard-coded public DNS; VPN clients; developer tooling using DoH; over-aggressive domain blocks. **Rollback:** move rules back to log-only; add RPZ passthru entries (`rpz-passthru`) for false positives.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Egress firewall rules | Network security | S |
| DoH browser policies | Endpoint / desktop engineering | S |
| DNS firewall deployment | DNS team / cloud platform | M |
| Query logging pipeline | SOC engineering | M |
| Tunneling analytics | Detection engineering | M |

## 7. Verification and testing

- From a test workstation, confirm queries to an external resolver time out (`dig @9.9.9.9 example.com` fails) while internal resolution works.
- Check `chrome://policy` / `edge://policy` shows the DoH policy applied; Firefox `about:policies` shows `DNSOverHTTPS` locked.
- `dig use-application-dns.net @internal-resolver` returns NXDOMAIN.
- Query a known RPZ test entry and confirm NXDOMAIN plus a log record.
- In an authorized, in-scope exercise, generate synthetic high-entropy queries to a domain you own and confirm detections fire within the expected time.

## 8. Detection and monitoring

- **Log sources:** Zeek `dns.log`, resolver query logs, Route 53 Resolver query logs, Windows DNS analytic log, Sysmon Event ID 22, firewall logs, GuardDuty.
- **Key signals:** Hosts generating many unique long/high-entropy subdomains under one domain; unusual TXT/NULL volume; `DNS-EGRESS-DROP` firewall hits; GuardDuty `Trojan:EC2/DNSDataExfiltration` findings; non-browser processes making large numbers of DNS queries.
- **Example detection (KQL, Defender for Endpoint / Sentinel with Sysmon 22 normalized to DnsEvents-like fields):**

```kusto
DnsEvents
| where TimeGenerated > ago(1h)
| extend parts = split(Name, ".")
| extend base = strcat(tostring(parts[-2]), ".", tostring(parts[-1]))
| extend label = tostring(parts[0])
| summarize uniq_sub = dcount(Name), avg_len = avg(strlen(label)),
            txt = countif(QueryType == "TXT"), total = count()
          by ClientIP, base
| where uniq_sub > 200 and avg_len > 30
| order by uniq_sub desc
```

- **Expected false positives:** Security and anti-virus products that use DNS lookups for reputation (hashes encoded in labels), CDNs and telemetry services with long hashed subdomains, DKIM/SPF lookups by mail servers. Maintain an allowlist by base domain.

## 9. Incident response playbook

1. **Triage:** Identify the host and process (Sysmon 22, EDR) generating the queries, the base domain, start time and estimated data volume (sum of label bytes).
2. **Contain:** Sinkhole or block the domain in RPZ/DNS firewall; isolate the host via EDR.
3. **Eradicate:** Remove the malware and persistence; check other hosts for queries to the same domain or name servers.
4. **Recover:** Reimage if needed; assess and notify on exfiltrated data based on decoded volume and content where possible; rotate credentials from the host.
5. **Lessons learned:** Close egress gaps (direct DNS, DoH), add the domain and its name-server infrastructure to blocklists, and tune analytics thresholds.

## 10. Implementation checklist

- [ ] Outbound 53/853 allowed only from internal resolvers
- [ ] Firewall logs and alerts on blocked direct DNS
- [ ] Chrome/Edge `DnsOverHttpsMode` and Firefox `DNSOverHTTPS` policies deployed
- [ ] `use-application-dns.net` returns NXDOMAIN internally
- [ ] Known public DoH endpoints blocked at the proxy
- [ ] DNS firewall (RPZ / Route 53 DNS Firewall / Umbrella / Gateway) in block mode
- [ ] Query logging enabled with client attribution and retention
- [ ] Sysmon Event ID 22 collected from Windows endpoints
- [ ] Entropy / unique-subdomain / TXT-ratio detection rules live
- [ ] GuardDuty enabled with DNS log source
- [ ] Sinkhole and host-isolation runbook documented

## 11. References

- NIST SP 800-81-2, Secure Domain Name System (DNS) Deployment Guide
- CISA / NSA guidance: Selecting a Protective DNS Service
- ISC BIND 9 ARM: Response Policy Zones
- AWS documentation: Route 53 Resolver DNS Firewall; Resolver query logging; GuardDuty finding types
- Chrome Enterprise policy list (DnsOverHttpsMode, DnsOverHttpsTemplates); Mozilla Firefox enterprise policies (DNSOverHTTPS)
- Microsoft Sysinternals Sysmon documentation (Event ID 22)
- MITRE ATT&CK T1071.004 Application Layer Protocol: DNS; T1572 Protocol Tunneling; T1048 Exfiltration Over Alternative Protocol
