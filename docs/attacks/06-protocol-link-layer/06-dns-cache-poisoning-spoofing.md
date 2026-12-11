# DNS cache poisoning / spoofing

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** High · **Related:** [DNS cache poisoning (network view)](../10-network/03-dns-cache-poisoning.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md), [Packet injection and fragmentation attacks](05-packet-injection-and-fragmentation-attacks.md), [DNS tunneling](../10-network/04-dns-tunneling.md)
> **Standards:** CWE-345 (Insufficient Verification of Data Authenticity) / CAPEC-142 (DNS Cache Poisoning) / MITRE ATT&CK T1557 (Adversary-in-the-Middle)

## 1. Summary

Recursive resolvers cache DNS answers; if an attacker gets a forged answer accepted — by guessing the transaction ID and source port, racing the real reply, or exploiting fragmentation or side channels — every user of that resolver is sent to attacker infrastructure until the record expires. The control that matters most is **DNSSEC validation on recursive resolvers** (and signing your own zones), backed by maximum query entropy and forcing clients to use those validating resolvers over encrypted transport.

## 2. How the attack works

A resolver caches DNS answers. If an attacker can get a forged answer accepted — by guessing the query's transaction ID and source port, or by racing the legitimate reply — the resolver caches the wrong IP and sends every subsequent user to attacker servers.

The Kaminsky attack showed how spoofing responses for many non-existent subdomains lets an attacker inject a poisoned record for an entire domain before the real reply arrives; weak randomization of the 16-bit transaction ID and source port made this feasible. Fragmentation-based and side-channel port-inference variants have revived the attack even after source-port randomization became standard.

On the local network, an on-path attacker (via ARP spoofing, rogue DHCP or rogue RA) can simply answer client queries directly — "DNS spoofing" — which DNSSEC validation at the client's resolver and encrypted client-to-resolver transport counter.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker triggers resolver queries"] --> A2["Floods forged responses - guess TXID and port"]
  A2 --> A3["Forged answer wins race"]
  A3 --> A4["Poisoned record cached"]
  A4 --> A5["Users sent to attacker server"]
  B1["On-path attacker on LAN"] --> B2["Answers client queries directly"]
  B2 --> A5

  C1["Source port randomization, 0x20, DNS cookies"] -.blocks.-> A2
  C2["unwanted-reply-threshold, harden-glue, bailiwick"] -.blocks.-> A3
  C3["DNSSEC validation - bogus answers rejected"] -.blocks.-> A4
  C4["Sign own zones, publish DS"] -.blocks.-> A4
  C5["DoT or DoH to validating resolver"] -.blocks.-> B2
  C6["Block outbound 53 and 853 to other resolvers"] -.blocks.-> B2
  C7["TLS and HSTS on destination services"] -.blocks.-> A5

  D1["Detect: validation failures, unwanted reply alarms"] -.observes.-> A3
  D2["Detect: client DNS to unapproved resolvers"] -.observes.-> B2
```

## 4. Threat model

- **Preconditions:** A recursive resolver reachable for triggering queries (open or internal), weak entropy or a side channel, no DNSSEC validation, or target zones that are unsigned; for local spoofing, on-path position and cleartext client DNS.
- **Assets at risk / impact:** Redirection of users to phishing/malware sites, credential theft, email interception (MX poisoning), software update hijacking, certificate issuance abuse (domain validation), large blast radius as all resolver users are affected.
- **Affected environments:** Enterprise recursive resolvers (BIND, Unbound, Windows DNS), ISP resolvers, home routers with forwarding resolvers, clients configured via DHCP for DNS, authoritative zones without DNSSEC.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Recursive resolver | DNSSEC validation (`auto-trust-anchor-file`, `dnssec-validation auto`) | Prevent | P1 |
| Recursive resolver | Source port randomization, 0x20 (`use-caps-for-id`), DNS cookies | Prevent | P1 |
| Recursive resolver | `harden-glue`, `harden-dnssec-stripped`, `harden-referral-path`, `unwanted-reply-threshold` | Prevent | P2 |
| Windows DNS | Large socket pool, cache locking 100%, DNSSEC trust anchors | Prevent | P1 |
| Authoritative | Sign zones (`dnssec-policy`, managed DNSSEC), publish DS | Prevent | P1 |
| Client | DoT/DoH to approved validating resolver | Prevent | P2 |
| Firewall | Block outbound 53/853 to non-approved resolvers | Prevent | P2 |
| Monitoring | Validation failures, unwanted replies, SERVFAIL spikes, unapproved resolver traffic | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all recursive resolvers and forwarders (including branch-office routers and domain controllers).
- Check validation: `dig +dnssec @<resolver> ietf.org` (look for `ad` flag) and `dig @<resolver> dnssec-failed.org` (should SERVFAIL).
- Confirm resolvers are not open to the Internet.
- Check whether your own public zones are signed (DNSViz) and whether DS records are published.
- Use firewall/NetFlow logs to find clients querying external resolvers directly.

### Phase 2 — Implement

1. **Unbound** recursive resolvers:

```yaml
# unbound.conf
server:
  auto-trust-anchor-file: "/var/lib/unbound/root.key"
  harden-dnssec-stripped: yes
  harden-glue: yes
  harden-referral-path: yes
  use-caps-for-id: yes
  unwanted-reply-threshold: 10000000
  val-log-level: 2
  access-control: 10.0.0.0/8 allow
  access-control: 0.0.0.0/0 refuse
```

2. **BIND 9** recursive resolvers: `dnssec-validation auto;` with DNS cookies (on by default in current releases); restrict recursion with `allow-recursion { internal; };`.
3. **Windows DNS Server:** keep the socket pool large and cache locking at 100%; configure root trust anchors so it validates DNSSEC.

```powershell
dnscmd /Config /SocketPoolSize 10000
Set-DnsServerCache -LockingPercent 100
Add-DnsServerTrustAnchor -Root          # retrieve root trust anchors
Get-DnsServerSetting -All | Select-Object SocketPoolSize, EnableDnsSec
```

4. **Sign your own zones:** BIND `dnssec-policy default;` with `inline-signing yes;`, or managed signing (for example `aws route53 enable-hosted-zone-dnssec` plus publishing the DS at the registrar).

```text
zone "example.com" {
    type primary;
    file "/var/named/example.com.db";
    dnssec-policy default;
    inline-signing yes;
};
```

5. **Clients:** force DoT/DoH to your validating resolver — Windows 11 GPO "Configure DNS over HTTPS (DoH) name resolution" under Administrative Templates > Network > DNS Client; systemd-resolved:

```ini
# /etc/systemd/resolved.conf.d/secure-dns.conf
[Resolve]
DNS=10.0.0.53#dns.corp.example
DNSOverTLS=yes
DNSSEC=yes
```

6. **Firewall:** block outbound 53/853 to anything other than approved resolvers; consider blocking known public DoH endpoints for managed devices.
7. Pair with link-layer controls (DAI, DHCP snooping, RA Guard) so on-path DNS spoofing positions are hard to obtain.

### Phase 3 — Roll out

- **Pilot:** enable validation on one resolver pair; watch SERVFAIL rates for domains with broken DNSSEC and create negative trust anchors only where justified and time-limited.
- **Broad:** move all resolvers to validation; then point DHCP-delivered DNS at validating resolvers; then enforce encrypted client DNS on managed devices.
- **Enforce:** egress firewall blocks for other resolvers; config compliance for resolver settings.
- **Compatibility risks:** misconfigured third-party DNSSEC causes SERVFAIL; split-horizon internal zones must be handled (insecure internal names or local zones); DoH/DoT can conflict with captive portals and DNS-based security filters.
- **Rollback:** disable validation temporarily (`dnssec-validation no;` / remove trust anchor) or add negative trust anchors per domain; revert client policy via GPO.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Resolver hardening and validation | DNS / infrastructure team | M |
| Zone signing and DS publication | DNS team with registrar owner | M |
| Client encrypted DNS policy | Endpoint engineering | M |
| Egress DNS restrictions | Network security | S |
| DNS monitoring | Detection engineering | S |

## 7. Verification and testing

- `dig @<resolver> dnssec-failed.org` returns SERVFAIL, and `dig +dnssec @<resolver> ietf.org` shows the `ad` flag.
- `unbound-checkconf` / `named-checkconf` validate syntax in CI before deployment.
- DNSViz confirms your own zones' chain of trust; `dig +dnssec DS example.com @<parent-ns>` shows the DS.
- `resolvectl status` on Linux clients shows DNSOverTLS and DNSSEC enabled; Windows clients show DoH policy applied.
- From a test client, attempt a query to an external resolver on port 53 and confirm it is blocked at the firewall.
- Confirm source port randomization with an authorized resolver entropy test service or by inspecting query source ports in packet captures.

## 8. Detection and monitoring

**Log sources:** resolver logs (Unbound `val-log-level` output, BIND `dnssec` and `security` categories, Windows DNS analytical log), firewall/NetFlow, Zeek `dns.log`.

**Key signals:** DNSSEC validation failures, Unbound "unwanted reply" threshold messages, spikes in SERVFAIL or in responses with mismatched IDs, client DNS traffic to non-approved resolvers, sudden TTL or answer changes for high-value domains.

```kql
// Microsoft Sentinel: DNS traffic to unapproved resolvers (firewall logs)
let approved = dynamic(["10.0.0.53","10.0.0.54"]);
CommonSecurityLog
| where DestinationPort in (53, 853)
| where not(DestinationIP in (approved))
| where not(SourceIP in (approved))
| summarize Queries=count(), Targets=make_set(DestinationIP, 20) by SourceIP, bin(TimeGenerated, 1h)
| where Queries > 20
```

**Expected false positives:** domains with broken DNSSEC (validation failures), guest/BYOD devices with hardcoded resolvers, legitimate appliances using vendor resolvers, burst SERVFAILs during upstream outages.

## 9. Incident response playbook

1. **Triage:** confirm poisoning by comparing the resolver's cached answer (`unbound-control dump_cache`, `rndc dumpdb -cache`) with authoritative answers; identify affected names and time window.
2. **Contain:** flush the poisoned names (`unbound-control flush <name>`, `rndc flushname <name>`, `Clear-DnsServerCache`); temporarily point clients to a known-good resolver; block attacker IPs.
3. **Eradicate:** enable/repair DNSSEC validation and entropy settings; close the path (open recursion, missing egress controls, on-path foothold).
4. **Recover:** identify users who resolved poisoned names (resolver/Zeek logs) and reset credentials entered on attacker sites; check for malware delivered via redirected downloads.
5. **Lessons learned:** sign affected zones if they were yours; tighten monitoring of high-value names.

## 10. Implementation checklist

- [ ] Inventory of resolvers and forwarders
- [ ] DNSSEC validation enabled on all recursive resolvers
- [ ] Hardening options (`harden-*`, `use-caps-for-id`, `unwanted-reply-threshold`) set
- [ ] Recursion restricted to internal clients
- [ ] Windows DNS socket pool and cache locking configured; trust anchors added
- [ ] Own zones signed and DS published
- [ ] Clients use DoT/DoH to approved validating resolvers
- [ ] Egress 53/853 restricted to approved resolvers
- [ ] Config validation (`unbound-checkconf` / `named-checkconf`) in CI
- [ ] Validation failure and unwanted-reply alerts
- [ ] Unapproved resolver traffic alert
- [ ] Cache flush procedure documented in IR runbook

## 11. References

- RFC 4033, 4034, 4035 (DNSSEC) and RFC 5452 (Measures for Making DNS More Resilient against Forged Answers)
- RFC 7873 (DNS Cookies), RFC 7858 (DNS over TLS), RFC 8484 (DNS over HTTPS)
- NIST SP 800-81-2 (Secure Domain Name System Deployment Guide)
- Unbound and BIND 9 Administrator Reference Manual (DNSSEC sections)
- Microsoft Learn: "DNS socket pool", "DNS cache locking", "DNSSEC in Windows Server"
- CAPEC-142
