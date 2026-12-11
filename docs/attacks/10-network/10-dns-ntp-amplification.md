# DNS / NTP amplification

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [SYN flood](../10-network/08-syn-flood.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [DNS tunneling](../10-network/04-dns-tunneling.md), [Packet injection and fragmentation attacks](../06-protocol-link-layer/05-packet-injection-and-fragmentation-attacks.md)
> **Standards:** CWE-406 / MITRE ATT&CK T1498.002 / CAPEC-490

## 1. Summary

Amplification (reflection) attacks send small requests with the victim's spoofed source address to open UDP services such as DNS resolvers, NTP servers, memcached, SSDP and CLDAP, which then send much larger replies to the victim. Your organization can be either the victim or, if you run open services, an unwitting reflector. The most important controls are to never run open reflectors (restrict recursion, disable monlist, rate-limit responses) and to implement BCP 38 anti-spoofing so your network cannot originate spoofed traffic; victims rely on upstream scrubbing.

## 2. How the attack works

Small spoofed requests to open resolvers or NTP servers trigger large replies aimed at the victim.

Spoofing the victim's source address, the attacker elicits responses many times larger than the request (amplification), multiplying their bandwidth against the target. UDP is connectionless, so the reflector cannot tell the request was forged. Amplification factors vary by protocol: DNS ANY or DNSSEC-heavy responses, the legacy NTP `monlist` command (returning a list of recent clients), memcached over UDP, SSDP and CLDAP have all been used in record-scale attacks. The attack depends on two systemic failures: networks that let spoofed packets leave (no BCP 38 filtering) and services that answer anyone on the Internet.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker on network without anti-spoofing"] --> A2["Sends small UDP requests with victim source IP"]
    A2 --> A3["Open resolvers, NTP, memcached, SSDP, CLDAP reply"]
    A3 --> A4["Large replies converge on victim"]
    A4 --> A5["Victim links saturated"]
    C1["BCP 38 and BCP 84: uRPF and ingress ACLs"] -.blocks.-> A2
    C2["Restrict recursion, RRL, NTP restrict noquery, memcached UDP off"] -.blocks.-> A3
    C3["Edge blocks of UDP 1900, 389, 11211"] -.blocks.-> A3
    C4["Upstream scrubbing and ISP filtering"] -.blocks.-> A5
    D1["Detect: NetFlow large UDP from ports 53, 123, 389, 1900, 11211"] -.detects.-> A4
    D2["Detect: Shadowserver reports naming your reflectors"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions (as victim):** Attacker can send spoofed packets from some network; large populations of open reflectors exist; you lack upstream scrubbing capacity.
- **Preconditions (as reflector):** You run DNS, NTP, memcached, SSDP, CLDAP or similar UDP services reachable from the Internet that answer unauthenticated queries with large responses.
- **Assets at risk / impact:** Availability of your links and services (victim); bandwidth costs, abuse complaints, blocklisting and reputational damage (reflector).
- **Affected environments:** Authoritative and recursive DNS servers, NTP servers on routers and Linux hosts, memcached caches, CPE/IoT devices with UPnP/SSDP, Active Directory domain controllers exposing CLDAP to the Internet.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| DNS | Authoritative `recursion no`; recursion restricted to internal ACLs | Prevent | P1 |
| DNS | Response Rate Limiting (RRL) | Prevent | P1 |
| NTP | Current ntpd with `restrict ... noquery` or chrony | Prevent | P1 |
| Services | memcached UDP disabled; SSDP/CLDAP/memcached blocked at edge | Prevent | P1 |
| Network | BCP 38/84 uRPF and ingress ACLs | Prevent | P1 |
| Edge | Upstream scrubbing / ISP UDP filtering | Prevent | P1 |
| Governance | Shadowserver report subscription | Detect | P2 |
| Monitoring | NetFlow detection of reflected UDP | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Authorized external check of your public ranges for UDP 53, 123, 389, 1900, 11211 and other reflective services.
- Subscribe to Shadowserver's free reports for your ASN/ranges to catch exposed open services.
- Review DNS server roles: which are authoritative, which are recursive, and who may query each.
- Check router interfaces facing customers or branches for uRPF and ingress ACLs.

### Phase 2 — Implement

1. DNS: authoritative servers `recursion no;`; recursive servers `allow-recursion` / `allow-query-cache` restricted to internal ACLs; enable Response Rate Limiting (BIND `rate-limit {}`; equivalent in Knot/PowerDNS).

```conf
acl internal { 10.0.0.0/8; 192.168.0.0/16; };
options {
    recursion yes;
    allow-recursion { internal; };
    allow-query-cache { internal; };
    rate-limit { responses-per-second 10; window 5; };
};
```

For an authoritative-only server:

```conf
options {
    recursion no;
    allow-query { any; };
    rate-limit { responses-per-second 10; window 5; slip 2; };
    minimal-any yes;
};
```

2. NTP: run current ntpd (monlist removed in 4.2.7p26) with restrictive defaults, or switch to chrony (no monlist; remote `cmdallow` off by default):

```conf
# /etc/ntp.conf
restrict default kod nomodify notrap nopeer noquery
restrict -6 default kod nomodify notrap nopeer noquery
restrict 127.0.0.1
restrict ::1
```

On Cisco IOS routers serving NTP, restrict peers with `ntp access-group peer <acl>` and `ntp access-group serve-only <acl>`.

3. Disable UDP on memcached (`-U 0`, default since 1.5.6), bind it to internal interfaces, and block SSDP (1900), CLDAP (389/udp), and memcached (11211) at the edge:

```bash
# /etc/memcached.conf
-U 0
-l 127.0.0.1
# edge firewall (nftables)
nft add rule inet filter forward udp dport { 1900, 389, 11211 } drop
```

4. BCP 38/84 anti-spoofing: uRPF on customer-facing interfaces and ingress ACLs dropping your own prefixes as sources:

```text
interface GigabitEthernet0/1
 description customer-or-branch-facing
 ip verify unicast source reachable-via rx
ip access-list extended EDGE-IN
 deny ip 203.0.113.0 0.0.0.255 any
 deny ip 10.0.0.0 0.255.255.255 any
 permit ip any any
interface GigabitEthernet0/0
 description transit
 ip access-group EDGE-IN in
```

5. Arrange upstream scrubbing for your own services (see Volumetric DDoS) since victims cannot filter on their own saturated links.

### Phase 3 — Roll out

- **Pilot:** Apply RRL in log-only mode (`log-only yes;`) on one authoritative server and review what would be dropped.
- **Broad:** Close open recursion everywhere; standardise NTP configs via configuration management; apply edge blocks.
- **Enforce:** Use strict uRPF only where routing is symmetric; use loose mode (`reachable-via any`) on multihomed transit links.
- **Compatibility risks:** Strict uRPF drops legitimate traffic on asymmetric paths; RRL can affect large resolvers behind NAT querying your authoritative zones (`slip` mitigates by sending truncated replies); NTP clients relying on `ntpq` monitoring lose visibility. **Rollback:** remove `rate-limit` or set `log-only yes`; switch uRPF to loose mode.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Exposure scan and Shadowserver subscription | Security engineering | S |
| DNS recursion restriction and RRL | DNS team | S |
| NTP and memcached hardening | System administrators | S |
| Edge UDP blocks | Network security | S |
| BCP 38 uRPF and ACLs | Network engineering | M |

## 7. Verification and testing

- From an outside vantage point, a recursive query to your public DNS IPs should return REFUSED (`dig @your-public-dns example.org` shows `status: REFUSED`).
- `ntpq -c rv <your-ntp-host>` from outside should be denied or time out.
- `rndc status` and BIND logs show the rate-limit category active.
- `show ip interface Gi0/1 | include verify` confirms uRPF; an authorized spoofing test from a customer-facing segment (for example via the CAIDA Spoofer project client) shows spoofed packets are filtered.
- Shadowserver reports show none of your hosts as open resolvers, NTP, memcached, SSDP or CLDAP.

## 8. Detection and monitoring

- **Log sources:** NetFlow/sFlow/IPFIX, BIND `rate-limit` log category, firewall logs, Shadowserver and abuse-desk notifications, provider DDoS metrics.
- **Key signals:** NetFlow spikes of inbound large UDP packets from source ports 53/123/389/1900/11211 (you are the victim); outbound large responses to many external destinations from your DNS/NTP hosts (you are a reflector); BIND `rate-limit` activity; Shadowserver/abuse notifications naming your hosts as reflectors.
- **Example detection (SPL on NetFlow, inbound reflection):**

```text
index=netflow direction=inbound protocol=17 src_port IN (53,123,389,1900,11211)
| bin _time span=1m
| stats sum(bytes) as bytes dc(src_ip) as reflectors by _time dest_ip src_port
| eval mbps=round(bytes*8/60/1000000,1)
| where mbps > 200 AND reflectors > 100
```

- **Expected false positives:** Large legitimate DNS responses to your resolvers (DNSSEC), backup or replication over UDP, NTP pool participation.

## 9. Incident response playbook

1. **Triage:** Determine whether you are the victim (inbound reflected UDP) or a reflector (abuse reports, outbound response spikes).
2. **Contain (victim):** Engage scrubbing provider or ISP to filter by source port/protocol; RTBH only non-critical IPs. **Contain (reflector):** immediately restrict the service to internal clients or block it at the edge.
3. **Eradicate:** Fix the configuration (recursion, monlist, UDP memcached, SSDP) and audit similar hosts; implement BCP 38 if spoofed traffic originated from your network.
4. **Recover:** Confirm traffic is back to baseline; reply to abuse reports with remediation details.
5. **Lessons learned:** Add exposure checks to scheduled scanning, add the service type to hardening baselines.

## 10. Implementation checklist

- [ ] Authorized external scan for reflective UDP services completed
- [ ] Shadowserver reports subscribed for all ASNs/ranges
- [ ] Authoritative DNS `recursion no`, `minimal-any yes`
- [ ] Recursive DNS restricted to internal ACLs
- [ ] BIND/Knot/PowerDNS response rate limiting enabled
- [ ] ntpd current with `restrict default ... noquery` or chrony deployed
- [ ] memcached UDP disabled and bound to internal interfaces
- [ ] UDP 1900, 389, 11211 blocked at the Internet edge
- [ ] uRPF and ingress anti-spoofing ACLs on customer/branch-facing interfaces
- [ ] NetFlow alerts for reflected UDP and outbound reflector behaviour
- [ ] Upstream scrubbing contracted

## 11. References

- BCP 38 (RFC 2827) Network Ingress Filtering; BCP 84 (RFC 3704) Ingress Filtering for Multihomed Networks
- CISA Alert TA14-017A, UDP-Based Amplification Attacks
- ISC BIND 9 ARM: Response Rate Limiting
- NTP Project documentation: Access Control (restrict); chrony documentation
- MANRS (Mutually Agreed Norms for Routing Security) Actions: Anti-Spoofing
- NIST SP 800-189, Resilient Interdomain Traffic Exchange
- MITRE ATT&CK T1498.002 Reflection Amplification
