# Packet injection and fragmentation attacks

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [TCP sequence prediction / session hijacking](04-tcp-sequence-prediction-session-hijacking.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [DNS cache poisoning / spoofing](06-dns-cache-poisoning-spoofing.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-290 (Authentication Bypass by Spoofing) / MITRE ATT&CK T1498 (Network Denial of Service)

## 1. Summary

Attackers craft raw packets to spoof sources or set unusual flags, and abuse IP fragmentation so that an inspection device reassembles traffic differently from the target (evasion) or so that reassembly buffers and parsers are exhausted or crashed. These techniques underpin evasion of IDS/firewalls, spoofed-source attacks and some denial-of-service bugs. The control that matters most is **normalizing and reassembling traffic at inspection points (dropping malformed and overlapping fragments)**, combined with **anti-spoofing ingress filtering (BCP 38)** at network edges.

## 2. How the attack works

An attacker crafts raw packets to inject traffic, or abuses IP fragmentation and reassembly — overlapping or oversized fragments — to evade inspection devices or crash a target's reassembly logic.

Raw-socket tools let an attacker forge any field, enabling spoofed sources and crafted flags. Fragmentation attacks exploit the reassembly step: overlapping fragments with conflicting data can be reassembled one way by an inspection device and another way by the target (evasion), while a flood of fragments that never complete (or the tiny-fragment and teardrop styles) exhausts reassembly buffers or hits parsing bugs to crash the host.

Three defender-relevant outcomes:

- **Spoofing** — forged source addresses enable reflection/amplification and blind injection; only effective where networks do not filter spoofed egress/ingress.
- **Evasion** — inspection devices that reassemble differently from endpoints miss malicious content.
- **Resource exhaustion and crashes** — incomplete fragment floods, and malformed fragments that trigger stack or driver bugs.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker crafts raw packets"] --> A2["Spoofed source addresses"]
  A1 --> A3["Overlapping or tiny fragments"]
  A1 --> A4["Incomplete fragment flood"]
  A2 --> A5["Reflection, blind injection"]
  A3 --> A6["IDS reassembles differently - evasion"]
  A4 --> A7["Reassembly buffers exhausted or parser crash"]

  C1["BCP 38 ingress and egress filtering, uRPF"] -.blocks.-> A2
  C2["Host rp_filter strict"] -.blocks.-> A5
  C3["Firewall reassembly and normalization"] -.blocks.-> A3
  C4["Target-based IDS defrag policies"] -.blocks.-> A6
  C5["Bounded ipfrag memory and timeouts"] -.blocks.-> A7
  C6["Patched stacks and NIC drivers"] -.blocks.-> A7

  D1["Detect: IpReasmFails, IpReasmTimeout"] -.observes.-> A7
  D2["Detect: Suricata FRAG overlap events, uRPF drops"] -.observes.-> A6
```

## 4. Threat model

- **Preconditions:** Ability to send raw packets toward the target (any Internet host for edge targets; local access for internal); networks without anti-spoofing; inspection devices with reassembly policies that differ from protected hosts; unpatched stacks for crash variants.
- **Assets at risk / impact:** Effectiveness of IDS/IPS and firewalls (evasion), availability of hosts and network devices, integrity where spoofed packets are trusted (address-based ACLs), reputation and abuse complaints if your network emits spoofed traffic.
- **Affected environments:** Internet edges, data-center perimeters, IDS/IPS deployments, Linux/Windows hosts and network appliances, IoT/embedded stacks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge router | uRPF strict on customer/access interfaces; bogon/RFC 1918 ingress ACLs; egress allowing only own prefixes | Prevent | P1 |
| Host/router | `rp_filter=1` (strict), `2` only for asymmetric multi-homed hosts | Prevent | P1 |
| Host | Bounded `ipfrag_*` memory and timeouts | Prevent | P2 |
| Firewall | Reassembly/normalization before inspection; drop fragments where not needed | Prevent | P1 |
| IDS/IPS | Target-based defrag and stream policies (Suricata `host-os-policy`, Snort 3 `stream_ip`) | Detect/Prevent | P2 |
| Stack | Drop IPv6 overlapping fragments (RFC 5722); patch NIC drivers and stacks | Prevent | P1 |
| Monitoring | Reassembly counters, uRPF drops, IDS decoder/defrag events | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Check edge routers for uRPF and anti-spoofing ACLs (`show ip interface <if> | include verify`).
- Run the CAIDA Spoofer client from inside your network (authorized) to learn whether spoofed egress leaves your network.
- Audit host sysctls: `sysctl -a | grep -E 'rp_filter|ipfrag'`.
- Review firewall reassembly settings and IDS defrag/stream policies; map the OS mix of protected subnets.
- Check stack and NIC driver versions against reassembly-related CVEs.

### Phase 2 — Implement

1. **Linux hosts/routers:** strict reverse-path filtering and bounded reassembly memory/timeouts.

```ini
# /etc/sysctl.d/60-net-antispoof.conf
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.ipfrag_time = 30
net.ipv4.ipfrag_high_thresh = 4194304
net.ipv4.ipfrag_low_thresh = 3145728
```

2. **Edge routers (BCP 38/84):** strict uRPF on customer/access interfaces, ingress ACLs dropping bogon/RFC 1918 sources from the Internet, and egress ACLs allowing only your own prefixes.

```text
interface GigabitEthernet0/0/1
 description Customer access
 ip verify unicast source reachable-via rx
!
ip access-list extended EDGE-IN
 deny   ip 10.0.0.0 0.255.255.255 any
 deny   ip 172.16.0.0 0.15.255.255 any
 deny   ip 192.168.0.0 0.0.255.255 any
 deny   ip 127.0.0.0 0.255.255.255 any
 deny   ip 203.0.113.0 0.0.0.255 any   ! our own prefix arriving from outside
 permit ip any any
interface GigabitEthernet0/0/0
 ip access-group EDGE-IN in
```

3. **Firewalls:** enable fragment reassembly/normalization before inspection (pf `set reassemble yes` together with `scrub`; Cisco ASA `fragment chain 1 <iface>` to drop fragmented traffic where the application never needs it).

```text
# pf.conf
set reassemble yes
match in all scrub (no-df random-id max-mss 1440)
```

4. **IDS/IPS:** configure target-based defragmentation and stream reassembly matching the protected OS so the sensor reassembles the way the endpoint does.

```yaml
# suricata.yaml (excerpt)
defrag:
  memcap: 64mb
  timeout: 30
host-os-policy:
  windows: [10.10.0.0/16]
  linux: [10.20.0.0/16]
  bsd: []
```

5. **IPv6:** drop overlapping fragments and atomic-fragment abuse (modern kernels do so per RFC 5722); at the edge, filter fragmented ICMPv6 ND and consider dropping IPv6 fragments to services that never need them.
6. **Patch** NIC drivers and IP stacks promptly for reassembly CVEs.

### Phase 3 — Roll out

- **Pilot:** strict `rp_filter` and uRPF on single-homed segments first; validate no asymmetric paths break.
- **Broad:** extend to all customer/access interfaces; deploy IDS host-os-policy per subnet.
- **Enforce:** include anti-spoofing ACLs and uRPF in router config compliance; periodic Spoofer tests.
- **Compatibility risks:** strict uRPF and `rp_filter=1` drop legitimate traffic on asymmetric/multi-homed paths (use loose mode there); dropping fragments breaks protocols that legitimately fragment (large DNS responses, some VPNs, NFS over UDP); `ipfrag` thresholds too low drop legitimate fragmented traffic under load.
- **Rollback:** revert to loose mode (`rp_filter=2`, `reachable-via any`) per interface; remove fragment-drop rules.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Edge uRPF and BCP 38 ACLs | Network engineering | M |
| Host sysctl hardening | OS engineering | S |
| Firewall normalization | Network security | S |
| IDS defrag/stream tuning | Security operations / IDS engineering | M |
| Monitoring | Detection engineering | S |

## 7. Verification and testing

- `sysctl -a | grep -E 'rp_filter|ipfrag'` on hosts returns hardened values.
- `show ip interface <if> | include verify` on routers confirms uRPF mode; `show access-lists EDGE-IN` shows hit counters.
- The CAIDA Spoofer client, run from inside your network, confirms spoofed egress is blocked.
- Authorized, in-scope: replay a benign fragmentation test corpus (for example from your IDS vendor or published evasion test suites) through the IDS in a lab and confirm overlap events fire and reassembly matches the target OS.
- Confirm firewall reassembly with vendor show commands (pf `pfctl -s info` shows fragment counters).

## 8. Detection and monitoring

**Log sources:** host `nstat` counters, router counters and syslog, Suricata/Snort/Zeek events, firewall logs.

**Key signals:** rising `IpReasmFails`/`IpReasmTimeout`, uRPF drop counters (`show ip traffic`, `show ip interface`), Suricata decoder/defrag events such as "SURICATA FRAG IPv4 Fragmentation overlap", Zeek `weird.log` entries for fragment anomalies.

```text
# Splunk SPL: Suricata fragmentation anomalies by source
index=ids sourcetype=suricata event_type=alert
  (alert.signature="SURICATA FRAG IPv4 Fragmentation overlap"
   OR alert.signature="SURICATA FRAG IPv6 Fragmentation overlap"
   OR alert.signature="SURICATA FRAG IPv4 Fragment too large")
| stats count values(dest_ip) as targets by src_ip, alert.signature
| where count > 10
```

**Expected false positives:** broken middleboxes and some VPN/tunnel paths generating odd fragments, large EDNS DNS responses, MTU/PMTUD issues causing reassembly timeouts.

## 9. Incident response playbook

1. **Triage:** determine whether the event is evasion (alerts with overlaps followed by suspicious host activity), denial of service (reassembly failures, crashes), or spoofing (uRPF drops, abuse complaints).
2. **Contain:** apply ACLs/rate limits against sources; enable fragment drops for affected services; engage upstream/DDoS provider for spoofed floods.
3. **Eradicate:** patch vulnerable stacks/drivers; fix IDS reassembly policy mismatches; close anti-spoofing gaps that allowed spoofed traffic in or out.
4. **Recover:** remove emergency drops once patched; restore service; review whether evasion allowed an intrusion (hunt on targeted hosts).
5. **Lessons learned:** add normalization where missing; update Spoofer testing cadence and IDS policies.

## 10. Implementation checklist

- [ ] uRPF strict on single-homed access/customer interfaces
- [ ] Bogon/RFC 1918 ingress ACLs at Internet edge
- [ ] Egress filtering permits only own prefixes
- [ ] Host `rp_filter=1` (loose only where asymmetric)
- [ ] `ipfrag_*` memory and timeout bounded
- [ ] Firewall reassembly/normalization enabled
- [ ] Fragment drops for services that never need them
- [ ] IDS target-based defrag and stream policies configured
- [ ] Stacks and NIC drivers patched for reassembly CVEs
- [ ] Spoofer test run and passed
- [ ] Reassembly counter and IDS fragment alerts live
- [ ] IR runbook for spoofed floods with upstream contacts

## 11. References

- RFC 2827 / BCP 38 (Network Ingress Filtering) and RFC 3704 / BCP 84 (Ingress Filtering for Multihomed Networks)
- RFC 5722 (Handling of Overlapping IPv6 Fragments) and RFC 1858 (Security Considerations for IP Fragment Filtering)
- MANRS Network Operator guidance (anti-spoofing)
- CAIDA Spoofer project documentation
- Suricata documentation: defrag and host-os-policy; Snort 3 `stream_ip` documentation
- Linux kernel documentation: `ip-sysctl` (rp_filter, ipfrag settings)
