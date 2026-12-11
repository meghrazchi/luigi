# Legacy packet attacks (ping of death, teardrop)

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Low · **Related:** [Packet injection and fragmentation attacks](../06-protocol-link-layer/05-packet-injection-and-fragmentation-attacks.md), [SYN flood](../10-network/08-syn-flood.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [IPv6 attacks on IPv4-only networks](../10-network/22-ipv6-attacks-on-ipv4-only-networks.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [Unsafe software update and patching gaps](../17-other/10-unsafe-software-update-and-patching-gaps.md)
> **Standards:** CWE-20 / CWE-119 / MITRE ATT&CK T1499.004 Application or System Exploitation

## 1. Summary

Legacy packet attacks are malformed-packet denial-of-service techniques from the 1990s — ping of death (an ICMP packet that exceeds the 65,535-byte IP maximum after fragment reassembly), teardrop (overlapping fragments with inconsistent offsets), land (source equal to destination) and similar — that crashed TCP/IP stacks with a single packet. Mainstream operating systems fixed them long ago, but the same bug class keeps reappearing in fragment reassembly and ICMP/ICMPv6 parsing code, and unpatched embedded, OT and IoT stacks remain exposed. The control that matters most is patching network stacks (including firmware) and dropping malformed or anomalous fragments at the network edge.

## 2. How the attack works

IP allows a datagram to be split into fragments; the receiver reassembles them using the offset and length fields. Early stacks trusted those fields.

In depth:
- **Ping of death.** The fragment offset field allows a final fragment to end beyond 65,535 bytes. Reassembly code that copied fragments into a fixed 64 KB buffer overflowed it, crashing or rebooting the host. Despite the name, any IP protocol works; ICMP echo was simply the easiest.
- **Teardrop and relatives.** Fragments with overlapping or nonsensical offsets caused reassembly code to compute negative lengths or invalid copies. Variants (often named bonk, boink, nestea) targeted different edge cases of the same logic.
- **Land.** A TCP SYN with identical source and destination address and port made some stacks reply to themselves in a loop.
- **Modern recurrences.** The bug class did not disappear: Linux "FragmentSmack" (CVE-2018-5391) made IP fragment reassembly CPU-expensive, its TCP sibling "SegmentSmack" (CVE-2018-5390) did the same for out-of-order segments, and Windows "Bad Neighbor" (CVE-2020-16898) was a critical ICMPv6 Router Advertisement parsing flaw. Embedded TCP/IP stacks have repeatedly shipped similar parsing bugs.
- **Why it still matters.** Industrial controllers, medical devices, printers, cameras and old network appliances run stacks that are rarely patched, and a single malformed packet can halt a physical process.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malformed or oversized fragments sent"] --> B["Packets cross network edge"]
    B --> C["Host stack reassembles fragments"]
    C --> D["Length or offset mishandled"]
    D --> E["Kernel crash, reboot or CPU exhaustion"]
    E --> F["Service or physical process outage"]
    F1["Edge filters drop anomalous fragments and ICMP"] -.blocks.-> B
    F2["Scrubbing or fragment reassembly at firewall"] -.blocks.-> C
    P["Patched OS kernels and device firmware"] -.blocks.-> D
    S["Network segmentation for OT and IoT"] -.blocks.-> B
    L["Reassembly memory and timeout limits"] -.blocks.-> E
    B --> M1["Detect: IDS fragment overlap and oversize events"]
    E --> M2["Detect: unexpected reboots and kernel panics"]
```

## 4. Threat model

- **Preconditions:** attacker can deliver crafted IP packets to the target (direct reachability or on-path); target stack has an unpatched parsing or reassembly flaw; no edge device normalizes fragments.
- **Assets at risk / impact:** availability of hosts and appliances; for OT/ICS, safety and production; in rare modern cases, memory corruption may go beyond DoS.
- **Affected environments:** unpatched or end-of-life operating systems, embedded RTOS and third-party TCP/IP stacks in IoT/OT devices, legacy network appliances, hosts with IPv6 enabled but unmanaged.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Patch OS kernels and network stacks promptly | Prevent | P1 |
| Device | Firmware management and vendor advisories for IoT/OT | Prevent | P1 |
| Network edge | Drop malformed, overlapping and tiny fragments; normalize traffic | Prevent | P1 |
| Network edge | Restrict inbound ICMP/ICMPv6 to required types | Prevent | P2 |
| Network | Segment OT and IoT behind firewalls, no direct internet exposure | Prevent | P1 |
| Host | Bound reassembly memory and timeouts (kernel parameters) | Prevent | P2 |
| Monitoring | IDS decoder events for fragment anomalies | Detect | P2 |
| Monitoring | Alerts on unexpected reboots and kernel crashes | Detect | P2 |
| Response | Isolation and firmware-update playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an inventory of OS versions, kernel versions and device firmware, flagging end-of-life systems and embedded stacks.
- Track vendor advisories for network-stack CVEs (for example CVE-2018-5390, CVE-2018-5391, CVE-2020-16898) and confirm patch status.
- Review edge firewall and router policies for fragment handling and ICMP/ICMPv6 rules.
- Identify OT/IoT segments and confirm whether they are reachable from user or internet networks.

### Phase 2 — Implement

1. **Patch.** Apply kernel and OS updates; schedule firmware updates for appliances and embedded devices; replace devices with no vendor support.
2. **Mitigate Bad Neighbor where patching is delayed.** Microsoft's documented workaround disables ICMPv6 RDNSS on affected interfaces.

```powershell
# Microsoft workaround for CVE-2020-16898 (prefer applying the update)
netsh int ipv6 show interfaces
netsh int ipv6 set interface <InterfaceIndex> rabaseddnsconfig=disable
```

3. **Linux reassembly limits.** Keep reassembly memory and timeout bounded; the FragmentSmack fix lowered default thresholds.

```text
# /etc/sysctl.d/90-frag.conf
net.ipv4.ipfrag_high_thresh = 4194304
net.ipv4.ipfrag_low_thresh = 3145728
net.ipv4.ipfrag_time = 30
net.ipv6.ip6frag_high_thresh = 4194304
net.ipv6.ip6frag_low_thresh = 3145728
```

4. **Edge filtering on Linux hosts or gateways.** Drop invalid-state packets and land-style packets; restrict ICMP to required types. Do not block all ICMP — path MTU discovery and ICMPv6 neighbour discovery depend on it.

```bash
nft add table inet edge
nft add chain inet edge input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet edge input ct state invalid drop
nft add rule inet edge input fib saddr type local iif != lo drop
nft add rule inet edge input icmp type '{ echo-request }' limit rate 10/second accept
nft add rule inet edge input icmp type echo-request drop
```

5. **Firewall fragment controls.** Configure the edge firewall to reassemble or validate fragments before forwarding. On Cisco ASA, the `fragment` command sets per-interface limits.

```text
! Cisco ASA (outside interface)
fragment size 200 outside
fragment chain 24 outside
fragment timeout 5 outside
```

6. **Segment OT/IoT.** Place devices behind firewalls that allow only required protocols from specific management hosts; use protocol-aware IDS on those segments.
7. **Disable unused IPv6** on devices that cannot be managed, or manage it fully (RA Guard on switches) — unmanaged IPv6 is a frequent blind spot.

### Phase 3 — Roll out

- **Pilot:** apply fragment and ICMP filters on one edge in monitor mode where supported; watch for broken VPNs, VoIP or path MTU issues.
- **Broad:** roll filters to all edges and patch waves by risk (internet-facing, then OT, then internal).
- **Enforce:** block mode, firmware compliance reporting, and exception tracking for devices that cannot be patched.
- **Compatibility risks:** strict fragment limits can break IPsec, large DNS responses and some UDP applications; blocking ICMP breaks PMTUD. **Rollback:** revert filters per interface; keep previous firewall configs versioned.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| OS and kernel patching | Infrastructure / endpoint teams | M |
| Firmware updates and replacement of EOL devices | OT / facilities / network teams | L |
| Edge fragment and ICMP filters | Network security | S |
| OT/IoT segmentation | Network architecture | L |
| IDS rules and crash alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Patch compliance:** vulnerability scanner and configuration management confirm kernel/OS versions are above fixed releases; `sysctl net.ipv4.ipfrag_high_thresh` returns the intended value.
- **Filter review:** `nft list ruleset` or firewall config export matches the standard; `show running-config fragment` on ASA.
- **Controlled testing:** in an authorized, in-scope lab, replay standard malformed-fragment test cases from a protocol test suite against a staging device and confirm the firewall drops them and IDS alerts fire. Never test production OT devices.
- **Regression:** verify PMTUD, IPsec tunnels and large DNS responses still work after filtering changes.

## 8. Detection and monitoring

**Log sources:** IDS/NSM (Suricata decoder events, Zeek `weird.log` entries such as fragment overlap or excessively large fragments), firewall drop logs, syslog/kernel crash dumps, Windows unexpected-shutdown events, OT asset-monitoring platforms.

**Key signals:** fragment overlap or oversize anomalies; bursts of tiny fragments; packets with source equal to destination; unexpected device reboots correlated with network anomalies.

```spl
index=zeek sourcetype=zeek:weird
  (name="fragment_overlap" OR name="excessively_large_fragment" OR name="fragment_inconsistency")
| stats count values(name) AS anomalies dc(id.resp_h) AS targets BY id.orig_h
| where count > 10
| sort - count
```

**Expected false positives:** buggy network equipment, some VPN and tunnelling stacks, and authorized vulnerability scanners that probe fragment handling.

## 9. Incident response playbook

1. **Triage:** correlate device crashes or reboots with IDS fragment/ICMP anomalies and identify the source.
2. **Contain:** block the source at the edge, tighten fragment and ICMP filters, and isolate affected segments (especially OT).
3. **Eradicate:** patch or update firmware on affected devices; if no fix exists, add compensating filters directly in front of the device.
4. **Recover:** restart affected systems in a controlled way, validate physical processes and data integrity, and monitor for recurrence.
5. **Lessons learned:** add the device class to the firmware management program and track vendor advisories.

## 10. Implementation checklist

- [ ] Asset inventory with OS, kernel and firmware versions
- [ ] Fixes for CVE-2018-5390, CVE-2018-5391 and CVE-2020-16898 applied where relevant
- [ ] End-of-life network stacks replaced or isolated
- [ ] Edge firewall drops malformed and overlapping fragments
- [ ] ICMP/ICMPv6 restricted to required types, not fully blocked
- [ ] Linux reassembly thresholds and timeouts bounded
- [ ] OT/IoT segmented with no direct internet exposure
- [ ] IPv6 managed or disabled on unmanaged devices
- [ ] IDS fragment-anomaly alerts routed to SIEM
- [ ] Alerts for unexpected reboots and kernel crashes

## 11. References

- RFC 791 — Internet Protocol; RFC 1858 — Security Considerations for IP Fragment Filtering
- RFC 5722 — Handling of Overlapping IPv6 Fragments
- RFC 4890 — Recommendations for Filtering ICMPv6 Messages in Firewalls
- Microsoft Security Response Center advisory for CVE-2020-16898
- Linux kernel documentation — `ip-sysctl` (`ipfrag_high_thresh`, `ipfrag_time`)
- CISA ICS advisories and NIST SP 800-82 — Guide to Operational Technology Security
- MITRE ATT&CK T1499.004 Application or System Exploitation
