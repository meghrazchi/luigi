# HSRP and VRRP first-hop redundancy takeover

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [ARP spoofing](../10-network/02-arp-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Routing protocol injection (OSPF, EIGRP)](../10-network/20-routing-protocol-injection-ospf-eigrp.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [ICMP redirect](../06-protocol-link-layer/08-icmp-redirect.md), [Spanning Tree Protocol manipulation](../10-network/24-spanning-tree-protocol-manipulation.md)
> **Standards:** MITRE ATT&CK T1557 (Adversary-in-the-Middle) / CWE-290 (Authentication Bypass by Spoofing) / RFC 2281 (HSRP), RFC 5798 (VRRPv3)

## 1. Summary

First-hop redundancy protocols (FHRPs) — Cisco HSRP, the standards-based VRRP, and Cisco GLBP — let two or more routers share a virtual gateway IP so hosts keep a stable default gateway during failover. The election is driven by a priority value in periodic multicast messages; where that election is unauthenticated or protected only by a plaintext/MD5 string, an attacker on the gateway segment can advertise a higher priority, become the active gateway, and receive all off-subnet traffic for interception or black-holing. The control that matters most is strong FHRP authentication (HMAC/MD5 key strings or IPsec for VRRPv3) combined with keeping FHRP off user-facing ports and filtering FHRP multicast from hosts.

## 2. How the attack works

HSRP (UDP 1985, multicast 224.0.0.2 for v1 / 224.0.0.102 for v2), VRRP (IP protocol 112, multicast 224.0.0.18) and GLBP (UDP 3222, multicast 224.0.0.102) elect an active/master router from the group member advertising the highest priority. Hosts are configured with the virtual IP as their default gateway and resolve it to the virtual MAC owned by whichever router is active. The protocols were designed for a trusted router segment, so the election trusts the priority field:

- **Priority takeover.** An attacker on the segment sends FHRP messages for the group with the maximum priority (255), optionally with preemption, and the routers yield the active/master role. Hosts' gateway MAC now points to the attacker, so all traffic leaving the subnet flows through them — an on-path position equivalent to [ARP spoofing](../10-network/02-arp-spoofing.md) the gateway, but achieved at the redundancy layer.
- **Weak or absent authentication.** HSRP's plaintext authentication and VRRP's plaintext/simple string offer no real protection; even MD5 key strings are weak if the key is default (`cisco`), reused across sites, or recoverable from config backups.
- **Denial of service / instability.** Flapping priority or sending malformed/duplicate messages causes repeated active/master transitions, gateway churn and dropped sessions even without interception.
- **GLBP load-balancing abuse.** GLBP's AVG assigns virtual MACs to forwarders; winning the AVG role lets an attacker influence which MAC hosts use.

Why it matters: FHRPs run on gateway subnets throughout enterprise and data-center networks and are frequently deployed with default or no authentication because "it's only between our routers." If that subnet is reachable by a user VLAN SVI, a compromised host or an inserted device, the redundancy mechanism becomes a clean, often-overlooked path to man-in-the-middle the whole subnet's egress traffic.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker on the gateway subnet"] --> A2["Sends FHRP message with priority 255 and preempt"]
    A2 --> A3["Routers yield active or master role"]
    A3 --> A4["Hosts send egress traffic to attacker virtual MAC"]
    A4 --> A5["Interception or gateway black-hole"]
    C1["FHRP authentication with key strings or IPsec"] -.blocks.-> A2
    C2["FHRP only on router ports, filtered from host ports"] -.blocks.-> A1
    C3["ACL drops FHRP multicast sourced by hosts"] -.blocks.-> A2
    C4["DAI, port security, 802.1X on the segment"] -.blocks.-> A1
    C5["TLS and SMB signing end to end"] -.blocks.-> A5
    D1["Detect: HSRP STATECHANGE, VRRP master transitions, priority 255 from new source"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Attacker can send and receive FHRP multicast on the gateway subnet (compromised host, rogue device, or an SVI shared with a user VLAN); FHRP group has weak or no authentication; preemption allows role change on higher priority.
- **Assets at risk / impact:** Confidentiality and integrity of all off-subnet (egress) traffic once the attacker is the active gateway; availability of the subnet during forced failovers; any plaintext credentials or downgradable sessions crossing the gateway.
- **Affected environments:** Enterprise campus and data-center gateway subnets running HSRP/VRRP/GLBP on Cisco, Juniper (VRRP) and Arista (VRRP); environments where the FHRP subnet overlaps a user/guest VLAN; OT networks with flat gateway segments.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Router config | FHRP authentication (HSRP/VRRP key strings, VRRPv3 IPsec where supported) | Prevent | P1 |
| Router config | Unique keys per group/site stored in a vault, rotated | Prevent | P2 |
| Network | ACL dropping FHRP multicast sourced from host ports | Prevent | P1 |
| Design | FHRP subnets not shared with user/guest VLANs | Prevent | P1 |
| Access | 802.1X, port security, DAI on the gateway segment | Prevent | P2 |
| Router config | Minimum necessary preemption; controlled priorities | Prevent | P3 |
| Transport | End-to-end encryption so interception yields little | Prevent | P1 |
| Monitoring | Alert on FHRP state changes and unexpected high-priority speakers | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory FHRP groups: `show standby brief` (HSRP), `show vrrp brief`, `show glbp brief`; record protocol, group, virtual IP, priority, preempt and authentication mode per interface.
- Flag groups with no authentication, plaintext/simple strings, default keys, or MD5 keys reused across sites.
- Determine which FHRP subnets share a broadcast domain with user, guest or OT hosts (the exposed ones).
- Confirm whether network device syslog carries FHRP state-change messages to the SIEM.

### Phase 2 — Implement

1. **Cisco IOS / IOS-XE — HSRP with MD5 key-string (or key-chain) authentication**, controlled priority and preempt:

```text
key chain HSRP-GW10
 key 1
  key-string <from-vault>
interface Vlan10
 standby version 2
 standby 10 ip 10.0.10.1
 standby 10 priority 110
 standby 10 preempt
 standby 10 authentication md5 key-chain HSRP-GW10
```

2. **Cisco VRRPv3** authentication (support varies by release; use the strongest the platform offers):

```text
interface Vlan20
 vrrp 20 address-family ipv4
  address 10.0.20.1 primary
  priority 110
  authentication md5 key-string <from-vault>
```

3. Drop FHRP control traffic sourced from host ports with an inbound ACL on the SVI/segment, so only legitimate routers can speak it:

```text
ip access-list extended HOST-IN
 deny udp any any eq 1985 log
 deny 112 any any log
 deny udp any any eq 3222 log
 permit ip any any
interface Vlan10
 ip access-group HOST-IN in
```

4. **Juniper Junos (VRRP).** Use authentication and controlled priority/preempt:

```text
set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.2/24 vrrp-group 10 virtual-address 10.0.10.1
set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.2/24 vrrp-group 10 priority 110
set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.2/24 vrrp-group 10 authentication-type md5
set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.2/24 vrrp-group 10 authentication-key "<from-vault>"
```

5. **Arista EOS (VRRPv3).** Enable authentication and set priority; note that modern VRRPv3 relies more on segment isolation than on the weak built-in auth, so pair with ACLs:

```text
interface Vlan30
   ip address 10.0.30.2/24
   vrrp 30 ipv4 10.0.30.1
   vrrp 30 priority-level 110
   vrrp 30 authentication text <from-vault>
```

6. **Segmentation.** Move FHRP groups off any subnet shared with untrusted hosts; where that is not possible, combine the host ACL above with DHCP snooping, [DAI](../10-network/02-arp-spoofing.md), 802.1X and port security so an attacker cannot easily reach the segment.
7. **Key management.** Store keys in the network secrets vault, use unique keys per group/site, and rotate with key-chain accept/send lifetimes where the platform supports hitless rotation.

### Phase 3 — Roll out

- **Pilot:** Add authentication to one group's routers in the same change window (a mismatch causes both to think they are active and can create a transient dual-active); verify the virtual IP stays reachable and failover still works.
- **Broad:** Roll per site with templates in the automation pipeline; apply host-port ACLs on exposed SVIs; set explicit priorities so the intended router is active.
- **Enforce:** Compliance checks fail any FHRP group without authentication, with a default/reused key, or on a user-shared subnet without the host ACL.
- **Compatibility risks:** Mismatched keys or versions cause dual-active or loss of the virtual gateway; VRRP authentication is deprecated/limited in RFC 5798 and some platforms treat it as advisory, so do not rely on it alone. **Rollback:** restore the pre-change config snapshot; ensure out-of-band access before touching gateway groups.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| FHRP group and auth audit | Network engineering | S |
| Authentication key rollout | Network engineering | M |
| Host-port FHRP ACLs | Network engineering | M |
| Segmentation of exposed groups | Network architecture | M |
| Key storage and rotation | Network security / platform | S |
| State-change detections | SOC / detection engineering | S |

## 7. Verification and testing

- `show standby` / `show standby brief` shows authentication configured and the expected router active with the intended priority; `show vrrp` / `show glbp` equivalent.
- Juniper `show vrrp detail` and Arista `show vrrp` confirm authentication and priority.
- Confirm the host-port ACL counters increment when FHRP control traffic is sourced from a host (`show access-lists HOST-IN`).
- Compliance assertion fails any FHRP group with authentication none/plaintext, a default key, or an exposed subnet lacking the host ACL.
- In an authorized, in-scope lab test, a test device advertising priority 255 for the group without the key should not become active/master, the active router should remain, and the ACL should log/drop the attempt.

## 8. Detection and monitoring

- **Log sources:** Router/switch syslog, SNMP traps, FHRP ACL log hits, NetFlow/telemetry for gateway MAC changes, NDR on gateway segments.
- **Key signals:** Cisco `%HSRP-5-STATECHANGE` / `%STANDBY-6-STATECHANGE` to Active from an unexpected router, VRRP master transitions, GLBP AVG changes; FHRP messages with priority 255 from a new source address or MAC; ACL hits for UDP 1985/3222 or IP proto 112 sourced from hosts; repeated/flapping state changes.
- **Example detection (SPL on router syslog):**

```text
index=network sourcetype=cisco:ios ("%HSRP-5-STATECHANGE" OR "%STANDBY-6-STATECHANGE" OR "VRRP" "Master")
| rex "Grp (?<group>\d+).*state \S+ -> (?<newstate>\S+)"
| rex "(?<src>\d+\.\d+\.\d+\.\d+)"
| lookup expected_fhrp_routers.csv src OUTPUT role
| where newstate="Active" AND isnull(role)
| table _time host group src newstate
```

`expected_fhrp_routers.csv` is a placeholder lookup of sanctioned FHRP peers.

- **Expected false positives:** Planned maintenance and legitimate failovers, link flaps on an uplink that drive preemption, and new redundant routers not yet added to the expected list. Correlate with change tickets.

## 9. Incident response playbook

1. **Triage:** Identify which router/device holds the active/master role and the source IP/MAC that triggered the change; confirm whether hosts' gateway MAC now points to an unexpected device.
2. **Contain:** Shut the offending access port or apply the host-port FHRP ACL; restore the legitimate active router (reassert priority/preempt); quarantine the device via NAC.
3. **Scope:** Determine how long egress traffic flowed through the rogue gateway (NetFlow, ARP/MAC history) and treat traversing credentials and sessions as exposed.
4. **Eradicate:** Remove the rogue device or reimage the compromised host; rotate FHRP keys if a valid key was used; investigate how the key leaked.
5. **Recover:** Verify the virtual gateway MAC maps to the sanctioned router on affected hosts, rotate exposed credentials, and confirm no dual-active condition remains.
6. **Lessons learned:** Add authentication and host ACLs where missing, move the group off shared subnets, and extend state-change detection.

## 10. Implementation checklist

- [ ] All HSRP/VRRP/GLBP groups inventoried with auth mode and priority
- [ ] Authentication enabled with non-default, per-group keys from a vault
- [ ] Keys rotated with documented lifetimes
- [ ] Host-port ACLs drop FHRP multicast sourced by hosts on exposed SVIs
- [ ] FHRP subnets not shared with user/guest/OT VLANs where feasible
- [ ] 802.1X, port security and DAI on gateway segments
- [ ] Explicit priorities and controlled preemption set
- [ ] End-to-end encryption on traffic crossing the gateway
- [ ] Syslog/SNMP state-change events forwarded to SIEM
- [ ] Alerts on unexpected active/master transitions and priority-255 speakers
- [ ] Compliance check fails unauthenticated or default-key FHRP groups

## 11. References

- RFC 2281 (HSRP), RFC 5798 (VRRP version 3)
- Cisco IOS configuration guides: Configuring HSRP, VRRP, GLBP; First Hop Redundancy Protocols security
- Cisco Guide to Harden Cisco IOS Devices
- Juniper Junos VRRP User Guide (authentication, priority)
- Arista EOS VRRP configuration guide
- NSA Network Infrastructure Security Guide; CIS Cisco IOS Benchmark
- MITRE ATT&CK T1557 Adversary-in-the-Middle
