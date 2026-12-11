# ARP spoofing

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [ARP spoofing / poisoning (link layer)](../06-protocol-link-layer/01-arp-spoofing-poisoning.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [SSL stripping](../10-network/11-ssl-stripping.md), [MAC flooding](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md)
> **Standards:** MITRE ATT&CK T1557.002 / CAPEC-94

## 1. Summary

ARP spoofing sends forged ARP replies that bind a legitimate IP (typically the default gateway) to the attacker's MAC address, redirecting LAN traffic through the attacker. ARP has no authentication, so any host on the broadcast domain can do it, and it is the most common way to become a man-in-the-middle on a switched LAN. The control that matters most is Dynamic ARP Inspection (DAI) backed by DHCP snooping on every access switch, complemented by end-to-end encryption so interception yields little.

## 2. How the attack works

Forged ARP replies bind the gateway's IP to the attacker's MAC, redirecting LAN traffic through them.

ARP has no authentication and hosts cache any reply, so gratuitous replies poison both victim and gateway caches, inserting the attacker bidirectionally for interception or TLS-stripping on a switched LAN. Because the switch forwards frames by MAC address, once caches are poisoned the switch itself delivers victim traffic to the attacker's port. The attacker forwards traffic onward so the victim notices nothing, while plaintext protocols, downgradable HTTPS and unsigned authentication exchanges are exposed. The attack is limited to the local broadcast domain (VLAN), which is why segmentation and switch-level validation are effective.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker joins victim VLAN"] --> A2["Sends forged ARP replies for gateway IP"]
    A2 --> A3["Victim and gateway caches poisoned"]
    A3 --> A4["Traffic relayed through attacker"]
    A4 --> A5["Credentials captured or HTTPS stripped"]
    C1["802.1X port authentication"] -.blocks.-> A1
    C2["DAI validates ARP against DHCP snooping bindings"] -.blocks.-> A2
    C3["Static neighbour entries on gateways and critical servers"] -.blocks.-> A3
    C4["Private VLANs and Wi-Fi client isolation"] -.blocks.-> A4
    C5["TLS everywhere and HSTS"] -.blocks.-> A5
    D1["Detect: SW_DAI syslog, arpwatch flip flop"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Attacker has a host (physical, wireless, compromised workstation or VM) on the same layer-2 broadcast domain as the victim; switches lack DAI; victims accept unsolicited ARP replies (default on all major OSes).
- **Assets at risk / impact:** Confidentiality and integrity of all LAN traffic for victim hosts; credentials in plaintext protocols; NTLM authentication exchanges that can be relayed; availability (attacker can blackhole traffic).
- **Affected environments:** Wired and wireless LANs, flat office networks, lab and OT networks, hypervisor virtual switches without ARP protection, some cloud environments only where layer-2 is emulated (major public clouds do not forward spoofed ARP between instances).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | DHCP snooping on all user VLANs | Prevent | P1 |
| Switch | Dynamic ARP Inspection with `validate src-mac dst-mac ip` | Prevent | P1 |
| Switch | ARP ACLs and IP Source Guard for static hosts | Prevent | P2 |
| Access | 802.1X port authentication | Prevent | P2 |
| Wireless | Client isolation and controller ARP/proxy-ARP protection | Prevent | P1 |
| Host | Permanent neighbour entries on gateways and critical servers | Prevent | P3 |
| Design | Small VLANs, private VLANs | Prevent | P2 |
| Transport | End-to-end encryption (TLS, SMB signing) | Prevent | P1 |
| Monitoring | DAI syslog, arpwatch, NDR | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory switches and firmware; confirm DAI/DHCP snooping support per platform (Cisco IOS/IOS-XE, Juniper EX ELS, Aruba, etc.).
- For each VLAN record: DHCP or static addressing, trusted uplinks, statically addressed devices (printers, servers, OT) that will need ARP ACLs.
- Check Wi-Fi SSIDs for client isolation and ARP protection settings.
- Run arpwatch or review NDR telemetry for existing MAC flip-flops on gateway IPs as a baseline.

### Phase 2 — Implement

1. Enable DHCP snooping and DAI on all user VLANs; trust only uplink/router ports; add `ip arp inspection validate src-mac dst-mac ip`.

```text
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
ip arp inspection validate src-mac dst-mac ip
interface GigabitEthernet1/0/48
 description uplink
 ip dhcp snooping trust
 ip arp inspection trust
```

2. For statically addressed hosts, add ARP ACLs and IP Source Guard:

```text
arp access-list STATIC-HOSTS
 permit ip host 10.0.10.5 mac host 0011.2233.4455
ip arp inspection filter STATIC-HOSTS vlan 10
interface GigabitEthernet1/0/12
 ip verify source
ip arp inspection limit rate 15
```

3. Juniper EX (ELS): enable `dhcp-security arp-inspection` under the VLAN's `forwarding-options`:

```text
set vlans USERS forwarding-options dhcp-security arp-inspection
set vlans USERS forwarding-options dhcp-security group UPLINK overrides trusted
set vlans USERS forwarding-options dhcp-security group UPLINK interface ge-0/0/47.0
```

4. Wi-Fi: enable client isolation (peer-to-peer blocking) and the controller's ARP/proxy-ARP protection on all client SSIDs.

5. On critical servers and gateways, pin neighbours and persist them (example with systemd-networkd or a boot script):

```bash
ip neigh replace 10.0.0.1 lladdr <gw-mac> nud permanent dev eth0
# Linux: ignore unsolicited ARP from creating new entries
sysctl -w net.ipv4.conf.all.arp_accept=0
```

6. Segment with private VLANs (isolated ports) for kiosks, guest and IoT segments, so hosts cannot even reach each other at layer 2.
7. Encrypt traffic end-to-end (TLS, SMB signing, LDAP signing) so a successful poisoning yields little.

### Phase 3 — Roll out

- **Pilot:** Enable DHCP snooping alone on one VLAN, wait at least one lease period so the binding table fills, then enable DAI on that VLAN.
- **Broad:** Roll out per building/stack; add ARP ACLs for static hosts discovered during the pilot.
- **Enforce:** Add the configuration to the golden switch template and config-compliance checks.
- **Compatibility risks:** Statically addressed devices are dropped without ARP ACLs; DAI rate limit (default 15 pps on untrusted ports) can err-disable ports with heavy legitimate ARP; switch reloads lose snooping bindings unless a binding database is configured (`ip dhcp snooping database`). **Rollback:** `no ip arp inspection vlan <id>` restores forwarding immediately.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Switch inventory and capability check | Network engineering | S |
| DHCP snooping and DAI rollout | Network engineering | M |
| ARP ACLs for static hosts | Network engineering with asset owners | M |
| Wi-Fi isolation settings | Wireless team | S |
| Monitoring and alert rules | SOC / detection engineering | S |

## 7. Verification and testing

- `show ip arp inspection vlan 10` shows enabled and active; `show ip arp inspection statistics` shows forwarded and dropped counts.
- `show ip dhcp snooping binding` is populated for every DHCP client.
- `show ip verify source` lists IP Source Guard entries on static ports.
- Juniper: `show dhcp-security binding` and `show dhcp-security arp-inspection statistics`.
- In an authorized, in-scope lab test, a test host sending an ARP reply that does not match its binding should be dropped and logged, and the gateway entry on a victim test host should remain unchanged (`ip neigh show 10.0.0.1`).
- Config-compliance check (for example Batfish or a template audit) fails if any user VLAN lacks `ip arp inspection vlan`.

## 8. Detection and monitoring

- **Log sources:** Switch syslog, arpwatch on a span/monitor port, NDR (Zeek, commercial), wireless controller logs.
- **Key signals:** `%SW_DAI-4-DHCP_SNOOPING_DENY` and `%SW_DAI-4-INVALID_ARP` messages, `%SW_DAI-4-PACKET_RATE_EXCEEDED`, arpwatch "flip flop" or "changed ethernet address" events for gateway IPs, one MAC claiming many IPs.
- **Example detection (SPL on switch syslog):**

```text
index=network sourcetype=cisco:ios ("%SW_DAI-4-DHCP_SNOOPING_DENY" OR "%SW_DAI-4-INVALID_ARP")
| rex "on (?<interface>\S+), vlan (?<vlan>\d+).*\[(?<src_mac>[0-9a-f\.]+)/(?<src_ip>[0-9\.]+)"
| stats count earliest(_time) as first latest(_time) as last by host interface vlan src_mac src_ip
| where count > 5
```

- **Expected false positives:** Statically addressed devices missing from ARP ACLs, VRRP/HSRP failover (virtual MAC moves), hosts with stale leases after a snooping database loss.

## 9. Incident response playbook

1. **Triage:** Identify the switch port and MAC sending invalid ARP; confirm whether gateway entries on victims were changed (`arp -a`, `ip neigh`).
2. **Contain:** Shut or err-disable the offending port, or quarantine via NAC; for Wi-Fi, disconnect and block the client MAC.
3. **Eradicate:** Locate and remove the device or reimage the compromised host; flush ARP caches on affected hosts and the gateway.
4. **Recover:** Rotate credentials that may have crossed the segment in cleartext during the window; force re-authentication of sessions; extend DAI to any VLAN that lacked it.
5. **Lessons learned:** Close coverage gaps (VLANs or SSIDs without protection), add ARP ACLs for static hosts, and review why the attacker could join the VLAN (802.1X gaps).

## 10. Implementation checklist

- [ ] Switch fleet inventoried for DAI/DHCP snooping support
- [ ] DHCP snooping enabled on all user VLANs with only uplinks trusted
- [ ] DHCP snooping binding database persisted across reloads
- [ ] DAI enabled with `validate src-mac dst-mac ip`
- [ ] ARP ACLs and IP Source Guard for statically addressed hosts
- [ ] Juniper EX `dhcp-security arp-inspection` configured where applicable
- [ ] Wi-Fi client isolation and ARP protection enabled
- [ ] Permanent neighbour entries on critical gateways/servers
- [ ] Private VLANs on guest/IoT segments
- [ ] Syslog alerts for SW_DAI messages and arpwatch flip-flops
- [ ] Golden config and compliance check include DAI

## 11. References

- Cisco Catalyst configuration guides: Configuring Dynamic ARP Inspection; Configuring DHCP Snooping; Configuring IP Source Guard
- Juniper EX Series documentation: Port Security, ARP Inspection (ELS)
- CIS Cisco IOS Benchmark
- NIST SP 800-215, Guide to a Secure Enterprise Network Landscape
- RFC 826 (ARP)
- MITRE ATT&CK T1557.002 ARP Cache Poisoning
