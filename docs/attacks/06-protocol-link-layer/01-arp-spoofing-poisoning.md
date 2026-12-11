# ARP spoofing / poisoning

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** High · **Related:** [ARP spoofing (network view)](../10-network/02-arp-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md), [IPv6 RA / SLAAC spoofing](09-ipv6-ra-slaac-spoofing.md), [SSL stripping](../10-network/11-ssl-stripping.md)
> **Standards:** MITRE ATT&CK T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning) / CAPEC-94 (Adversary in the Middle)

## 1. Summary

ARP maps IPv4 addresses to MAC addresses with no authentication, so any host on a LAN segment can send forged replies claiming the gateway's IP and insert itself into other hosts' traffic. This enables interception, modification and TLS-stripping of anything not strongly encrypted. The control that matters most is **Dynamic ARP Inspection (DAI) backed by DHCP snooping** on access switches, with end-to-end TLS and HSTS ensuring that any interception that does happen yields little.

## 2. How the attack works

ARP maps IP addresses to hardware (MAC) addresses and has no authentication. An attacker sends forged ARP replies claiming their MAC owns the gateway's IP, so other hosts send their traffic to the attacker — enabling interception and man-in-the-middle.

ARP is stateless and hosts cache whatever reply they see, so an attacker streams unsolicited (gratuitous) ARP replies binding the gateway's IP to their own MAC, and often does the reverse to the gateway as well, inserting themselves bidirectionally. With traffic flowing through them they can read it, modify it, or attempt TLS-stripping on any connection the user did not force to HTTPS. The whole attack works on a switched LAN because it poisons the hosts' caches, not the switch.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on same VLAN"] --> A2["Sends forged gratuitous ARP replies"]
  A2 --> A3["Victim and gateway caches poisoned"]
  A3 --> A4["Traffic flows through attacker"]
  A4 --> A5["Read, modify or TLS-strip traffic"]

  C0["802.1X and port security limit who connects"] -.blocks.-> A1
  C1["DAI validates ARP against DHCP snooping bindings"] -.blocks.-> A2
  C2["DAI rate limit err-disables flooding port"] -.blocks.-> A2
  C3["Static gateway neighbor entries on critical hosts"] -.blocks.-> A3
  C4["Segmentation - small VLANs, private VLANs"] -.blocks.-> A4
  C5["TLS everywhere, HSTS preload"] -.blocks.-> A5

  D1["Detect: SW_DAI INVALID_ARP and DHCP_SNOOPING_DENY"] -.observes.-> A2
  D2["Detect: arpwatch flip flop for gateway IP"] -.observes.-> A3
```

Protocol-level view (from the source reference):

```mermaid
sequenceDiagram
  participant V as Victim
  participant A as Attacker
  participant G as Gateway

  A->>V: Gratuitous ARP - Gateway IP is at Attacker MAC
  A->>G: Gratuitous ARP - Victim IP is at Attacker MAC
  Note over V,G: Both ARP caches now poisoned

  V->>A: Traffic meant for the Gateway
  A->>G: Forwarded (optionally read or modified)
  G->>A: Return traffic
  A->>V: Forwarded back to Victim

  Note over A: Reads plaintext, attempts TLS strip
  Note over V: HSTS + HTTPS make the intercept useless
```

## 4. Threat model

- **Preconditions:** Layer-2 adjacency (same VLAN/broadcast domain) via a wired port, Wi-Fi, or a compromised host; switches without DAI; hosts that accept unsolicited ARP updates (default on most OSes).
- **Assets at risk / impact:** Confidentiality and integrity of unencrypted traffic, credentials sent over legacy protocols, session cookies on non-HSTS sites, DNS responses; availability (blackholing traffic).
- **Affected environments:** Enterprise campus LANs, data-center access VLANs without DAI, guest and IoT networks, shared Wi-Fi (where client isolation is off), small office networks with unmanaged switches.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | DHCP snooping (binding table) | Prevent | P1 |
| Switch | Dynamic ARP Inspection with validation and rate limits | Prevent | P1 |
| Switch | ARP ACLs for statically addressed hosts | Prevent | P2 |
| Access | 802.1X / port security to limit who can attach | Prevent | P2 |
| Host | Static gateway neighbor entries on critical hosts | Prevent | P3 |
| Network design | Small VLANs, private VLANs / client isolation on Wi-Fi | Prevent | P2 |
| Application | TLS everywhere, HSTS with preload | Prevent | P1 |
| Monitoring | DAI syslog, arpwatch or NDR for MAC changes on gateway IPs | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory access switches and confirm DAI/DHCP snooping capability per model and software version.
- Identify per VLAN: DHCP servers/relays, uplinks and trunks (trusted ports), and statically addressed devices (servers, printers, cameras) that will have no DHCP binding.
- Check which internal web apps lack HSTS (`curl -sI https://<site> | grep -i strict-transport`) and which legacy cleartext protocols are still in use (Telnet, FTP, HTTP, LDAP without TLS).
- Confirm Wi-Fi client isolation settings on guest/IoT SSIDs.

### Phase 2 — Implement

1. **Enable DHCP snooping first** (DAI validates against its binding table), then DAI per VLAN. Mark only uplinks/trunks to other DAI switches as trusted.

```text
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
ip arp inspection validate src-mac dst-mac ip
interface GigabitEthernet1/0/48
 ip dhcp snooping trust
 ip arp inspection trust
```

2. **Rate limits:** keep the per-port limit on untrusted ports (`ip arp inspection limit rate 15`, the default) so floods err-disable the port; add `errdisable recovery cause arp-inspection` with an interval if auto-recovery is desired.
3. **Static hosts:** permit statically addressed servers/printers that have no DHCP binding with an ARP ACL:

```text
arp access-list STATIC-HOSTS
 permit ip host 10.0.10.5 mac host 0011.2233.4455
 permit ip host 10.0.10.6 mac host 0011.2233.4466
ip arp inspection filter STATIC-HOSTS vlan 10
```

4. **Pin the gateway on critical hosts:**

```bash
# Linux (runtime); persist via systemd-networkd [Neighbor] section or NetworkManager dispatcher
ip neigh replace 10.0.10.1 lladdr 00:00:5e:00:01:0a nud permanent dev eth0
```

```bat
:: Windows
netsh interface ipv4 add neighbors "Ethernet" 10.0.10.1 00-00-5e-00-01-0a
```

5. **HSTS** on all web apps and submission to the HSTS preload list so on-path TLS-stripping fails:

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```

6. **Segmentation and Wi-Fi:** keep VLANs small; enable client isolation on guest/IoT SSIDs; use private VLANs for server segments that do not need host-to-host traffic.
7. **Retire cleartext protocols** (Telnet, FTP, HTTP admin interfaces) in favor of SSH and TLS.

### Phase 3 — Roll out

- **Pilot:** enable DHCP snooping, then DAI on one VLAN on one access switch; watch for drops of statically addressed devices and fix with ARP ACLs.
- **Broad:** roll out per building/VLAN during change windows; ensure snooping binding database persistence (`ip dhcp snooping database <url>`) so bindings survive reloads.
- **Enforce:** include DAI/snooping in switch configuration compliance checks (for example via network config management tooling).
- **Compatibility risks:** devices with static IPs dropped if not in ARP ACL; high-availability gateways (HSRP/VRRP) whose virtual MACs need trust or ACL entries; DAI CPU load on very large VLANs; trusting the wrong port creates a bypass.
- **Rollback:** `no ip arp inspection vlan <id>` restores forwarding immediately.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| DHCP snooping and DAI rollout | Network engineering | M |
| Static host ARP ACLs | Network engineering with server/facilities owners | S |
| HSTS and TLS enforcement | Web/application teams | S |
| Gateway pinning on critical hosts | Server/OS engineering | S |
| Syslog and arpwatch/NDR alerting | Detection engineering / NOC | S |

## 7. Verification and testing

- `show ip arp inspection vlan 10` shows Configuration and Operation State "Active"; `show ip arp inspection interfaces` shows trust state and rate limits.
- `show ip dhcp snooping binding` lists every DHCP client on the VLAN.
- `show ip arp inspection statistics` counters increment on drops after a test.
- `curl -sI https://<site> | grep -i strict-transport` confirms HSTS; check preload status in the browser preload list.
- On pinned hosts, `ip neigh show 10.0.10.1` shows `PERMANENT`.
- Authorized, in-scope: during a scheduled test on a lab or pilot VLAN, send a forged ARP from a test host and confirm the switch drops it and logs `%SW_DAI-4-DHCP_SNOOPING_DENY`.

## 8. Detection and monitoring

**Log sources:** switch syslog, arpwatch or NDR sensors on SPAN/TAP, host EDR network telemetry.

**Key signals:** `%SW_DAI-4-DHCP_SNOOPING_DENY` / `%SW_DAI-4-INVALID_ARP`, `%PM-4-ERR_DISABLE ... arp-inspection`, arpwatch "flip flop" / "changed ethernet address" for gateway IPs (high priority), one MAC claiming many IPs.

```text
# Splunk SPL: DAI denials and gateway MAC changes
(index=network sourcetype=cisco:ios ("%SW_DAI-4-DHCP_SNOOPING_DENY" OR "%SW_DAI-4-INVALID_ARP" OR "ERR_DISABLE" "arp-inspection"))
OR (index=network sourcetype=arpwatch ("flip flop" OR "changed ethernet address") ip IN ("10.0.10.1","10.0.20.1"))
| stats count min(_time) as first max(_time) as last values(host) as switch by src_mac, ip, interface
| sort - count
```

**Expected false positives:** HSRP/VRRP failover (virtual MAC moves), NIC replacements, VM migrations, devices with static IPs not yet in ARP ACLs, DHCP lease changes.

## 9. Incident response playbook

1. **Triage:** identify the switch port and MAC sending forged ARPs (`show mac address-table address <mac>`); determine which victims and gateway were affected.
2. **Contain:** shut or err-disable the port; quarantine the device via NAC; flush poisoned caches on affected hosts (`ip neigh flush`, `arp -d *`).
3. **Eradicate:** locate and remove the rogue device or remediate the compromised host; check for credential exposure from cleartext protocols during the window.
4. **Recover:** re-enable the port after cleanup; reset credentials and sessions that may have crossed the attacker in cleartext.
5. **Lessons learned:** extend DAI to the affected VLAN if missing; remove cleartext protocols observed; tighten port access (802.1X).

## 10. Implementation checklist

- [ ] Switch capability inventory completed
- [ ] DHCP snooping enabled with correct trusted ports
- [ ] DAI enabled per VLAN with `validate src-mac dst-mac ip`
- [ ] Rate limits on untrusted ports
- [ ] ARP ACLs for statically addressed hosts
- [ ] Snooping binding database persisted
- [ ] Gateway neighbor entries pinned on critical hosts
- [ ] HSTS with preload on all web apps
- [ ] Cleartext management protocols retired
- [ ] Wi-Fi client isolation on guest/IoT SSIDs
- [ ] DAI syslog and arpwatch/NDR alerts in SIEM
- [ ] ARP-spoofing IR runbook with port-shutdown steps

## 11. References

- Cisco Catalyst configuration guides: "Configuring Dynamic ARP Inspection" and "Configuring DHCP Snooping"
- RFC 826 (Address Resolution Protocol)
- RFC 6797 (HTTP Strict Transport Security)
- OWASP HTTP Strict Transport Security Cheat Sheet
- NIST SP 800-215 (Guide to a Secure Enterprise Network Landscape)
- MITRE ATT&CK T1557.002
