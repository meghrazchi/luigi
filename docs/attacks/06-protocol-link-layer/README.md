# Protocol / link layer

[← All categories](../README.md) · Part I — Low-level attacks · 9 attacks

Many foundational network protocols were designed for a trusted LAN and have little or no
built-in authentication. On a local segment, an attacker can abuse that trust to intercept,
redirect, or disrupt traffic. The common thread in the defenses is: add authentication and
encryption above the untrusted layer, and lock down the switch.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md) | High | ARP maps IPv4 addresses to MAC addresses with no authentication, so any host on a LAN segment can send forged replies claiming the gateway's IP and insert itself into other hosts' traffic. |
| [MAC flooding (CAM table overflow)](02-mac-flooding-cam-table-overflow.md) | Medium | A switch learns which MAC address lives on which port in a fixed-size CAM table. |
| [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md) | High | DHCP has no built-in server authentication: clients accept the first plausible offer. |
| [TCP sequence prediction / session hijacking](04-tcp-sequence-prediction-session-hijacking.md) | Medium | TCP accepts any segment whose addresses, ports and sequence number fall inside the receiver's window. |
| [Packet injection and fragmentation attacks](05-packet-injection-and-fragmentation-attacks.md) | Medium | Attackers craft raw packets to spoof sources or set unusual flags, and abuse IP fragmentation so that an inspection device reassembles traffic differently from the target (evasion) or so that reassembly buffers and parsers are exhausted or crashed. |
| [DNS cache poisoning / spoofing](06-dns-cache-poisoning-spoofing.md) | High | Recursive resolvers cache DNS answers; if an attacker gets a forged answer accepted — by guessing the transaction ID and source port, racing the real reply, or exploiting fragmentation or side channels — every user of that resolver is sent to attacker infrastructure until the record expires. |
| [VLAN hopping](07-vlan-hopping.md) | Medium | VLANs are widely relied on to separate guest, corporate, management and OT networks. |
| [ICMP redirect](08-icmp-redirect.md) | Medium | An ICMP redirect (ICMPv4 type 5, ICMPv6 type 137) tells a host to use a different next hop for specific destinations. |
| [IPv6 RA / SLAAC spoofing](09-ipv6-ra-slaac-spoofing.md) | High | IPv6 hosts auto-configure addresses, default routers and DNS servers from Router Advertisements (RAs) and DHCPv6, neither of which is authenticated by default. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
