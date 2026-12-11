# Network

[← All categories](../README.md) · Part II — Common attacks · 46 attacks

Network attacks exploit protocols that assume a trusted segment, services exposed wider than intended, weak segmentation, or sheer traffic volume. Defenses add authentication and encryption above untrusted layers, and harden switches, routing and first-hop protocols. They also shrink and segment what is reachable, lock down management planes and remote access, keep visibility of north-south and east-west traffic, and provide capacity and filtering against floods.

For machine-level protocol attacks see [Protocol / link layer](../06-protocol-link-layer/README.md). Domain and certificate attacks are covered in [DNS, domains & certificates](../25-dns-domain/README.md), and floods in [Denial of service & abuse](../16-denial-of-service/README.md).

```mermaid
flowchart LR
  R["Network attacks"]
  R --> I["Interception and spoofing"]
  R --> D["Name resolution and time"]
  R --> RT["Routing and overlays"]
  R --> S["Segmentation and access control"]
  R --> E["Exposed services and management"]
  R --> L["Relay and lateral movement"]
  R --> RA["Remote access and edge"]
  R --> A["Availability"]
  R --> V["Visibility"]
  I --> I1["01 Man-in-the-middle"]
  I --> I2["02 ARP spoofing"]
  I --> I3["05 DHCP spoofing"]
  I --> I4["07 Packet sniffing"]
  I --> I5["11 SSL stripping"]
  I --> I6["22 IPv6 on IPv4-only networks"]
  I --> I7["24 STP manipulation"]
  I --> I8["27 HSRP and VRRP takeover"]
  I --> I9["37 WPAD and PAC abuse"]
  D --> D1["03 DNS cache poisoning"]
  D --> D2["04 DNS tunneling"]
  D --> D3["38 DoH bypass of DNS controls"]
  D --> D4["34 NTP time spoofing"]
  RT --> RT1["12 BGP hijacking"]
  RT --> RT2["20 Routing protocol injection"]
  RT --> RT3["28 Overlay and tunnel injection"]
  S --> S1["13 VLAN hopping"]
  S --> S2["25 802.1X and NAC bypass"]
  S --> S3["35 Flat networks"]
  S --> S4["36 Firewall rule drift"]
  S --> S5["45 Rogue and unmanaged devices"]
  E --> E1["06 Port scanning and recon"]
  E --> E2["16 SNMP weak communities"]
  E --> E3["17 Exposed RDP"]
  E --> E4["21 SSH weak configuration"]
  E --> E5["23 LDAP and SMB null sessions"]
  E --> E6["26 CDP and LLDP leakage"]
  E --> E7["31 Cleartext management protocols"]
  E --> E8["32 Exposed IPMI and BMC"]
  E --> E9["33 SMTP open relay"]
  E --> E10["43 Exposed VNC and remote support"]
  E --> E11["44 Open NFS and file shares"]
  L --> L1["14 SMB relay"]
  L --> L2["15 NTLM relay"]
  L --> L3["29 ICMP and HTTP covert channels"]
  L --> L4["30 Pivoting through compromised hosts"]
  RA --> RA1["18 VPN appliance exploitation"]
  RA --> RA2["19 Network device compromise"]
  RA --> RA3["40 VPN split tunneling"]
  RA --> RA4["41 IPsec and IKE misconfiguration"]
  RA --> RA5["42 SD-WAN and SASE misconfiguration"]
  A --> A1["08 SYN flood"]
  A --> A2["09 Volumetric DDoS"]
  A --> A3["10 DNS and NTP amplification"]
  V --> V1["39 QUIC and HTTP-3 visibility gaps"]
  V --> V2["46 East-west monitoring gaps"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Man-in-the-middle](01-man-in-the-middle.md) | High | A man-in-the-middle (MitM) attacker inserts themselves between two communicating parties so they can read, alter or inject traffic in transit. |
| [ARP spoofing](02-arp-spoofing.md) | High | ARP spoofing sends forged ARP replies that bind a legitimate IP (typically the default gateway) to the attacker's MAC address, redirecting LAN traffic through the attacker. |
| [DNS cache poisoning](03-dns-cache-poisoning.md) | High | DNS cache poisoning tricks a recursive resolver into accepting and caching a forged answer, so every client of that resolver is sent to an attacker-chosen IP until the record expires. |
| [DNS tunneling](04-dns-tunneling.md) | High | DNS tunneling smuggles data and command-and-control (C2) traffic inside DNS queries and responses, using the fact that DNS is almost always allowed out of a network. |
| [DHCP spoofing](05-dhcp-spoofing.md) | High | In DHCP spoofing a rogue DHCP server answers clients' lease requests with a malicious default gateway and DNS server, producing a clean man-in-the-middle that looks like normal configuration. |
| [Port scanning / recon](06-port-scanning-recon.md) | Low | Port scanning and reconnaissance map which hosts are up, which ports are open and which service versions run, so an attacker can choose an exploit. |
| [Packet sniffing](07-packet-sniffing.md) | Medium | Packet sniffing is passive capture of network traffic on a shared, flooded, wireless or tapped segment to read unencrypted data and credentials. |
| [SYN flood](08-syn-flood.md) | Medium | A SYN flood sends a high rate of TCP SYN packets, usually from spoofed sources, and never completes the handshake, filling the server's queue of half-open connections so legitimate clients cannot connect. |
| [Volumetric DDoS](09-volumetric-ddos.md) | High | A volumetric distributed denial-of-service (DDoS) attack floods a target with traffic from many sources until its bandwidth, network devices or servers are saturated. |
| [DNS / NTP amplification](10-dns-ntp-amplification.md) | High | Amplification (reflection) attacks send small requests with the victim's spoofed source address to open UDP services such as DNS resolvers, NTP servers, memcached, SSDP and CLDAP, which then send much larger replies to the victim. |
| [SSL stripping](11-ssl-stripping.md) | High | SSL stripping is a man-in-the-middle technique that keeps the victim on plain HTTP while the attacker talks HTTPS to the real server, so credentials typed into an apparently normal site are captured in clear text. |
| [BGP hijacking](12-bgp-hijacking.md) | High | BGP hijacking occurs when an autonomous system (AS) announces IP prefixes it does not own, maliciously or by mistake, attracting traffic destined for those addresses. |
| [VLAN hopping](13-vlan-hopping.md) | Medium | VLAN hopping lets an attacker on one VLAN send traffic into VLANs they should not reach, either by double-tagging frames or by tricking a switch port into becoming a trunk. |
| [SMB relay](14-smb-relay.md) | High | In an SMB relay attack, an attacker who captures or coerces a victim's NTLM authentication over SMB forwards it in real time to another server, authenticating there as the victim without ever cracking a password. |
| [NTLM relay](15-ntlm-relay.md) | Critical | NTLM relay forwards coerced or intercepted NTLM authentication to a different service, such as LDAP on a domain controller, Active Directory Certificate Services (AD CS) web enrollment, or another HTTP service, to act as the victim there. |
| [SNMP weak community strings](16-snmp-weak-community-strings.md) | High | SNMPv1 and SNMPv2c authenticate requests with a "community string" sent in cleartext, and many devices ship with or are left on guessable values such as `public` (read) and `private` (read-write). |
| [Exposed RDP](17-exposed-rdp.md) | Critical | Exposed RDP means Windows Remote Desktop (TCP/UDP 3389 by default) is reachable directly from the internet or from broad untrusted networks. |
| [VPN appliance exploitation](18-vpn-appliance-exploitation.md) | Critical | SSL VPN and remote-access gateways sit on the internet edge, accept unauthenticated traffic from anyone, and grant trusted network access once a session is established, which makes them a favorite target for ransomware groups and state actors. |
| [Network device compromise (routers, firewalls)](19-network-device-compromise-routers-firewalls.md) | Critical | Routers, switches and firewalls carry and police all traffic, yet they are often managed over legacy protocols, run outdated firmware, and sit outside EDR and vulnerability management. |
| [Routing protocol injection (OSPF, EIGRP)](20-routing-protocol-injection-ospf-eigrp.md) | High | Interior gateway protocols such as OSPF and EIGRP trust any neighbor that speaks the protocol on an enabled interface. |
| [SSH weak configuration](21-ssh-weak-configuration.md) | High | SSH is the primary administrative channel for Linux, Unix and network devices, so a weakly configured SSH server is a direct path to privileged access. |
| [IPv6 attacks on IPv4-only networks](22-ipv6-attacks-on-ipv4-only-networks.md) | High | Many organizations consider themselves "IPv4-only", yet modern operating systems enable IPv6 by default and prefer it over IPv4. |
| [LDAP and SMB null sessions](23-ldap-and-smb-null-sessions.md) | Medium | A null session is an unauthenticated (anonymous) connection to a directory or file service. |
| [Spanning Tree Protocol manipulation](24-spanning-tree-protocol-manipulation.md) | High | Spanning Tree Protocol (STP) prevents layer-2 loops by electing a single root bridge and blocking redundant links, but it trusts any device that sends Bridge Protocol Data Units (BPDUs). |
| [802.1X and NAC bypass](25-802-1x-and-nac-bypass.md) | High | 802.1X port-based access control and Network Access Control (NAC) are supposed to ensure only authenticated, compliant devices reach the production network. |
| [CDP and LLDP discovery protocol information leakage](26-cdp-and-lldp-discovery-protocol-information-leakage.md) | Medium | Cisco Discovery Protocol (CDP) and the standards-based Link Layer Discovery Protocol (LLDP, including LLDP-MED for voice) advertise device identity, software version, management address, VLAN and port details to directly connected neighbours. |
| [HSRP and VRRP first-hop redundancy takeover](27-hsrp-and-vrrp-first-hop-redundancy-takeover.md) | High | First-hop redundancy protocols (FHRPs) — Cisco HSRP, the standards-based VRRP, and Cisco GLBP — let two or more routers share a virtual gateway IP so hosts keep a stable default gateway during failover. |
| [Overlay network and tunnel injection (GRE, VXLAN)](28-overlay-network-and-tunnel-injection-gre-vxlan.md) | High | Overlay networks carry tenant or site traffic inside encapsulation — GRE for site-to-site and transit, VXLAN for data-center and campus fabric segmentation — over a shared underlay. |
| [ICMP and HTTP covert channels](29-icmp-and-http-covert-channels.md) | High | Covert channels hide command-and-control (C2) and data exfiltration inside protocols that firewalls almost always allow out: ICMP echo payloads, and ordinary-looking HTTP/HTTPS requests and responses. |
| [Network pivoting and port forwarding through compromised hosts](30-network-pivoting-and-port-forwarding-through-compromised-hos.md) | High | Pivoting is the use of an already-compromised host as a relay so an attacker can reach systems that are not directly reachable from where they started, for example from an internet-facing web server into a database subnet, or from a dual-homed jump host into a management network. |
| [Cleartext management protocols (Telnet, FTP, TFTP)](31-cleartext-management-protocols-telnet-ftp-tftp.md) | High | Telnet, FTP and TFTP are decades-old protocols that send everything, including credentials, in cleartext, and TFTP has no authentication at all. |
| [Exposed IPMI and BMC interfaces](32-exposed-ipmi-and-bmc-interfaces.md) | Critical | A baseboard management controller (BMC) is a small independent computer on a server's motherboard, reached through IPMI, Redfish, a web console and remote KVM (Dell iDRAC, HPE iLO, Lenovo XClarity Controller, Supermicro BMC and others). |
| [SMTP open relay and mail server abuse](33-smtp-open-relay-and-mail-server-abuse.md) | High | Mail server abuse covers attackers using your own mail infrastructure to send their mail: open relays that forward mail for anyone, anonymous internal relay connectors reachable from too many hosts, compromised mailbox or SMTP AUTH credentials used to blast spam and phishing, and web forms or applications that can be turned into mail cannons. |
| [NTP time spoofing and manipulation](34-ntp-time-spoofing-and-manipulation.md) | Medium | Many security controls silently assume the clock is right: certificate and token expiry, Kerberos tickets, one-time passwords, log timelines, backup retention and scheduled jobs. |
| [Flat networks and segmentation bypass](35-flat-networks-and-segmentation-bypass.md) | High | A flat network is one where most hosts can reach most other hosts on most ports: workstations can talk to each other, to servers' admin ports, to domain controllers on every service, and sometimes to backup, BMC and OT systems. |
| [Firewall rule drift and overly permissive network ACLs](36-firewall-rule-drift-and-overly-permissive-network-acls.md) | High | On-premises firewalls, router ACLs and Layer 3 switch filters accumulate rules for years: temporary exceptions that never expire, `any`-to-`any` rules added during outages, objects that still point at decommissioned servers, and rules shadowed by broader ones above them. |
| [WPAD and proxy auto-config abuse](37-wpad-and-proxy-auto-config-abuse.md) | High | Web Proxy Auto-Discovery (WPAD) lets clients find a proxy auto-config (PAC) file automatically through DHCP or DNS, and the PAC file then decides, for every URL, which proxy the client uses. |
| [Encrypted DNS (DoH) bypass of DNS security controls](38-encrypted-dns-doh-bypass-of-dns-security-controls.md) | Medium | Enterprises rely on their own recursive resolvers for protective DNS: blocking malicious domains, logging every lookup with client attribution, and feeding detections such as [DNS tunneling](../10-network/04-dns-tunneling.md) analytics. |
| [QUIC and HTTP-3 visibility gaps](39-quic-and-http-3-visibility-gaps.md) | Medium | QUIC (RFC 9000) is a UDP-based transport with TLS 1.3 built in, and HTTP/3 (RFC 9114) runs on top of it; most large web platforms and browsers now use it by default. |
| [VPN split tunneling and remote access risks](40-vpn-split-tunneling-and-remote-access-risks.md) | High | Remote-access VPN clients decide, per destination, whether traffic goes through the corporate tunnel or straight to the local network and internet. |
| [IPsec and IKE misconfiguration](41-ipsec-and-ike-misconfiguration.md) | High | IPsec site-to-site and remote-access tunnels protect traffic between offices, data centers, clouds and partners, but their security depends entirely on how IKE (the key exchange) and ESP (the data protection) are configured. |
| [SD-WAN and SASE misconfiguration](42-sd-wan-and-sase-misconfiguration.md) | High | SD-WAN and SASE (Secure Access Service Edge: SD-WAN plus cloud-delivered security such as secure web gateway, CASB, FWaaS and ZTNA) move routing and security policy out of individual boxes and into a central orchestrator and cloud tenant. |
| [Exposed VNC and remote support tools](43-exposed-vnc-and-remote-support-tools.md) | High | VNC servers and commercial remote support / remote monitoring and management (RMM) tools give full interactive control of a machine, and both are routinely exposed: VNC listeners left open to the internet, often with weak or no authentication, and unapproved remote support agents installed by users, vendors or attackers that tunnel out through the vendor's cloud and bypass the perimeter entirely. |
| [Open NFS and network file share exposure](44-open-nfs-and-network-file-share-exposure.md) | High | Network file shares — NFS exports on Unix/Linux storage and SMB shares on Windows servers and NAS appliances — are frequently exported to everyone, writable by everyone, or trusting of whatever identity the client claims. |
| [Rogue and unmanaged devices on the network](45-rogue-and-unmanaged-devices-on-the-network.md) | Medium | Most networks contain devices nobody is managing: personal laptops and phones, smart TVs and conference-room gear, IP cameras, printers, building-management controllers, lab equipment, desk switches and consumer Wi-Fi routers brought in by staff, and contractor machines. |
| [Network visibility and east-west monitoring gaps](46-network-visibility-and-east-west-monitoring-gaps.md) | High | Many organizations watch traffic only at the internet edge (north-south) and have little or no telemetry for traffic between internal hosts (east-west): server to server, workstation to workstation, VM to VM on the same hypervisor, or between cloud subnets. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
