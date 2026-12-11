# IPv6 RA / SLAAC spoofing

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** High · **Related:** [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md), [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md), [ICMP redirect](08-icmp-redirect.md), [DNS cache poisoning / spoofing](06-dns-cache-poisoning-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [NTLM relay](../10-network/15-ntlm-relay.md)
> **Standards:** MITRE ATT&CK T1557 (Adversary-in-the-Middle) / CAPEC-94 (Adversary in the Middle)

## 1. Summary

IPv6 hosts auto-configure addresses, default routers and DNS servers from Router Advertisements (RAs) and DHCPv6, neither of which is authenticated by default. A rogue RA or DHCPv6 server on the segment makes the attacker the default router or DNS server for dual-stack hosts — even on networks administrators consider "IPv4-only" — and is a common first step for credential relay attacks in Windows environments. The control that matters most is **RA Guard and DHCPv6 Guard on every access port** (IPv6 First-Hop Security), with IPv6 deliberately managed, not left on and unmonitored.

## 2. How the attack works

IPv6 hosts auto-configure from Router Advertisement messages. A rogue RA (SLAAC spoofing) makes the attacker the default router or DNS server — a potent man-in-the-middle on networks that enabled IPv6 without securing it.

Tools send crafted RAs so that dual-stack hosts prefer the attacker's IPv6 route even on networks the admins think of as IPv4-only, and the attacker can also advertise itself as the recursive DNS server (RDNSS option in the RA, or via a rogue DHCPv6 server answering stateless information requests). It is effective precisely because IPv6 is frequently left on and unmonitored.

Because modern operating systems prefer IPv6 over IPv4 when both are available, a rogue DNS server delivered via IPv6 can answer queries for internal names and steer clients to attacker hosts, where they may attempt authentication automatically (for example WPAD or SMB/HTTP NTLM authentication), enabling relay attacks. Evasion variants hide RAs behind IPv6 extension headers or fragmentation to slip past naive RA Guard implementations (addressed by RFC 7113).

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on segment"] --> A2["Sends rogue RA or DHCPv6 replies"]
  A2 --> A3["Hosts install attacker as default router or DNS"]
  A3 --> A4["Traffic and DNS flow via attacker over IPv6"]
  A4 --> A5["Interception, DNS redirection, NTLM relay"]

  C1["RA Guard device-role host on access ports"] -.blocks.-> A2
  C2["DHCPv6 Guard device-role client"] -.blocks.-> A2
  C3["RFC 7113 - inspect ext headers, drop fragmented RA"] -.blocks.-> A2
  C4["accept_ra=0 on static hosts, routerdiscovery disabled"] -.blocks.-> A3
  C5["Host firewall - allow type 134 only from router LLA"] -.blocks.-> A3
  C6["SMB signing, EPA, disable WPAD and NTLM where possible"] -.blocks.-> A5

  D1["Detect: NDPMon or ramond, FHS drop counters"] -.observes.-> A2
  D2["Detect: EDR new IPv6 default route or RDNSS"] -.observes.-> A3
```

## 4. Threat model

- **Preconditions:** Layer-2 adjacency on a segment where hosts have IPv6 enabled (default on Windows, macOS, Linux); no RA Guard/DHCPv6 Guard on switch ports; hosts accept RAs.
- **Assets at risk / impact:** Confidentiality/integrity of traffic routed over IPv6; DNS resolution of internal and external names; Windows credentials via automatic authentication to attacker hosts (relay to LDAP/SMB/HTTP); availability (bogus prefixes or router lifetime zero can blackhole traffic).
- **Affected environments:** Enterprise LANs and Wi-Fi, especially Windows Active Directory environments; data centers with dual-stack servers; networks that "don't use IPv6" but leave it enabled on endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | RA Guard policy `device-role host` on access ports; `router` only on real router ports | Prevent | P1 |
| Switch | DHCPv6 Guard `device-role client` on access ports | Prevent | P1 |
| Switch | RFC 7113-compliant RA Guard; IPv6 Snooping / Source Guard | Prevent | P2 |
| Wi-Fi | Controller RA filtering / RA Guard on WLANs | Prevent | P1 |
| Linux hosts | `accept_ra=0` on statically configured servers | Prevent | P2 |
| Windows hosts | Prefer IPv4 (`DisabledComponents`=0x20) if IPv6 unused, or disable router discovery per interface | Prevent | P2 |
| Host firewall | Allow ICMPv6 type 134 only from legitimate router link-local | Prevent | P3 |
| AD hardening | SMB signing, LDAP signing/channel binding, disable WPAD auto-detection where unused | Prevent | P1 |
| Monitoring | RA monitoring (NDPMon/ramond-style), FHS counters, EDR route/DNS changes | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Determine IPv6 posture per segment: deliberately deployed, or present only on hosts.
- Identify legitimate IPv6 routers and DHCPv6 servers per VLAN.
- Check switch/WLC capability for RA Guard, DHCPv6 Guard and RFC 7113 behavior by platform and software version.
- Passively capture RAs on each segment (authorized) to find existing rogue or misconfigured advertisers (home routers, VMs with RA daemons).
- Check Windows relay exposure: SMB signing required, LDAP signing and channel binding, WPAD usage.

### Phase 2 — Implement

1. **Cisco IPv6 First-Hop Security:** attach an RA Guard policy with `device-role host` and a DHCPv6 Guard policy with `device-role client` to all access ports; use `device-role router`/`server` only on the real router/server ports.

```text
ipv6 nd raguard policy HOST-PORTS
 device-role host
ipv6 dhcp guard policy DHCP-CLIENTS
 device-role client
interface range GigabitEthernet1/0/1 - 46
 ipv6 nd raguard attach-policy HOST-PORTS
 ipv6 dhcp guard attach-policy DHCP-CLIENTS
```

```text
ipv6 nd raguard policy ROUTER-PORT
 device-role router
ipv6 dhcp guard policy DHCP-SERVER
 device-role server
interface GigabitEthernet1/0/48
 ipv6 nd raguard attach-policy ROUTER-PORT
 ipv6 dhcp guard attach-policy DHCP-SERVER
```

2. **Evasion resistance:** use a platform/image whose RA Guard inspects past extension headers and drops fragmented RAs (RFC 7113); consider IPv6 Snooping / Source Guard for the full FHS set.
3. **Wireless:** enable RA filtering/guard on WLAN controllers so clients cannot advertise as routers.
4. **Linux hosts that should not autoconfigure:** static IPv6 configuration and RAs ignored.

```ini
# /etc/sysctl.d/60-ipv6-ra.conf  (servers with static IPv6)
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
```

5. **Windows:** if IPv6 is unused, prefer IPv4 via `DisabledComponents` = 0x20 (Microsoft advises against fully disabling IPv6), or disable router discovery per interface.

```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" /v DisabledComponents /t REG_DWORD /d 0x20 /f
netsh interface ipv6 set interface "Ethernet" routerdiscovery=disabled
```

6. **Host firewalls:** allow ICMPv6 type 134 only from the legitimate router's link-local address (for example via nftables `icmpv6 type nd-router-advert ip6 saddr != fe80::1 drop`).
7. **Reduce relay payoff:** require SMB signing, enable LDAP signing and channel binding, enable Extended Protection for Authentication on HTTP services, and disable WPAD auto-detection where not used.

### Phase 3 — Roll out

- **Pilot:** attach policies to one access switch; confirm the legitimate router port is `device-role router` and that IPv6-enabled clients still receive correct RAs.
- **Broad:** template rollout per site; enable on WLCs; push host settings for static servers.
- **Enforce:** config compliance (every access port has RA Guard and DHCPv6 Guard); EDR policy alerts on unexpected IPv6 default routes.
- **Compatibility risks:** forgetting to mark the router port blocks all legitimate RAs (IPv6 outage); downstream unmanaged switches or hypervisors acting as routers; `DisabledComponents` requires reboot and changes prefix policy; some older platforms lack RFC 7113 behavior.
- **Rollback:** detach policies from interfaces (`no ipv6 nd raguard attach-policy`); revert registry and reboot.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RA Guard / DHCPv6 Guard rollout | Network engineering | M |
| WLAN RA filtering | Wireless team | S |
| Host IPv6 configuration policy | OS / endpoint engineering | S |
| AD relay hardening (SMB/LDAP signing, WPAD) | AD / identity team | M |
| RA monitoring and alerting | Detection engineering / NOC | M |

## 7. Verification and testing

- `show ipv6 nd raguard policy HOST-PORTS` and `show ipv6 dhcp guard policy` list the attached ports.
- `show ipv6 snooping counters` shows RA/DHCPv6 drops on host ports after tests.
- On hosts, `ip -6 route show default` / `netsh interface ipv6 show route` show only the expected router; `resolvectl dns` / `Get-DnsClientServerAddress` show only approved DNS servers.
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters /v DisabledComponents` returns `0x20` where applied.
- Authorized, in-scope: in a scheduled test, send a benign RA from a lab host on a pilot access port and confirm it is dropped and counted, and that clients' routes are unchanged.

## 8. Detection and monitoring

**Log sources:** NDPMon or ramond-style RA monitors on each segment, switch FHS counters and syslog, EDR network configuration telemetry, Zeek (ICMPv6 events).

**Key signals:** RAs from MAC/link-local addresses other than approved routers, new prefixes or RDNSS servers advertised, FHS drop counters increasing, endpoints gaining a new IPv6 default route or DNS server, sudden IPv6 DNS traffic to a host on the LAN.

```kql
// Microsoft Defender for Endpoint: IPv6 DNS servers outside the approved set
let approved = dynamic(["2001:db8:10::53", "2001:db8:10::54"]);
DeviceNetworkInfo
| mv-expand DnsAddresses
| extend Dns = tostring(DnsAddresses)
| where Dns contains ":" and not(Dns in (approved)) and not(Dns startswith "fe80")
| summarize Devices = dcount(DeviceId), Sample = make_set(DeviceName, 10) by Dns
| order by Devices desc
```

**Expected false positives:** new legitimate routers or VLAN changes, hypervisors/VPN clients creating virtual interfaces with their own IPv6 routes, home-network configuration on roaming laptops.

## 9. Incident response playbook

1. **Triage:** identify the rogue RA source (MAC, link-local address, switch port) and the affected segment; list hosts that adopted the rogue router/DNS.
2. **Contain:** shut the port; attach RA Guard to the affected ports immediately; on affected hosts, remove the rogue route/DNS (disable and re-enable the interface, or `ip -6 route del default via <rogue>`).
3. **Eradicate:** remove the rogue device; check for credential relay activity during the window (authentications from affected hosts to the attacker IP, new LDAP/AD changes, new computer accounts).
4. **Recover:** reset credentials of users whose hosts authenticated to the attacker; verify routes and DNS are correct; re-enable ports.
5. **Lessons learned:** close FHS coverage gaps (switches, WLCs); decide IPv6 strategy for the segment (deploy deliberately or prefer IPv4); complete relay hardening.

## 10. Implementation checklist

- [ ] IPv6 posture documented per segment
- [ ] Legitimate routers and DHCPv6 servers identified
- [ ] RA Guard `device-role host` on all access ports
- [ ] DHCPv6 Guard `device-role client` on all access ports
- [ ] Router/server ports explicitly marked
- [ ] RFC 7113-compliant RA Guard platform/software confirmed
- [ ] WLAN RA filtering enabled
- [ ] Static servers use `accept_ra=0`
- [ ] Windows `DisabledComponents`=0x20 where IPv6 unused
- [ ] Host firewall restricts RA sources where practical
- [ ] SMB signing, LDAP signing/channel binding, WPAD hardening
- [ ] RA monitoring and FHS counter alerting
- [ ] EDR alert on unexpected IPv6 default route or DNS server

## 11. References

- RFC 4861 (Neighbor Discovery for IPv6) and RFC 4862 (IPv6 Stateless Address Autoconfiguration)
- RFC 6105 (IPv6 Router Advertisement Guard) and RFC 7113 (Implementation Advice for IPv6 RA-Guard)
- RFC 7610 (DHCPv6-Shield) and RFC 8106 (IPv6 RA Options for DNS Configuration)
- Cisco "IPv6 First-Hop Security Configuration Guide"
- Microsoft Learn: "Guidance for configuring IPv6 in Windows for advanced users"
- NIST SP 800-119 (Guidelines for the Secure Deployment of IPv6)
