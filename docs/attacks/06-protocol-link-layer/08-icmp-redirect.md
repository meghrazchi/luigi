# ICMP redirect

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md), [IPv6 RA / SLAAC spoofing](09-ipv6-ra-slaac-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Packet injection and fragmentation attacks](05-packet-injection-and-fragmentation-attacks.md)
> **Standards:** MITRE ATT&CK T1557 (Adversary-in-the-Middle)

## 1. Summary

An ICMP redirect (ICMPv4 type 5, ICMPv6 type 137) tells a host to use a different next hop for specific destinations. A forged redirect installs an attacker-controlled route for chosen destinations — a selective, stealthy man-in-the-middle that never touches ARP. The control that matters most is **disabling acceptance of redirects on hosts and sending of redirects on routers** (a CIS Benchmark baseline item), with encrypted transport limiting what any redirected traffic reveals.

## 2. How the attack works

An ICMP redirect message tells a host to use a "better" gateway for certain destinations. An attacker forges a redirect so the victim routes chosen traffic through the attacker instead of the real gateway.

Because many hosts historically accepted redirects without authentication, a single spoofed redirect installs an attacker-controlled route for specific destinations — a selective man-in-the-middle that never touches ARP and is therefore stealthier, affecting only the targeted routes rather than all LAN traffic.

Constraints that limit the attack in practice: the redirect must appear to come from the host's current gateway for that destination, and the new next hop must be on-link. "Secure redirects" on Linux accept redirects only to gateways already listed as default gateways — better than nothing, but still unnecessary on most networks. In properly designed networks, hosts have a single gateway (or a first-hop redundancy virtual IP) and never need redirects at all.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on same segment"] --> A2["Forges ICMP redirect appearing from gateway"]
  A2 --> A3["Host accepts redirect"]
  A3 --> A4["Route cache entry points to attacker"]
  A4 --> A5["Selected destinations traverse attacker"]
  A5 --> A6["Interception or tampering"]

  C1["Host firewall drops ICMP type 5 and ICMPv6 type 137"] -.blocks.-> A2
  C2["accept_redirects=0, EnableICMPRedirect=0"] -.blocks.-> A3
  C3["Routers: no ip redirects - no legit redirects to mimic"] -.blocks.-> A2
  C4["Single gateway or FHRP VIP design"] -.blocks.-> A4
  C5["TLS, SSH, IPsec"] -.blocks.-> A6

  D1["Detect: IcmpInRedirects counters, IDS redirect alerts"] -.observes.-> A2
  D2["Detect: route table change not from config mgmt"] -.observes.-> A4
```

## 4. Threat model

- **Preconditions:** Layer-2 adjacency (or ability to deliver spoofed ICMP to the host); hosts that accept redirects (legacy defaults, some appliances, older OS builds); absence of host or network filtering for ICMP redirects.
- **Assets at risk / impact:** Confidentiality and integrity of traffic to targeted destinations (for example, an authentication server or update server), with low visibility compared to ARP spoofing.
- **Affected environments:** Linux and Unix servers with default sysctls on some distributions, older Windows builds or those with `EnableICMPRedirect` left at 1, embedded/IoT devices, routers sending redirects on user-facing interfaces.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Linux hosts | `accept_redirects=0`, `secure_redirects=0`, `send_redirects=0` (IPv4); `accept_redirects=0` (IPv6) | Prevent | P1 |
| Windows hosts | `EnableICMPRedirect`=0 via MSS (Legacy) GPO | Prevent | P1 |
| Routers | `no ip redirects`, `no ipv6 redirects` on every L3 interface; Junos `no-redirects` | Prevent | P2 |
| Host firewall | Drop inbound ICMP type 5 and ICMPv6 type 137 except where required | Prevent | P2 |
| Network design | Single gateway / FHRP VIP per subnet so redirects are never needed | Prevent | P3 |
| Transport | TLS, SSH, IPsec | Prevent | P1 |
| Monitoring | Redirect counters, IDS alerts, route table change monitoring | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Linux: `sysctl -a 2>/dev/null | grep redirects` across the fleet (via config management facts).
- Windows: query `EnableICMPRedirect` (absent means default behavior, which accepts redirects).
- Routers: `show ip interface | include line protocol|ICMP redirects` to find interfaces still sending redirects.
- Identify subnets where hosts legitimately depend on redirects (multiple routers on one segment without a default-route design) — these need routing fixes first.
- Run an OpenSCAP/Lynis CIS scan for the network-parameter section.

### Phase 2 — Implement

1. **Linux:** set accept/secure/send redirect sysctls to 0 for IPv4 and `accept_redirects` to 0 for IPv6 (CIS Benchmark items).

```ini
# /etc/sysctl.d/60-no-redirects.conf
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
```

   Apply with `sysctl --system`, and flush cached exceptions with `ip route flush cache` after enabling.
2. **Windows:** set `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\EnableICMPRedirect` (DWORD) = 0, deployable via the MSS (Legacy) GPO template "MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes".

```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v EnableICMPRedirect /t REG_DWORD /d 0 /f
```

3. **Routers:** `no ip redirects` and `no ipv6 redirects` on every L3 interface (Cisco); equivalent `no-redirects` settings on Junos.

```text
interface Vlan10
 no ip redirects
 no ipv6 redirects
interface Vlan20
 no ip redirects
 no ipv6 redirects
```

4. **Host firewalls:** drop inbound ICMP type 5 (and ICMPv6 type 137) except where explicitly required.

```text
# nftables (/etc/nftables.d/icmp-redirect.nft)
table inet filter {
  chain input {
    type filter hook input priority 0; policy accept;
    icmp type redirect drop
    icmpv6 type nd-redirect drop
  }
}
```

5. **Design:** ensure each subnet has one gateway (or an HSRP/VRRP virtual IP), so redirects are never part of normal operation.

### Phase 3 — Roll out

- **Pilot:** apply on a server group and one router pair; confirm no reachability changes (traffic that relied on redirects now hairpins through the gateway — check for asymmetric routing or extra load).
- **Broad:** push sysctls and GPO fleet-wide; disable router redirects interface by interface.
- **Enforce:** CIS compliance checks in configuration management and image CI; router config compliance rule.
- **Compatibility risks:** segments with multiple routers where hosts relied on redirects will hairpin traffic; on Cisco, disabling redirects can change hardware switching behavior on some platforms (redirect-eligible traffic was punted to CPU when enabled, so disabling usually helps).
- **Rollback:** revert sysctl drop-in or GPO; `ip redirects` per interface.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Linux sysctl rollout | OS engineering | S |
| Windows GPO | Endpoint / AD team | S |
| Router interface changes | Network engineering | S |
| Host firewall rules | OS / endpoint engineering | S |
| Monitoring | Detection engineering | S |

## 7. Verification and testing

- `sysctl -a | grep redirects` on Linux shows all relevant values `0`.
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters /v EnableICMPRedirect` on Windows returns `0x0`.
- `show ip interface <if> | include redirects` on routers shows "ICMP redirects are never sent".
- OpenSCAP/Lynis CIS scan passes the network parameter checks.
- Authorized, in-scope: in a lab segment, send a test redirect from a lab host and confirm the target's routing (`ip route get <dst>`) is unchanged and the redirect counter increments.

## 8. Detection and monitoring

**Log sources:** host `nstat`/SNMP counters, IDS (Suricata/Zeek), EDR, `ip monitor route` logging, router logs.

**Key signals:** `IcmpInRedirects` / `Icmp6InRedirects` counters increasing, IDS alerts on ICMP redirects from any source other than the known gateway, host route-table changes not pushed by configuration management.

```text
# Suricata local rules: define GATEWAYS in suricata.yaml address-groups
# (e.g. GATEWAYS: "[10.0.10.1,10.0.20.1]")
alert icmp !$GATEWAYS any -> $HOME_NET any (msg:"LOCAL ICMPv4 redirect from non-gateway"; \
    itype:5; classtype:misc-attack; sid:9000501; rev:1;)
alert icmp any any -> $HOME_NET any (msg:"LOCAL ICMPv4 redirect observed"; \
    itype:5; threshold:type limit, track by_src, count 1, seconds 300; \
    classtype:policy-violation; sid:9000502; rev:1;)
alert icmpv6 any any -> any any (msg:"LOCAL ICMPv6 redirect observed"; \
    itype:137; classtype:policy-violation; sid:9000503; rev:1;)
```

**Expected false positives:** legacy multi-router segments where routers still send redirects (should be disabled anyway), lab environments.

## 9. Incident response playbook

1. **Triage:** identify the source of the redirect (MAC/IP, switch port) and which hosts and destinations were affected.
2. **Contain:** block the source port; on affected hosts flush route caches (`ip route flush cache`) and apply the sysctl/GPO immediately.
3. **Eradicate:** remove the rogue device or remediate the compromised host; fix any host image lacking the baseline.
4. **Recover:** confirm routes are correct; rotate credentials sent to the targeted destinations during the window if those flows were not strongly encrypted.
5. **Lessons learned:** close baseline gaps in images; extend IDS coverage for ICMP redirects.

## 10. Implementation checklist

- [ ] Fleet audit of redirect settings completed
- [ ] Linux sysctls set (`all` and `default`, IPv4 and IPv6)
- [ ] Windows `EnableICMPRedirect`=0 via GPO
- [ ] `no ip redirects` / `no ipv6 redirects` on all router L3 interfaces
- [ ] Junos `no-redirects` where applicable
- [ ] Host firewall drops ICMP type 5 and ICMPv6 type 137
- [ ] Single-gateway / FHRP design confirmed per subnet
- [ ] CIS compliance check in configuration management and image CI
- [ ] Redirect counter monitoring
- [ ] IDS rule for redirects from non-gateways
- [ ] Route-change monitoring on critical servers

## 11. References

- RFC 792 (Internet Control Message Protocol) and RFC 4861 section 8 (IPv6 Redirect)
- CIS Benchmarks for Linux distributions (Network Parameters sections) and Microsoft Windows (MSS settings)
- Microsoft Security Compliance Toolkit: MSS (Legacy) administrative template
- Linux kernel documentation: `ip-sysctl` (accept_redirects, secure_redirects, send_redirects)
- Cisco IOS configuration guide: "Configuring ICMP" (ICMP redirects)
- Zeek documentation: ICMP analyzer events
