# DHCP spoofing

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [DHCP starvation / rogue DHCP](../06-protocol-link-layer/03-dhcp-starvation-rogue-dhcp.md), [IPv6 RA / SLAAC spoofing](../06-protocol-link-layer/09-ipv6-ra-slaac-spoofing.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Rogue access point](../13-wireless/06-rogue-access-point.md)
> **Standards:** MITRE ATT&CK T1557.003

## 1. Summary

In DHCP spoofing a rogue DHCP server answers clients' lease requests with a malicious default gateway and DNS server, producing a clean man-in-the-middle that looks like normal configuration. It is often combined with starvation of the legitimate server's address pool. The most important control is DHCP snooping on every access switch, with only ports toward legitimate DHCP servers trusted, plus its IPv6 equivalents (RA Guard and DHCPv6 Guard).

## 2. How the attack works

A rogue DHCP server hands clients a malicious gateway or DNS, enabling man-in-the-middle.

The attacker's server answers DHCP requests (often after starving the legitimate pool with many requests from spoofed MAC addresses) with a lease pointing the default route and DNS at the attacker — a clean MitM that looks like normal configuration. Because DHCP clients accept the first valid offer and the protocol has no server authentication, any device on the broadcast domain can act as a server. In IPv6 networks, rogue Router Advertisements or DHCPv6 replies achieve the same effect, and many hosts prefer IPv6 when it is offered. The same outcome also occurs accidentally when a consumer router is plugged into a corporate port.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker connects to access port or Wi-Fi"] --> A2["Starves legitimate pool with spoofed MACs"]
    A2 --> A3["Rogue server sends DHCP OFFER with attacker gateway and DNS"]
    A3 --> A4["Client accepts lease and routes via attacker"]
    A4 --> A5["Traffic intercepted or redirected"]
    C1["802.1X and port security max MACs"] -.blocks.-> A1
    C2["DHCP snooping rate limit and port security"] -.blocks.-> A2
    C3["DHCP snooping drops server messages on untrusted ports"] -.blocks.-> A3
    C4["RA Guard and DHCPv6 Guard"] -.blocks.-> A3
    C5["TLS and DNSSEC validation"] -.blocks.-> A5
    D1["Detect: DHCP_SNOOPING_UNTRUSTED_PORT, Zeek dhcp.log unknown servers"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Attacker device on the same VLAN as clients (or relay path); switches not filtering server-side DHCP messages; clients using DHCP or SLAAC.
- **Assets at risk / impact:** All traffic of affected clients (credentials, sessions, DNS answers); denial of service through pool exhaustion or bad gateways; malware delivery through malicious DNS.
- **Affected environments:** Wired office LANs, Wi-Fi networks, guest and conference networks, labs, OT networks, virtualised networks without DHCP filtering on vSwitches.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | DHCP snooping per VLAN, only server-facing ports trusted | Prevent | P1 |
| Switch | DHCP rate limit on access ports | Prevent | P1 |
| Switch | Port security to cap MACs per port | Prevent | P2 |
| Switch | IPv6 RA Guard and DHCPv6 Guard | Prevent | P1 |
| Wireless | Rogue-DHCP blocking and client isolation | Prevent | P1 |
| Access | 802.1X port authentication | Prevent | P2 |
| DHCP server | Pool utilisation alerting | Detect | P2 |
| Monitoring | Snooping syslog, Zeek `dhcp.log` unexpected servers | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List legitimate DHCP servers and relay (`ip helper-address`) interfaces per VLAN.
- Identify every uplink and server-facing port that must be trusted.
- Check IPv6 posture: whether IPv6 is enabled on hosts (it usually is by default) even if not routed, which makes RA spoofing possible.
- Review Zeek `dhcp.log` or DHCP server logs for any offers from unexpected servers today.

### Phase 2 — Implement

1. Enable DHCP snooping per VLAN, trust only uplinks/ports toward legitimate DHCP servers, rate-limit access ports, and cap MACs per port:

```text
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip dhcp snooping database flash:dhcp-snooping.db
interface range GigabitEthernet1/0/1 - 46
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 ip dhcp snooping limit rate 15
interface GigabitEthernet1/0/48
 ip dhcp snooping trust
errdisable recovery cause dhcp-rate-limit
errdisable recovery interval 300
```

2. If relays insert Option 82 and your server does not expect it, set `no ip dhcp snooping information option` to avoid dropped requests.
3. IPv6 equivalents: RA Guard and DHCPv6 Guard on access ports (IPv6 first-hop security policies):

```text
ipv6 nd raguard policy HOSTS
 device-role host
ipv6 dhcp guard policy CLIENTS
 device-role client
interface range GigabitEthernet1/0/1 - 46
 ipv6 nd raguard attach-policy HOSTS
 ipv6 dhcp guard attach-policy CLIENTS
```

4. Juniper EX: enable `dhcp-security` on the VLAN and mark server-facing interfaces trusted:

```text
set vlans USERS forwarding-options dhcp-security
set vlans USERS forwarding-options dhcp-security group SERVERS overrides trusted
set vlans USERS forwarding-options dhcp-security group SERVERS interface ge-0/0/47.0
```

5. Wi-Fi controllers: enable rogue-DHCP blocking (drop DHCP server messages from wireless clients) and client isolation.
6. On hypervisors, enable DHCP guard / router guard on VM network adapters (Hyper-V `Set-VMNetworkAdapter -DhcpGuard On -RouterGuard On`).
7. Alert on DHCP pool utilisation above a threshold on the legitimate server.

### Phase 3 — Roll out

- **Pilot:** Enable snooping on one VLAN with uplinks trusted; confirm leases still issue and the binding table populates.
- **Broad:** Extend per site; then enable RA Guard and DHCPv6 Guard.
- **Enforce:** Golden config templates and compliance checks; err-disable recovery configured.
- **Compatibility risks:** Forgetting to trust the uplink stops all DHCP on the VLAN; Option 82 mismatches; rate limits too low for ports behind small hubs or IP phones with PCs; port security limits too low for phone-plus-PC. **Rollback:** `no ip dhcp snooping vlan <id>` restores normal DHCP immediately.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| DHCP server and relay inventory | Network engineering | S |
| DHCP snooping and port security | Network engineering | M |
| RA Guard / DHCPv6 Guard | Network engineering | M |
| Wi-Fi and hypervisor guards | Wireless / virtualisation teams | S |
| Monitoring rules | SOC / detection engineering | S |

## 7. Verification and testing

- `show ip dhcp snooping` (VLANs enabled, trusted ports), `show ip dhcp snooping binding`, and `show port-security`.
- `show ipv6 nd raguard policy` and `show ipv6 dhcp guard policy` list attached interfaces.
- Juniper: `show dhcp-security binding`.
- In an authorized, in-scope lab test, a test DHCP server on an untrusted port should not deliver leases (clients keep receiving the legitimate gateway) and the switch should log the drop.
- Hyper-V: `Get-VMNetworkAdapter -VMName * | Select VMName, DhcpGuard, RouterGuard`.

## 8. Detection and monitoring

- **Log sources:** Switch syslog, Zeek `dhcp.log`, DHCP server logs (Windows DHCP audit logs, ISC Kea/dhcpd logs), wireless controller rogue-detection logs.
- **Key signals:** `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT`, rate-limit err-disable messages, `%PORT_SECURITY-2-PSECURE_VIOLATION`, DHCP offers from unexpected server addresses, sudden pool exhaustion, clients with unexpected default gateways or DNS servers.
- **Example detection (Zeek dhcp.log, SPL):**

```text
index=zeek sourcetype=zeek_dhcp msg_types{}="OFFER" OR msg_types{}="ACK"
| eval server=coalesce(server_addr, 'id.resp_h')
| search NOT [| inputlookup approved_dhcp_servers.csv | fields server]
| stats count values(client_addr) as clients values(mac) as client_macs by server
```

- **Expected false positives:** New legitimate DHCP servers not yet in the allowlist, DHCP failover partners, test labs on shared VLANs.

## 9. Incident response playbook

1. **Triage:** Identify the rogue server IP/MAC and the switch port (`show mac address-table address <mac>`); determine which clients took leases from it.
2. **Contain:** Shut the port or quarantine via NAC; block the MAC on the wireless controller.
3. **Eradicate:** Remove the device (often an unauthorized consumer router); if malicious, investigate the owning host.
4. **Recover:** Force affected clients to renew (`ipconfig /release` and `/renew`, or bounce the port); flush DNS caches; rotate credentials if interception is suspected.
5. **Lessons learned:** Close snooping gaps, add RA Guard if IPv6 was the vector, review physical port controls.

## 10. Implementation checklist

- [ ] Legitimate DHCP servers and relays documented per VLAN
- [ ] DHCP snooping enabled on all client VLANs
- [ ] Only uplinks and server-facing ports trusted
- [ ] Snooping binding database persisted
- [ ] DHCP rate limit and port-security maximum set on access ports
- [ ] Err-disable recovery configured
- [ ] RA Guard and DHCPv6 Guard attached to access ports
- [ ] Wi-Fi rogue-DHCP blocking and client isolation enabled
- [ ] Hyper-V/vSwitch DHCP guard enabled
- [ ] Alerts for untrusted-port DHCP and unknown DHCP servers
- [ ] DHCP pool utilisation alerting

## 11. References

- Cisco Catalyst configuration guides: Configuring DHCP Snooping; IPv6 First Hop Security (RA Guard, DHCPv6 Guard)
- Juniper EX documentation: DHCP snooping (dhcp-security)
- RFC 2131 (DHCP), RFC 6105 (IPv6 Router Advertisement Guard), RFC 7610 (DHCPv6-Shield)
- Microsoft Hyper-V documentation: Set-VMNetworkAdapter (DhcpGuard, RouterGuard)
- CIS Cisco IOS Benchmark
- MITRE ATT&CK T1557.003 DHCP Spoofing
