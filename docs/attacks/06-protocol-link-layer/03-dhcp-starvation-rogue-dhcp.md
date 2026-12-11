# DHCP starvation / rogue DHCP

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** High · **Related:** [DHCP spoofing (network view)](../10-network/05-dhcp-spoofing.md), [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md), [MAC flooding (CAM table overflow)](02-mac-flooding-cam-table-overflow.md), [IPv6 RA / SLAAC spoofing](09-ipv6-ra-slaac-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** MITRE ATT&CK T1557.003 (Adversary-in-the-Middle: DHCP Spoofing) / CAPEC-94 (Adversary in the Middle)

## 1. Summary

DHCP has no built-in server authentication: clients accept the first plausible offer. An attacker exhausts the legitimate server's address pool with spoofed requests (starvation) and then answers new clients from a rogue server, handing out an attacker-controlled gateway and DNS server — a clean man-in-the-middle. The control that matters most is **DHCP snooping on access switches**, which drops server messages arriving on untrusted ports and rate-limits client requests.

## 2. How the attack works

The attacker exhausts the DHCP pool with bogus requests, then stands up their own rogue DHCP server. Clients now receive attacker-controlled settings — notably a malicious gateway or DNS server — routing their traffic through the attacker.

The attack has two halves. Starvation floods the legitimate DHCP server with requests using spoofed MACs until its address pool is exhausted and it can no longer serve clients. The attacker's rogue server then answers new requests, handing out a lease whose default gateway and DNS point at the attacker — a clean man-in-the-middle that the client has no reason to distrust because it looks like normal network configuration.

A rogue server does not even require starvation: on networks without snooping it can simply race the legitimate server. Accidental rogue servers (a consumer router plugged in backwards) cause the same outage pattern and are caught by the same controls.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on access port"] --> A2["Floods DISCOVER with spoofed MACs"]
  A2 --> A3["Legitimate pool exhausted"]
  A1 --> A4["Rogue DHCP server answers clients"]
  A3 --> A4
  A4 --> A5["Clients get attacker gateway and DNS"]
  A5 --> A6["Interception and redirection"]

  C1["Port security - max MACs per port"] -.blocks.-> A2
  C2["Snooping rate limit, verify mac-address"] -.blocks.-> A2
  C3["DHCP snooping - offers dropped on untrusted ports"] -.blocks.-> A4
  C4["AD-authorized Windows DHCP servers"] -.blocks.-> A4
  C5["DNSSEC validation, TLS, HSTS"] -.blocks.-> A6

  D1["Detect: DHCP_SNOOPING_UNTRUSTED_PORT"] -.observes.-> A4
  D2["Detect: scope utilization event 1020, request spikes"] -.observes.-> A3
```

## 4. Threat model

- **Preconditions:** Layer-2 access to a client VLAN; switches without DHCP snooping; clients configured for DHCP (nearly all endpoints).
- **Assets at risk / impact:** Network availability (clients cannot obtain leases); confidentiality and integrity of client traffic via attacker gateway/DNS; credential capture; malware delivery through DNS redirection; WPAD/proxy configuration abuse.
- **Affected environments:** Enterprise campus and branch LANs, guest Wi-Fi, data-center provisioning (PXE) networks, small offices with unmanaged switches.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | DHCP snooping with only server/relay-facing ports trusted | Prevent | P1 |
| Switch | Per-port DHCP rate limit; `verify mac-address` | Prevent | P1 |
| Switch | Port security limiting MACs per port | Prevent | P2 |
| Server | Windows DHCP servers authorized in AD | Prevent | P2 |
| Server | Scope utilization alerting; reasonable lease times | Detect | P2 |
| Wi-Fi | Controller DHCP enforcement / rogue DHCP blocking features | Prevent | P2 |
| Application | DNSSEC-validating resolvers, TLS/HSTS | Prevent | P2 |
| Monitoring | Snooping syslog, DHCP server logs, NDR for DHCP offers from unknown servers | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List legitimate DHCP servers and relay agents (`ip helper-address` interfaces) per VLAN.
- Map trusted ports: uplinks toward relays/servers, and ports where servers attach directly.
- Check switch support and current status (`show ip dhcp snooping`).
- Review scope sizes and utilization on DHCP servers; identify scopes near capacity.
- Discover existing unauthorized servers: from an authorized admin host, run a broadcast DHCP discovery (for example the nmap `broadcast-dhcp-discover` script) on each VLAN.

### Phase 2 — Implement

1. **Enable DHCP snooping** globally and per VLAN; mark only the ports facing the real DHCP server/relay as trusted — offers arriving on untrusted ports are dropped.
2. **Rate-limit untrusted ports** (`ip dhcp snooping limit rate 10–15`) so starvation floods err-disable the port; keep `ip dhcp snooping verify mac-address` (default) on to reject requests whose CHADDR differs from the frame's source MAC.

```text
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip dhcp snooping database flash:dhcp-snooping.db
interface GigabitEthernet1/0/48
 ip dhcp snooping trust
interface range GigabitEthernet1/0/1 - 46
 ip dhcp snooping limit rate 15
errdisable recovery cause dhcp-rate-limit
errdisable recovery interval 600
```

3. **Combine with port security** (max MACs per port) so a single port cannot present thousands of client identities — see [MAC flooding](02-mac-flooding-cam-table-overflow.md).
4. **Option 82:** if option 82 insertion breaks a non-relay server, disable insertion with `no ip dhcp snooping information option` rather than turning snooping off.
5. **Windows DHCP:** run DHCP servers domain-joined and authorized in AD so unauthorized Windows DHCP servers stop serving; enable scope-utilization alerts on the legitimate server.

```powershell
Add-DhcpServerInDC -DnsName "dhcp01.corp.example" -IPAddress 10.0.0.10
Get-DhcpServerInDC                       # list authorized servers
Get-DhcpServerv4ScopeStatistics | Where-Object PercentageInUse -gt 85
```

6. **Wireless:** enable the controller's DHCP-required / rogue DHCP protection features so clients on SSIDs cannot serve DHCP to others; enable client isolation on guest SSIDs.
7. **Downstream protection:** DAI (which depends on snooping bindings) and DNSSEC-validating resolvers limit what a rogue lease can achieve.

### Phase 3 — Roll out

- **Pilot:** enable snooping on one VLAN; verify relays and server ports are trusted and that clients still obtain leases; check option 82 interaction.
- **Broad:** roll out per site; persist the binding database so DAI and IP Source Guard keep working after reloads.
- **Enforce:** include snooping/trust configuration in network compliance checks.
- **Compatibility risks:** forgetting to trust an uplink causes a site-wide lease outage; option 82 rejected by some servers; rate limits too low for ports aggregating many clients (APs, downstream switches — trust or raise limits there carefully).
- **Rollback:** `no ip dhcp snooping vlan <id>` restores behavior immediately.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Snooping and rate limits | Network engineering | M |
| AD authorization and scope alerts | Windows/infra team | S |
| Wireless rogue DHCP protections | Wireless team | S |
| Rogue server discovery sweeps | Network security | S |
| Alerting | Detection engineering / NOC | S |

## 7. Verification and testing

- `show ip dhcp snooping` lists enabled VLANs, trusted ports and rate limits.
- `show ip dhcp snooping binding` populates as clients renew.
- `show ip dhcp snooping statistics` shows drops of server messages on untrusted ports after testing.
- From an authorized admin host, a broadcast DHCP discovery on each VLAN shows only the sanctioned server(s) responding.
- `Get-DhcpServerInDC` lists only approved servers.
- Authorized, in-scope: connect a lab DHCP server to an untrusted pilot port during a test window and confirm its offers are dropped and logged.

## 8. Detection and monitoring

**Log sources:** switch syslog, Windows DHCP server audit logs (`%windir%\System32\dhcp`) and System event log, NDR/IDS (Zeek `dhcp.log`), wireless controller logs.

**Key signals:** `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT` (offer from an untrusted port), `%PM-4-ERR_DISABLE: dhcp-rate-limit`, scope utilization warnings (event 1020), request spikes from many new MACs, DHCP offers from server IPs not on the approved list.

```text
# Zeek dhcp.log based alert (Splunk SPL)
index=zeek sourcetype=zeek_dhcp msg_types{}="OFFER"
| eval server=coalesce(server_addr, id.resp_h)
| search NOT server IN ("10.0.0.10","10.0.0.11")
| stats count values(client_addr) as clients values(router{}) as routers values(dns{}) as dns by server
```

**Expected false positives:** new legitimate DHCP servers or relays not yet added to the approved list; virtualization or lab networks with their own DHCP; consumer devices with built-in DHCP plugged in by users (still worth remediation).

## 9. Incident response playbook

1. **Triage:** identify the switch port of the rogue server or flooding source; determine which clients received rogue leases (snooping and Zeek logs) and what gateway/DNS they were given.
2. **Contain:** shut the port; quarantine the device via NAC; on affected clients, release/renew leases (`ipconfig /release` and `/renew`, `dhclient -r` then `dhclient`) and flush DNS caches.
3. **Eradicate:** remove the rogue device or remediate the compromised host; clear exhausted leases with spoofed MACs from the legitimate server's scope.
4. **Recover:** confirm clients have correct gateway/DNS; reset credentials that may have been captured; review DNS logs of the rogue period for redirections.
5. **Lessons learned:** extend snooping to uncovered VLANs; adjust rate limits; add the server to approved-list monitoring if legitimate.

## 10. Implementation checklist

- [ ] Legitimate DHCP servers and relays documented per VLAN
- [ ] DHCP snooping enabled on all client VLANs
- [ ] Only server/relay-facing ports trusted
- [ ] Rate limits on untrusted ports with err-disable recovery
- [ ] `verify mac-address` left enabled
- [ ] Binding database persisted
- [ ] Port security limits MACs per port
- [ ] Windows DHCP servers authorized in AD
- [ ] Scope utilization alerting
- [ ] Wireless rogue DHCP protection enabled
- [ ] Snooping syslog and Zeek/NDR rogue-offer alerts
- [ ] Periodic rogue DHCP discovery sweeps
- [ ] IR runbook for lease cleanup and client renewal

## 11. References

- Cisco Catalyst configuration guide: "Configuring DHCP Snooping"
- RFC 2131 (Dynamic Host Configuration Protocol) and RFC 3046 (DHCP Relay Agent Information Option)
- RFC 7610 (DHCPv6-Shield)
- Microsoft Learn: "Authorize a DHCP server in Active Directory" and DHCP server audit logging
- Zeek documentation: `dhcp.log`
- MITRE ATT&CK T1557.003
