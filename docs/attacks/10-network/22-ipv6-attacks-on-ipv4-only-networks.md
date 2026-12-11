# IPv6 attacks on IPv4-only networks

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [IPv6 RA / SLAAC spoofing](../06-protocol-link-layer/09-ipv6-ra-slaac-spoofing.md), [NTLM relay](../10-network/15-ntlm-relay.md), [LLMNR / NBT-NS / mDNS poisoning](../18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md)
> **Standards:** MITRE ATT&CK T1557

## 1. Summary

Many organizations consider themselves "IPv4-only", yet modern operating systems enable IPv6 by default and prefer it over IPv4. On a network where no one manages IPv6, a rogue host can answer DHCPv6 requests or send router advertisements and become the clients' IPv6 DNS server or gateway, silently redirecting name resolution and traffic. Combined with WPAD and NTLM relay, this is a well-known path to domain compromise. The control that matters most is IPv6 first-hop security on switches (RA Guard and DHCPv6 Guard), backed by host firewall rules that drop unsolicited DHCPv6 and RA traffic, and relay protections such as LDAP and SMB signing.

## 2. How the attack works

Windows, macOS and Linux bring up IPv6 link-local addresses automatically and periodically send DHCPv6 solicitations or listen for router advertisements, even when the network has no IPv6 routers. Because IPv6 is generally preferred over IPv4 for name resolution and connections, whoever answers first controls part of the client's networking. Security tooling and monitoring built only for IPv4 often do not see any of it.

In depth:
- **Rogue DHCPv6 server.** A host on the same segment replies to DHCPv6 solicits and hands out an IPv6 address plus itself as the DNS server. Clients now send DNS queries to the attacker over IPv6 while IPv4 continues to work, so nothing appears broken.
- **Rogue router advertisements.** Sending RAs makes the attacker the default IPv6 gateway or advertises a DNS server (RDNSS), steering IPv6-capable traffic through it.
- **Name-resolution hijack and relay.** With control of DNS, the attacker answers WPAD or other lookups with its own address, prompting clients to authenticate. Captured NTLM authentication can be relayed to LDAP, SMB or HTTP services that do not enforce signing or channel binding.
- **Monitoring blind spots.** IPv4-only ACLs, IDS signatures and firewall rules do not apply to IPv6, and tunneling mechanisms (Teredo, 6to4, ISATAP) can bypass perimeter controls.

Why it matters: the attack requires only a foothold on a client VLAN, produces no visible outage, and is a staple of internal penetration tests because it converts network access into credential relay against Active Directory.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Rogue host on client VLAN"] --> B["Answers DHCPv6 or sends RA"]
    B --> C["Clients use rogue IPv6 DNS or gateway"]
    C --> D["DNS and WPAD answers point to rogue host"]
    D --> E["Clients send NTLM authentication"]
    E --> F["Relay to LDAP, SMB or HTTP"]
    G1["DHCPv6 Guard and RA Guard on switches"] -.blocks.-> B
    G2["Host firewall drops DHCPv6-In and RA-In"] -.blocks.-> C
    G3["WPAD disabled"] -.blocks.-> D
    G4["LDAP signing and channel binding"] -.blocks.-> F
    G5["SMB signing required"] -.blocks.-> F
    B --> D1["Unauthorized DHCPv6 or RA source alert"]
    F --> D2["Anomalous LDAP changes alert"]
```

## 4. Threat model

- **Preconditions:** attacker on the same layer-2 segment as clients; IPv6 enabled on clients (default); no RA Guard or DHCPv6 Guard; WPAD or similar auto-discovery active; services accepting NTLM without signing or channel binding.
- **Assets at risk / impact:** user and machine credentials, Active Directory objects (via LDAP relay, for example creating computer accounts or modifying delegation), confidentiality of traffic, and integrity of name resolution.
- **Affected environments:** Windows domain networks above all; any enterprise LAN or Wi-Fi where IPv6 is "unmanaged"; VDI and server VLANs that share broadcast domains with untrusted hosts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | DHCPv6 Guard and RA Guard on access ports | Prevent | P1 |
| Host | Windows Firewall blocks inbound DHCPv6 and RA where IPv6 is unused | Prevent | P1 |
| Host | Prefer IPv4 via `DisabledComponents` 0x20, or deploy IPv6 properly | Prevent | P2 |
| Name resolution | Disable WPAD auto-detection; disable LLMNR/NBT-NS | Prevent | P1 |
| Identity | LDAP signing and channel binding on DCs | Prevent | P1 |
| Identity | SMB signing required; restrict NTLM | Prevent | P1 |
| Host | Disable Teredo, 6to4 and ISATAP transition tunnels | Prevent | P2 |
| Monitoring | Network sensors see IPv6; alert on unauthorized DHCPv6/RA | Detect | P1 |
| Monitoring | Alert on unexpected machine-account creation or delegation changes | Detect | P2 |
| Response | Port isolation and AD object review playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Decide the target state explicitly: either IPv6 is deployed and managed, or it is unused and must be guarded. "Unmanaged" is the dangerous state.
- Check switch platforms and firmware for IPv6 first-hop security support (RA Guard, DHCPv6 Guard, ND inspection).
- Verify on sample clients whether IPv6 is enabled and which DNS servers are configured (`Get-DnsClientServerAddress -AddressFamily IPv6`).
- Audit WPAD settings, LLMNR/NBT-NS, LDAP signing and channel binding, and SMB signing on DCs and servers.
- Confirm IDS sensors and firewalls parse and log IPv6 traffic.

### Phase 2 — Implement

1. **Switch first-hop security** (Cisco IOS XE syntax; other vendors offer equivalent features). Attach to all host-facing ports; trust only uplinks or real routers.

```text
ipv6 nd raguard policy HOSTS
 device-role host
!
ipv6 dhcp guard policy HOSTS-DHCP
 device-role client
!
interface range GigabitEthernet1/0/1 - 48
 ipv6 nd raguard attach-policy HOSTS
 ipv6 dhcp guard attach-policy HOSTS-DHCP
```

2. **Host firewall (where IPv6 is not used).** In the domain GPO, block the predefined inbound rules "Core Networking - Dynamic Host Configuration Protocol for IPv6 (DHCPV6-In)" and "Core Networking - Router Advertisement (ICMPv6-In)", and outbound DHCPv6. Block rules win over allow rules in Windows Firewall.

```powershell
New-NetFirewallRule -DisplayName "Block DHCPv6 In" -Direction Inbound `
  -Protocol UDP -LocalPort 546 -Action Block -Profile Domain,Private
New-NetFirewallRule -DisplayName "Block RA In" -Direction Inbound `
  -Protocol ICMPv6 -IcmpType 134 -Action Block -Profile Domain,Private
New-NetFirewallRule -DisplayName "Block DHCPv6 Out" -Direction Outbound `
  -Protocol UDP -RemotePort 547 -Action Block -Profile Domain,Private
```

3. **Prefer IPv4 rather than disabling IPv6.** Microsoft does not recommend fully disabling IPv6; set `DisabledComponents` to `0x20` to prefer IPv4, combined with the firewall rules above. Values take effect after reboot.

```text
HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters
  DisabledComponents  REG_DWORD  0x20
```

4. **Disable WPAD auto-detection.** Configure proxies explicitly by GPO, disable "Automatically detect settings", add a `wpad` entry to the DNS global query block list (default on Windows DNS), and disable the WinHTTP Web Proxy Auto-Discovery service where no proxy auto-config is needed.
5. **Disable LLMNR and NBT-NS** via GPO ("Turn off multicast name resolution") and DHCP/NIC settings.
6. **Harden relay targets.** Require LDAP signing and set LDAP channel binding to "Always" on domain controllers; require SMB signing on servers and clients; restrict NTLM where possible.
7. **Reduce machine-account abuse.** Set `ms-DS-MachineAccountQuota` to 0 so relayed sessions cannot create computer accounts.
8. **Disable transition tunnels.** Disable Teredo, 6to4 and ISATAP via GPO (Computer Configuration > Administrative Templates > Network > TCPIP Settings > IPv6 Transition Technologies).
9. **If IPv6 is deployed:** run managed RAs from real routers with RA Guard trusting only router ports, use authorized DHCPv6 servers, and extend ACLs and IDS policy to IPv6.

### Phase 3 — Roll out

- **Pilot:** enable RA Guard and DHCPv6 Guard on one access switch stack and apply the GPO to a pilot OU; confirm no impact on VPN clients, DirectAccess, Hyper-V or clustering.
- **Broad:** expand by site; roll out LDAP signing after reviewing DC event 2889 for unsigned binders.
- **Enforce:** configuration compliance for switch policies; GPO enforcement; LDAP channel binding "Always".
- **Compatibility risks:** some Microsoft features (DirectAccess, certain cluster and Exchange functions) depend on IPv6; legacy apps may break under LDAP signing. **Rollback:** detach the switch policy per port, unlink the GPO, revert LDAP settings to "When supported".

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| IPv6 target-state decision | Network architecture | S |
| RA Guard / DHCPv6 Guard rollout | Network engineering | M |
| Firewall and registry GPO | Endpoint / Windows team | S |
| WPAD, LLMNR, NBT-NS hardening | Endpoint / Windows team | S |
| LDAP and SMB signing enforcement | AD / identity team | M |
| IPv6-aware detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Switch:** `show ipv6 nd raguard policy` and `show ipv6 dhcp guard policy` list the policies attached to all access ports.
- **Clients:** confirm firewall rules and registry values, and that no unexpected IPv6 DNS servers are configured.

```powershell
Get-NetFirewallRule -DisplayName "Block DHCPv6 In","Block RA In" |
  Select-Object DisplayName, Enabled, Action
Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name DisabledComponents
Get-DnsClientServerAddress -AddressFamily IPv6 |
  Where-Object ServerAddresses | Select-Object InterfaceAlias, ServerAddresses
```

- **Lab test:** in an isolated lab, a test DHCPv6 server on an access port is dropped by DHCPv6 Guard and clients keep IPv4 DNS only.
- **Authorized assessment:** include IPv6 name-resolution and relay checks in the scope of the internal penetration test and confirm they fail.
- **DCs:** verify LDAP signing and channel binding settings and that event 2889 shows no remaining unsigned binds.

## 8. Detection and monitoring

**Log sources:** switch first-hop security logs, network IDS (Suricata/Zeek) on client VLANs, DHCP/DNS logs, Windows Security and Directory Service logs, EDR network telemetry.

**Key signals:**
- DHCPv6 replies (UDP source port 547) or ICMPv6 type 134 router advertisements from hosts that are not authorized servers or routers.
- RA Guard / DHCPv6 Guard drop messages on access ports.
- Clients querying a DNS server on a link-local or unexpected IPv6 address; spikes in WPAD lookups.
- New computer accounts (event 4741) or `msDS-AllowedToActOnBehalfOfOtherIdentity` changes (event 5136) created via LDAP from workstation IPs.

```text
# Suricata-style rules; $DHCPV6_SERVERS and $IPV6_ROUTERS are placeholder variables
alert udp ![$DHCPV6_SERVERS] 547 -> any 546 (msg:"Unauthorized DHCPv6 server reply"; sid:9000101; rev:1;)
alert icmpv6 ![$IPV6_ROUTERS] any -> any any (msg:"Unauthorized IPv6 router advertisement"; itype:134; sid:9000102; rev:1;)
```

Validate rule syntax against the deployed Suricata version before enabling.

**Expected false positives:** lab equipment, virtualization hosts, consumer routers plugged into office ports, and legitimate IPv6 pilots not yet registered.

## 9. Incident response playbook

1. **Triage:** identify the switch port and MAC of the rogue DHCPv6/RA source; list clients that received its IPv6 configuration.
2. **Contain:** shut the port or move it to a quarantine VLAN; force affected clients to renew (`ipconfig /release6`, `ipconfig /renew6`) or reboot.
3. **Scope:** review DC logs for LDAP changes and new computer accounts from relayed sessions; review authentication logs for accounts whose NTLM traffic may have been relayed.
4. **Eradicate:** delete attacker-created computer accounts, revert delegation or ACL changes, and reset passwords for affected privileged accounts.
5. **Recover:** confirm switch guards are active on the segment and GPO settings are applied to all affected hosts.
6. **Lessons learned:** close remaining gaps (unsigned LDAP, WPAD, missing guards) and add IPv6 coverage to monitoring.

## 10. Implementation checklist

- [ ] IPv6 target state decided: managed deployment or guarded non-use
- [ ] RA Guard and DHCPv6 Guard attached to all access ports
- [ ] Windows Firewall blocks DHCPv6-In and RA-In where IPv6 is unused
- [ ] `DisabledComponents` set to prefer IPv4 where appropriate
- [ ] WPAD auto-detection disabled; LLMNR and NBT-NS off
- [ ] LDAP signing and channel binding enforced on DCs
- [ ] SMB signing required; NTLM restricted
- [ ] `ms-DS-MachineAccountQuota` set to 0
- [ ] Teredo, 6to4 and ISATAP disabled
- [ ] IDS and firewalls parse and alert on IPv6
- [ ] Alerts on unauthorized DHCPv6/RA and suspicious LDAP object changes
- [ ] Playbook covers port quarantine and AD object review

## 11. References

- IETF RFC 6105 — IPv6 Router Advertisement Guard
- IETF RFC 7610 — DHCPv6-Shield: Protecting against Rogue DHCPv6 Servers
- Microsoft Learn — Guidance for configuring IPv6 in Windows for advanced users (`DisabledComponents`)
- Microsoft guidance on LDAP signing and LDAP channel binding (ADV190023)
- Cisco IPv6 First Hop Security configuration guide
- NIST SP 800-119 — Guidelines for the Secure Deployment of IPv6
- NSA / CISA guidance on IPv6 security considerations
- MITRE ATT&CK T1557 Adversary-in-the-Middle
