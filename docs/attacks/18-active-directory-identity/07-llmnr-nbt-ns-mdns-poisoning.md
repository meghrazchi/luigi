# LLMNR / NBT-NS / mDNS poisoning

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [NTLM relay](../10-network/15-ntlm-relay.md), [SMB relay](../10-network/14-smb-relay.md), [IPv6 RA / SLAAC spoofing](../06-protocol-link-layer/09-ipv6-ra-slaac-spoofing.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Weak password policy](../09-authentication-session/19-weak-password-policy.md)
> **Standards:** MITRE ATT&CK T1557.001 (Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay)

## 1. Summary

When DNS cannot resolve a name, Windows and other systems fall back to broadcast or multicast name resolution (LLMNR, NetBIOS Name Service and mDNS) and accept an answer from any host on the local segment. An attacker on that segment answers first, points the victim at itself, and collects NTLM authentication attempts that can be cracked offline or relayed to other servers. It is one of the most common first steps of internal AD compromise because it needs no credentials. The control that matters most is turning off LLMNR, NetBIOS over TCP/IP and mDNS on managed hosts, backed by SMB/LDAP signing and NTLM restrictions so captured authentication is useless.

## 2. How the attack works

Name resolution on Windows tries the hosts file and DNS first. If DNS returns nothing (a typo, a stale mapped drive, a missing WPAD record, a decommissioned server), the client falls back to:
- **LLMNR** (Link-Local Multicast Name Resolution), multicast on UDP 5355.
- **NBT-NS** (NetBIOS Name Service), broadcast on UDP 137.
- **mDNS** (multicast DNS), multicast on UDP 5353, enabled in modern Windows and standard on macOS and Linux (Avahi).

None of these protocols authenticate the responder. Any host on the broadcast domain can reply "that name is me". The victim then connects to the responder, and if the service asks for authentication (SMB, HTTP with NTLM, WPAD proxy auth), Windows performs automatic NTLM authentication with the logged-on user's credentials.

In depth:
- **Hash capture.** The attacker records the NetNTLMv1/v2 challenge-response and cracks weak passwords offline. NetNTLMv1 is far weaker than v2.
- **Relay.** Instead of cracking, the attacker forwards the authentication in real time to another server that does not require signing or channel binding (see NTLM relay and SMB relay).
- **WPAD abuse.** Browsers and the WinHTTP stack look up `wpad` to discover proxy settings; a poisoned answer can make the attacker the proxy and trigger repeated authentication.
- **Coverage.** Every host that falls back to multicast is a potential victim, and misspelled share paths or stale scripts generate a steady flow of lookups.

It remains common in internal assessments because the protocols are on by default and only need a foothold on the same VLAN or Wi-Fi segment.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Client fails DNS lookup"] --> B["Fallback to LLMNR, NBT-NS or mDNS"]
    B --> C["Rogue host answers the query first"]
    C --> D["Client connects and sends NTLM auth"]
    D --> E["Hash cracked offline"]
    D --> F["Auth relayed to another server"]
    G1["GPO: Turn off multicast name resolution"] -.blocks.-> B
    G2["Disable NetBIOS over TCP/IP and mDNS"] -.blocks.-> B
    G3["DNS hygiene and WPAD record control"] -.blocks.-> A
    G4["Strong passwords and NTLMv2 only"] -.blocks.-> E
    G5["SMB and LDAP signing, EPA, NTLM restrictions"] -.blocks.-> F
    C --> M1["Honey-name lookup answered alert"]
    D --> M2["NTLM auth to unknown host alert"]
```

## 4. Threat model

- **Preconditions:** attacker has a device or compromised host on the same broadcast or multicast segment; clients have LLMNR, NBT-NS or mDNS enabled; a name lookup fails in DNS; the client will authenticate automatically with NTLM.
- **Assets at risk / impact:** user and service account credentials (offline cracking), and any server reachable by relay (file servers, LDAP on DCs, AD CS web enrollment) — often leading to domain compromise.
- **Affected environments:** Windows clients and servers (all supported versions have LLMNR and NBT-NS on by default), macOS and Linux with mDNS, flat office networks, Wi-Fi and VPN pools that share a segment, lab and OT networks with legacy NetBIOS dependencies.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Host | GPO "Turn off multicast name resolution" (LLMNR) | Prevent | P1 |
| Host | Disable NetBIOS over TCP/IP (DHCP option or NIC setting) | Prevent | P1 |
| Host | Disable mDNS on Windows where not needed | Prevent | P2 |
| DNS | Fix failing lookups; keep `wpad` in the DNS global query block list or own the record | Prevent | P2 |
| Host | Disable WPAD auto-detection where a proxy is configured explicitly | Prevent | P2 |
| Protocol | Require SMB signing, LDAP signing and channel binding, EPA on HTTP services | Prevent | P1 |
| Identity | NTLMv2 only (`LmCompatibilityLevel` 5), reduce NTLM, strong password policy | Prevent | P1 |
| Network | Host firewall blocks inbound UDP 5355/137/5353 on workstations; client isolation on Wi-Fi | Prevent | P2 |
| Monitoring | Honey-name queries, IDS on multicast responses, NTLM auth to unknown hosts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Capture a short sample of broadcast traffic on representative VLANs (authorized, in scope) to see which hosts send LLMNR/NBT-NS/mDNS queries and which names fail in DNS.
- Inventory dependencies on NetBIOS: legacy apps, old NAS devices, printers, OT systems, and any WINS servers.
- Audit current settings on a sample of hosts (script in Phase 2) and the DHCP scope options in use.
- Check `LmCompatibilityLevel`, SMB signing and LDAP signing status on servers and DCs.

### Phase 2 — Implement

1. **Disable LLMNR** via GPO: Computer Configuration > Administrative Templates > Network > DNS Client > "Turn off multicast name resolution" = Enabled. This writes the registry value below.

```powershell
# Equivalent registry value set by the GPO
$p = 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient'
New-Item -Path $p -Force | Out-Null
New-ItemProperty -Path $p -Name 'EnableMulticast' -PropertyType DWord -Value 0 -Force
```

2. **Disable NetBIOS over TCP/IP.** For DHCP clients, set the Microsoft vendor-class option "Microsoft Disable Netbios Option" (vendor option 001) to `0x2` on the scope. For static hosts, set the NIC's WINS tab to "Disable NetBIOS over TCP/IP", or set `NetbiosOptions` = 2 per interface.

```powershell
# Per-interface NetBIOS setting: 0 = use DHCP, 1 = enabled, 2 = disabled
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
Get-ChildItem $base | ForEach-Object {
    Set-ItemProperty -Path $_.PSPath -Name 'NetbiosOptions' -Value 2
}
```

3. **Disable mDNS on Windows** where it is not required. A commonly used registry value is `EnableMDNS` = 0 (DWORD) under `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`; validate against current Microsoft guidance for your build, and alternatively block UDP 5353 with Windows Defender Firewall. On Linux, disable `avahi-daemon` on servers that do not need service discovery.
4. **Control WPAD.** Keep `wpad` in the DNS server global query block list (default on Windows DNS), configure proxies explicitly or via a PAC URL, and disable "Automatically detect settings" where not used.
5. **Make captured auth useless.** Require SMB signing on servers and clients, enforce LDAP signing and LDAP channel binding on DCs, enable Extended Protection for Authentication on IIS/AD CS endpoints, and set NTLMv2 only.

```powershell
# NTLMv2 only, refuse LM and NTLMv1
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
  -Name 'LmCompatibilityLevel' -Value 5 -Type DWord
# Require SMB signing (server side)
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
```

6. **Clean up DNS failures.** Fix stale drive mappings, login scripts and shortcuts that reference non-existent names; add DNS records or remove references.
7. **Network hygiene.** Enable client isolation on Wi-Fi, segment user VLANs, and use 802.1X so rogue devices cannot join user segments.

### Phase 3 — Roll out

- **Pilot:** apply LLMNR and NetBIOS settings to IT workstations and one office VLAN; watch for broken printer discovery or legacy share access by short name.
- **Broad:** extend to all domain workstations, then member servers; update DHCP scopes.
- **Enforce:** include the settings in the security baseline; alert on drift; block the ports on host firewalls.
- **Compatibility risks:** legacy apps that rely on NetBIOS names, workgroup devices, some printer and media discovery (mDNS/Bonjour). **Rollback:** unlink the GPO or set the DHCP option back to 0x0; keep exceptions scoped to specific OUs.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| LLMNR / mDNS GPOs | AD / endpoint engineering | S |
| NetBIOS disable via DHCP and NIC settings | Network / DHCP team | S |
| DNS cleanup and WPAD control | DNS administrators | M |
| SMB/LDAP signing, EPA and NTLMv2 enforcement | AD / server team | M |
| Honey-name and IDS detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Config check** on hosts (or through a compliance tool):

```powershell
Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient' |
  Select-Object EnableMulticast                     # expect 0
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' |
  Select-Object Description, TcpipNetbiosOptions    # expect 2
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature
```

- **Traffic check:** a short authorized capture on a hardened VLAN shows no outbound UDP 5355 or 137 queries from managed hosts after a deliberate failed lookup.
- **Authorized assessment:** in scope and with approval, a penetration tester runs a poisoning test on the pilot VLAN and confirms no hosts respond to the bait, and that relay attempts fail due to signing.

## 8. Detection and monitoring

**Log sources:** network IDS (Zeek, Suricata) on user VLANs, EDR network telemetry, DC and server logs for NTLM authentication (4624 with Authentication Package NTLM, NTLM operational logs), DNS server logs for failed lookups.

**Key signals:**
- A host answering LLMNR/NBT-NS/mDNS queries for many different names (network IDS), or a managed host where a non-system process binds UDP 5355/137/5353 (EDR, query below).
- Responses to "honey" lookups: a scheduled job on a sensor host queries a name that does not exist; any answer indicates a poisoner.
- Inbound NTLM authentication attempts to workstations, or SMB/HTTP connections from many clients to a single non-server host.

```kql
// DeviceNetworkEvents is the Microsoft Defender for Endpoint table
DeviceNetworkEvents
| where Timestamp > ago(1d)
// Managed hosts where an unexpected process listens on name-resolution ports
| where ActionType == "ListeningConnectionCreated"
| where LocalPort in (5355, 137, 5353)
| where InitiatingProcessFileName !in~ ("svchost.exe", "system", "mdnsresponder.exe")
| summarize Ports = make_set(LocalPort), Procs = make_set(InitiatingProcessFileName)
    by DeviceName, LocalIP
```

**Expected false positives:** browsers and media apps that bind mDNS (add them to the exclusion list after review), printers, Chromecast/AirPlay and other mDNS service advertisers; legacy NetBIOS master browsers; authorized assessment tools.

## 9. Incident response playbook

1. **Triage:** identify the responding host (IP, MAC, switch port or Wi-Fi AP) and the names it answered; list clients that connected to it.
2. **Contain:** shut the switch port or deauthorize the device on the WLAN/NAC; isolate the host with EDR if it is managed.
3. **Scope:** collect the accounts that authenticated to the rogue host; check for relayed logons from its IP to servers and DCs (4624 type 3 NTLM).
4. **Eradicate:** reset passwords for every exposed account, prioritizing privileged and service accounts; remove any persistence created via relayed sessions.
5. **Recover:** apply the LLMNR/NetBIOS/mDNS settings to the affected segment if missing; fix the failing DNS names that drove the traffic.
6. **Lessons learned:** close segments without NAC, expand signing and NTLM restrictions, and add the segment to honey-name coverage.

## 10. Implementation checklist

- [ ] "Turn off multicast name resolution" GPO applied (`EnableMulticast` = 0)
- [ ] NetBIOS over TCP/IP disabled via DHCP option 0x2 or NIC setting
- [ ] mDNS disabled or blocked on Windows endpoints that do not need it
- [ ] `wpad` blocked in DNS or explicitly owned; auto-detect off where not used
- [ ] Failing DNS lookups from scripts and drive maps cleaned up
- [ ] SMB signing required on servers and clients
- [ ] LDAP signing and channel binding enforced on DCs
- [ ] `LmCompatibilityLevel` = 5 domain-wide
- [ ] Host firewall blocks inbound UDP 5355/137/5353 on workstations
- [ ] Honey-name lookup detection deployed per VLAN
- [ ] IR runbook covers rogue responder isolation and credential resets

## 11. References

- MITRE ATT&CK T1557.001 — LLMNR/NBT-NS Poisoning and SMB Relay
- Microsoft: DNS Client Group Policy — Turn off multicast name resolution
- Microsoft: NetBIOS over TCP/IP configuration and DHCP Microsoft vendor options
- Microsoft: Network security — LAN Manager authentication level
- Microsoft: Overview of Server Message Block signing
- Microsoft: LDAP channel binding and LDAP signing requirements (ADV190023)
- CIS Microsoft Windows 10/11 Enterprise Benchmark — DNS Client and network sections
- RFC 4795 (LLMNR), RFC 1001/1002 (NetBIOS), RFC 6762 (mDNS)
