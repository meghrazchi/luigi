# WPAD and proxy auto-config abuse

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [LLMNR / NBT-NS / mDNS poisoning](../18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md), [NTLM relay](../10-network/15-ntlm-relay.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md), [IPv6 RA / SLAAC spoofing](../06-protocol-link-layer/09-ipv6-ra-slaac-spoofing.md), [SSL stripping](../10-network/11-ssl-stripping.md)
> **Standards:** MITRE ATT&CK T1557, T1557.001 / Microsoft security bulletin MS16-077 (WPAD)

## 1. Summary

Web Proxy Auto-Discovery (WPAD) lets clients find a proxy auto-config (PAC) file automatically through DHCP or DNS, and the PAC file then decides, for every URL, which proxy the client uses. Whoever controls the discovery answer or the PAC file controls where users' web traffic goes and can trigger automatic proxy authentication. Because discovery is enabled by default on Windows and works through several unauthenticated channels, a single rogue answer can redirect a whole subnet. The control that matters most is removing ambiguity: configure proxies explicitly (fixed proxy or a specific, integrity-protected PAC URL pushed by policy), turn off auto-detection where it is not used, and own or block the `wpad` name in every DNS zone.

## 2. How the attack works

WPAD discovery tries, in order, the methods the client supports:
- **DHCP option 252**, which carries a PAC URL in the DHCP reply.
- **DNS lookup of `wpad.<search domain>`** and then of `wpad` at parent domains ("devolution"), fetching `http://wpad.<domain>/wpad.dat` from the first host that answers.
- **Multicast and broadcast fallback** (LLMNR, NBT-NS, mDNS) for the bare name `wpad` when DNS fails. That fallback is covered in [LLMNR / NBT-NS / mDNS poisoning](../18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md); this page covers the WPAD and PAC mechanism itself and the DHCP and DNS channels.

The PAC file is JavaScript implementing `FindProxyForURL(url, host)`. The client runs it for each request (Windows runs it in the WinHTTP Web Proxy Auto-Discovery service, WinHttpAutoProxySvc), so the PAC author decides which destinations go through which proxy.

In depth:
- **Rogue DHCP.** A rogue DHCP server, or a compromised legitimate one, hands out an option 252 URL pointing at an attacker-hosted PAC file (see [DHCP spoofing](../10-network/05-dhcp-spoofing.md)). IPv6 DHCP or router advertisement abuse can achieve the same by making the attacker the DNS server.
- **DNS registration and devolution.** If any DNS zone in the client's search path lacks a `wpad` record, anyone who can register that name (dynamic DNS updates in AD-integrated zones, or a parent domain the organization does not own) becomes the proxy. Historic devolution flaws walked up to public registrable domains.
- **Name collisions.** Internal suffixes such as `.corp` or `.home`, or laptops roaming outside the network, leak `wpad.<suffix>` queries to public DNS; if that name is registrable, an outside party can answer.
- **PAC tampering.** A legitimate PAC file served over plain HTTP, or from a web server with weak change control, can be modified to send selected destinations through an attacker proxy.
- **Credential exposure.** Clients that discover a proxy may send NTLM or Kerberos proxy authentication automatically, which feeds NTLM relay or offline cracking.
- **Traffic interception.** For HTTP the attacker sees and alters content; for HTTPS they see the destination host and can attempt downgrade or certificate tricks. Research has also shown that PAC scripts could historically observe full HTTPS URLs before browsers began passing only the scheme and host.
- **PAC engine bugs.** Because PAC is executed JavaScript, vulnerabilities in the PAC interpreter have allowed code execution in the privileged service that evaluates it.

Microsoft's MS16-077 changed WPAD behavior (including NetBIOS fallback and proxy discovery handling), but the core design, where the network tells the client its proxy, remains.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Client starts WPAD discovery"] --> B["Rogue DHCP option 252 or wpad DNS answer"]
    A --> B2["Multicast fallback answer for wpad"]
    B --> C["Client fetches attacker PAC file"]
    B2 --> C
    C --> D["Traffic routed through attacker proxy"]
    D --> E["Automatic proxy authentication sent"]
    D --> F["HTTP content altered or destinations observed"]
    E --> G["NTLM relay or offline cracking"]
    P1["Explicit proxy or fixed PAC URL by policy and auto-detect off"] -.blocks.-> A
    P2["DHCP snooping and authorized DHCP servers"] -.blocks.-> B
    P3["Owned or blocked wpad name in every zone"] -.blocks.-> B
    P4["LLMNR NBT-NS mDNS disabled"] -.blocks.-> B2
    P5["PAC served over HTTPS with change control"] -.blocks.-> C
    P6["Kerberos-only proxy auth and EPA"] -.blocks.-> G
    D1["Detect: wpad queries and unexpected PAC hosts"] -.detects.-> B
    D2["Detect: proxy auth to non-approved proxies"] -.detects.-> E
```

## 4. Threat model

- **Preconditions:** clients have automatic proxy detection enabled (Windows default for "Automatically detect settings" and WinHTTP auto-proxy); an attacker can answer one of the discovery channels (same segment, rogue DHCP, writable DNS zone, or a public domain on a leaked suffix) or modify the PAC file.
- **Assets at risk / impact:** confidentiality and integrity of web traffic, user NTLM credentials via proxy authentication, session cookies on HTTP sites, and destination metadata for HTTPS. A tampered enterprise PAC file affects every client at once.
- **Affected environments:** Windows clients and servers (WinHTTP, WinINet, Edge, Chrome using system settings), Firefox with "auto-detect", macOS with "Auto Proxy Discovery", Linux desktops using desktop proxy settings, roaming laptops on hotel and home networks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Explicit proxy or specific PAC URL pushed by GPO/MDM; auto-detect off | Prevent | P1 |
| DNS | `wpad` and `isatap` on the Windows DNS global query block list, or an owned record | Prevent | P1 |
| DNS | Restrict dynamic DNS updates to secure updates only | Prevent | P1 |
| Network | DHCP snooping; authorized DHCP servers only; audit option 252 | Prevent | P1 |
| Endpoint | Disable LLMNR, NBT-NS and mDNS (see linked page) | Prevent | P1 |
| PAC hosting | PAC served over HTTPS from a hardened host with change control and integrity monitoring | Prevent | P2 |
| Naming | Use a registered public domain (or subdomain) for internal names, not invented suffixes | Prevent | P2 |
| Auth | Kerberos-only proxy authentication; restrict NTLM | Prevent | P2 |
| Egress | Direct internet egress blocked so only approved proxies can carry web traffic | Prevent | P2 |
| Monitoring | Alerts on `wpad` lookups, new PAC hosts and proxy auth to unknown hosts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Determine how each client population gets proxy settings today: fixed proxy, PAC URL, WPAD auto-detect, or none.
- Query DHCP servers for option 252 on every scope; list any scope that sets it and the URL it points to.
- Check DNS: does each internal zone contain a `wpad` record, and is the global query block list enabled on all Windows DNS servers?
- Review DNS query logs for `wpad.*` queries, especially those that leak to public resolvers or use suffixes the organization does not own.
- Locate the PAC file host(s), who can modify them, whether they are served over HTTP or HTTPS, and whether changes are tracked.

### Phase 2 — Implement

1. **Block or own `wpad` in DNS.** On Windows DNS servers, confirm the global query block list is enabled and contains `wpad` and `isatap`; if WPAD is actually used, create a static `wpad` record pointing to the controlled PAC host instead.

```powershell
Get-DnsServerGlobalQueryBlockList
Set-DnsServerGlobalQueryBlockList -Enable $true -List @("wpad","isatap")
# Allow only secure dynamic updates on AD-integrated zones
Get-DnsServerZone | Where-Object { $_.IsDsIntegrated } |
  ForEach-Object { Set-DnsServerPrimaryZone -Name $_.ZoneName -DynamicUpdate Secure }
```

2. **Audit and remove stray DHCP option 252.** Keep it only where intentionally used, and point it at an HTTPS PAC URL.

```powershell
Get-DhcpServerv4Scope | ForEach-Object {
  Get-DhcpServerv4OptionValue -ScopeId $_.ScopeId -OptionId 252 -ErrorAction SilentlyContinue
}
Get-DhcpServerv4OptionValue -OptionId 252 -ErrorAction SilentlyContinue   # server-level
```

3. **Configure browsers explicitly.** Push a fixed proxy or a fixed PAC URL and lock it. Chrome and Edge use the `ProxySettings` policy; Firefox uses the `Proxy` policy.

```json
{
  "ProxySettings": {
    "ProxyMode": "pac_script",
    "ProxyPacUrl": "https://pac.example.com/proxy.pac"
  }
}
```

```json
{
  "policies": {
    "Proxy": { "Mode": "autoConfig", "AutoConfigURL": "https://pac.example.com/proxy.pac", "Locked": true }
  }
}
```

4. **Turn off WPAD auto-detection in the OS.** Through GPO (Internet Settings or Group Policy Preferences) clear "Automatically detect settings" and set the PAC URL explicitly. For WinHTTP, Microsoft documented a `DisableWpad` value with the MS16-077 update; validate on your Windows builds before broad use, and do not disable the WinHttpAutoProxySvc service itself, which other components depend on.

```text
Key:   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp
Value: DisableWpad   (REG_DWORD) = 1
```

5. **macOS and Linux.** Disable auto proxy discovery via an MDM proxy payload or `networksetup -setproxyautodiscovery "<service>" off`, and set the PAC URL explicitly with `networksetup -setautoproxyurl`.
6. **Harden the PAC host.** Serve the PAC file over HTTPS from a dedicated, patched web server; restrict write access to the proxy team; store the PAC file in version control and deploy through a pipeline; monitor its hash.
7. **Kill the fallback channels.** Disable LLMNR, NetBIOS over TCP/IP and mDNS as described in [LLMNR / NBT-NS / mDNS poisoning](../18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md); enable DHCP snooping on access switches.
8. **Reduce credential value.** Require Kerberos for proxy authentication where possible, restrict outbound NTLM, and block direct internet egress so rogue proxies outside the approved set cannot be reached easily.
9. **Fix naming.** Plan migration away from non-owned internal suffixes; register or control the domains used in DNS search lists.

### Phase 3 — Roll out

- **Pilot:** apply explicit proxy policy and auto-detect off to IT staff devices; watch for broken SaaS, update agents and VPN clients.
- **Broad:** deploy by OU and device group; remove DHCP option 252 from scopes that no longer need it; block `wpad` in DNS.
- **Enforce:** lock proxy settings so users cannot re-enable auto-detect; alert on any new option 252 or `wpad` record.
- **Compatibility risks:** applications that rely on WinHTTP auto-detection (some agents and installers) lose proxy settings; roaming devices need a PAC that returns `DIRECT` off-network or a cloud proxy. **Rollback:** revert the GPO/MDM profile per group; keep the previous DHCP option values documented for quick restoration.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| DNS block list and secure updates | DNS / AD administrators | S |
| DHCP option 252 audit and snooping | Network engineering | S |
| Browser and OS proxy policies | Endpoint engineering | M |
| PAC hosting, HTTPS and change control | Proxy / web gateway team | M |
| Proxy authentication and egress restrictions | Network security / identity | M |
| Detections for wpad and PAC changes | SOC / detection engineering | S |

## 7. Verification and testing

- **DNS:** `Get-DnsServerGlobalQueryBlockList` shows `Enable: True` with `wpad`; `Resolve-DnsName wpad.<domain>` returns no answer or the approved PAC host only.
- **DHCP:** the option 252 audit returns only approved scopes and HTTPS URLs.
- **Clients:** `chrome://policy` and `edge://policy` show `ProxySettings` applied; Firefox `about:policies` shows `Proxy` locked; `netsh winhttp show proxy` and the Internet Options dialog show the expected configuration with auto-detect cleared.
- **Lab test:** in an isolated, authorized lab, place a test DHCP/DNS responder offering a different PAC URL and confirm managed clients ignore it.
- **PAC integrity:** the deployed PAC file hash matches the version-controlled copy; the PAC URL is reachable only over HTTPS with a valid certificate.

## 8. Detection and monitoring

**Log sources:** DNS server query logs and Zeek `dns.log`, Sysmon Event ID 22 (DNS query by process), DHCP server logs and DHCP snooping violations, proxy logs, web server logs on the PAC host, file integrity monitoring on the PAC file.

**Key signals:**
- DNS queries for `wpad.*` from managed endpoints (should disappear after rollout) and any `wpad` answers from unexpected resolvers.
- DHCP offers containing option 252 from servers not on the authorized list.
- HTTP requests for `/wpad.dat` or `.pac` files to hosts other than the approved PAC server.
- Proxy authentication attempts or CONNECT traffic toward proxy addresses not in the approved list.

```kusto
// Sentinel / Defender: endpoints still performing WPAD discovery
DeviceEvents
| where ActionType == "DnsQueryResponse"
| extend q = tostring(parse_json(AdditionalFields).DnsQueryString)
| where q startswith "wpad." or q =~ "wpad"
| summarize hits = count(), devices = dcount(DeviceName) by q, bin(Timestamp, 1d)
| order by hits desc
```

**Expected false positives:** unmanaged or not-yet-migrated devices, guest networks, and legitimate WPAD use in segments that still depend on it. Track these as remediation backlog rather than incidents unless a non-approved PAC host appears.

## 9. Incident response playbook

1. **Triage:** identify which discovery channel was abused (DHCP, DNS record, multicast fallback, tampered PAC), the PAC URL served and the set of affected clients from DNS/DHCP/proxy logs.
2. **Contain:** remove the rogue DNS record or DHCP option, shut the switch port of a rogue responder, restore the PAC file from version control, and block the rogue proxy address at the firewall.
3. **Scope:** list users whose traffic passed through the rogue proxy and whether NTLM proxy authentication was sent; check for relay activity against servers (logon events with unusual source hosts).
4. **Eradicate:** reset passwords of exposed accounts, invalidate web sessions for affected users, and investigate the host that served the rogue PAC.
5. **Recover:** push explicit proxy policy to affected clients and verify they use the approved proxy.
6. **Lessons learned:** close the channel that allowed discovery (block list, secure updates, DHCP snooping, auto-detect off) and add detection for it.

## 10. Implementation checklist

- [ ] Windows DNS global query block list enabled with `wpad` and `isatap` on all DNS servers
- [ ] AD-integrated zones accept secure dynamic updates only
- [ ] DHCP option 252 audited; only approved HTTPS PAC URLs remain
- [ ] DHCP snooping enabled on access switches
- [ ] Browser proxy policy (`ProxySettings`, Firefox `Proxy`) deployed and locked
- [ ] OS auto-detect disabled by GPO/MDM; WinHTTP behavior validated
- [ ] LLMNR, NBT-NS and mDNS disabled
- [ ] PAC file in version control, served over HTTPS, hash monitored
- [ ] Proxy authentication uses Kerberos; outbound NTLM restricted
- [ ] Direct internet egress blocked except via approved proxies
- [ ] Alerts for `wpad` queries, rogue option 252 and non-approved PAC hosts

## 11. References

- Microsoft Security Bulletin MS16-077, Security Update for WPAD
- Microsoft documentation: DNS Server Global Query Block List; Set-DnsServerGlobalQueryBlockList; WinHTTP AutoProxy support
- Chrome Enterprise policy list (ProxySettings, ProxyMode, ProxyPacUrl); Mozilla Firefox enterprise policies (Proxy)
- ICANN Name Collision Occurrence Management Framework
- CIS Microsoft Windows Benchmarks — network and name resolution settings
- NIST SP 800-46 Rev. 2, Guide to Enterprise Telework, Remote Access, and BYOD Security (roaming client considerations)
- MITRE ATT&CK T1557 Adversary-in-the-Middle; T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay
