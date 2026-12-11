# VPN split tunneling and remote access risks

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [SD-WAN and SASE misconfiguration](../10-network/42-sd-wan-and-sase-misconfiguration.md), [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md), [Network pivoting and port forwarding through compromised hosts](../10-network/30-network-pivoting-and-port-forwarding-through-compromised-hos.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [IPsec and IKE misconfiguration](../10-network/41-ipsec-and-ike-misconfiguration.md)
> **Standards:** MITRE ATT&CK T1133, T1078, T1090 / CVE-2024-3661 (TunnelVision)

## 1. Summary

Remote-access VPN clients decide, per destination, whether traffic goes through the corporate tunnel or straight to the local network and internet. Split tunneling, local LAN access and weak session policy turn each remote laptop into a bridge between untrusted home or hotel networks and the corporate network, and let internet traffic bypass corporate inspection while the device is connected. Research such as TunnelVision and TunnelCrack showed that even "full tunnel" configurations can leak traffic when the local network manipulates routes. The control that matters most is a deliberate tunnel policy enforced by the client and the OS: always-on, full-tunnel (or a narrowly defined split for approved SaaS), local LAN access disabled, a host firewall that blocks traffic outside the tunnel, and device posture plus phishing-resistant MFA before any session. Appliance vulnerabilities themselves are covered in [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md).

## 2. How the attack works

Tunnel models:
- **Full tunnel** sends all traffic through the VPN; corporate egress controls apply everywhere.
- **Split tunnel (include)** sends only listed corporate prefixes through the VPN; everything else goes directly to the internet.
- **Split exclude / inverse split** sends everything through the VPN except listed destinations (often high-volume SaaS such as conferencing).
- **Local LAN access** lets the device talk to the local subnet (printers, home devices) while connected.

Risks:
- **Bypass of corporate controls.** With split tunneling, web browsing and downloads skip the secure web gateway, DNS filtering and DLP, while the device simultaneously holds an active session into the corporate network.
- **Device as a bridge.** Malware on the laptop, or an attacker on the same home or hotel network reaching it through local LAN access, can pivot into corporate subnets through the established tunnel.
- **Route-manipulation leaks.** TunnelVision (CVE-2024-3661) uses DHCP option 121 (classless static routes) from a hostile local network to install routes more specific than the VPN's, pulling selected traffic outside the tunnel on many operating systems. TunnelCrack (2023) showed "LocalNet" and "ServerIP" leaks where clients exempt the local subnet or the VPN server address from the tunnel and an attacker abuses that exemption.
- **DNS leaks.** Clients that keep the local resolver, or split DNS without forcing corporate names through the tunnel, leak internal names and accept answers from the local network.
- **Weak session controls.** Password-only login, long-lived sessions, no re-authentication, concurrent sessions from different countries, and no device check let stolen credentials or session cookies give full access.
- **Unmanaged devices.** BYOD and contractor devices connect with full network-layer access and no EDR.
- **Broad VPN pools.** Once connected, users often reach far more than they need (see [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md)).

It matters because remote-access sessions are one of the most common initial access routes in ransomware cases, and the remote endpoint sits on networks the organization does not control.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Remote device on untrusted home or hotel network"] --> B["VPN connected with split tunnel or local LAN access"]
    B --> C["Direct internet traffic skips gateway and DNS filtering"]
    B --> D["Local network attacker reaches device or injects routes"]
    C --> E["Malware or phishing payload lands on device"]
    D --> F["Traffic leaks outside tunnel"]
    E --> G["Pivot through tunnel into corporate network"]
    P1["Always-on full tunnel or narrow inverse split"] -.blocks.-> C
    P2["Local LAN access disabled and host firewall kill switch"] -.blocks.-> D
    P3["Client and OS ignore or override hostile routes"] -.blocks.-> F
    P4["Device posture, EDR and phishing-resistant MFA"] -.blocks.-> E
    P5["Least-privilege VPN pools or ZTNA per app"] -.blocks.-> G
    D1["Detect: impossible travel, concurrent sessions, posture failures"] -.detects.-> B
    D2["Detect: VPN-pool hosts scanning or using admin protocols"] -.detects.-> G
```

## 4. Threat model

- **Preconditions:** remote-access VPN with split tunneling or local LAN access enabled, or a client vulnerable to route-injection leaks; weak authentication or no device posture checks; broad post-VPN reachability.
- **Assets at risk / impact:** corporate network reachable from VPN pools, credentials and session tokens of remote users, data downloaded to remote devices, and confidentiality of traffic leaking outside the tunnel on hostile networks.
- **Affected environments:** SSL VPN and IPsec remote access (Cisco Secure Client/AnyConnect, Palo Alto GlobalProtect, FortiClient, Ivanti Secure Access, Check Point, Windows Always On VPN, WireGuard and OpenVPN deployments), on Windows, macOS, Linux, iOS and Android, used from home, hotel, conference and public Wi-Fi.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Tunnel policy | Full tunnel, or inverse split limited to approved SaaS prefixes | Prevent | P1 |
| Client | Always-on VPN with trusted network detection | Prevent | P1 |
| Client | Local LAN access disabled; not user-controllable | Prevent | P1 |
| Endpoint | Host firewall or client kill switch blocks traffic outside the tunnel | Prevent | P1 |
| DNS | All DNS through the tunnel to corporate resolvers | Prevent | P1 |
| Identity | Phishing-resistant MFA plus device certificate | Prevent | P1 |
| Posture | Managed device, EDR running, OS patched before access | Prevent | P2 |
| Access | Per-group least-privilege rules from VPN pools; ZTNA for apps | Prevent | P1 |
| Session | Idle and absolute timeouts, re-authentication, concurrent-session limits | Prevent | P2 |
| Monitoring | VPN auth and session logs in SIEM with anomaly rules | Detect | P1 |
| Response | Session kill and account disable runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every VPN group policy or portal: tunnel mode, split include/exclude lists, local LAN access, DNS mode, idle and session timeouts, concurrent-session limits.
- Review client profiles for user-controllable settings (local LAN access, always-on, trusted network detection).
- Check client versions and vendor advisories for route-injection leak mitigations (TunnelVision, TunnelCrack).
- List authentication realms and whether MFA and device certificates are required; identify unmanaged or BYOD access.
- Map what each VPN pool can reach internally.

### Phase 2 — Implement

1. **Choose the tunnel model.** Default to full tunnel. If bandwidth requires it, use an inverse split that excludes only published prefixes of approved services (for example conferencing media), not entire categories.
2. **Configure the head-end** (Cisco ASA group policy example):

```text
group-policy GP-EMPLOYEES attributes
 split-tunnel-policy tunnelall
 split-tunnel-all-dns enable
 vpn-idle-timeout 30
 vpn-session-timeout 720
 vpn-simultaneous-logins 1
 client-bypass-protocol disable
```

FortiGate SSL VPN portal example:

```text
config vpn ssl web portal
    edit "full-access"
        set tunnel-mode enable
        set split-tunneling disable
        set dns-server1 10.0.0.53
    next
end
```

3. **Disable local LAN access and enforce always-on in the client profile.** In the Cisco Secure Client profile set `LocalLanAccess` to false and not user-controllable, and enable the always-on and trusted network detection policies. For Windows Always On VPN, use a force-tunnel ProfileXML:

```xml
<VPNProfile>
  <AlwaysOn>true</AlwaysOn>
  <TrustedNetworkDetection>corp.example.com</TrustedNetworkDetection>
  <NativeProfile>
    <Servers>vpn.example.com</Servers>
    <NativeProtocolType>IKEv2</NativeProtocolType>
    <RoutingPolicyType>ForceTunnel</RoutingPolicyType>
    <Authentication>
      <MachineMethod>Certificate</MachineMethod>
    </Authentication>
  </NativeProfile>
</VPNProfile>
```

4. **Add a kill switch.** Use the client's lockdown/blocking feature or host-firewall rules so that, when the VPN is up, only the tunnel interface and the VPN server address are allowed; this also defeats route-injection leaks. On Linux clients, network namespaces or policy routing with a firewall drop rule achieve the same.
5. **Force DNS through the tunnel.** Assign corporate resolvers to the tunnel interface and block DNS on other interfaces while connected; avoid split DNS lists that leave unlisted internal names on the local resolver.
6. **Strong authentication and posture.** Integrate with the IdP via SAML/OIDC; require phishing-resistant MFA plus a device certificate issued only to managed devices; use host checks (EDR running, disk encryption, OS version) before granting the full pool.
7. **Least privilege after connect.** Map groups to specific destinations and services from each VPN pool with default deny; move application access to ZTNA where possible.
8. **Session hygiene.** Enforce idle and absolute session timeouts, one concurrent session per user, and re-authentication for privileged groups.

### Phase 3 — Roll out

- **Pilot:** IT and security staff on full tunnel with local LAN access off, kill switch and posture checks; measure bandwidth and user experience.
- **Broad:** migrate groups in waves; publish the inverse-split exclusion list and its owner; remove password-only realms.
- **Enforce:** block non-compliant devices from the full pool (quarantine pool with remediation access only); alert on any group policy reintroducing split tunneling.
- **Compatibility risks:** full tunnel raises head-end bandwidth and latency for media; disabling local LAN access breaks home printing and casting; kill switches can block captive portals at hotels. **Rollback:** keep the previous group policy as a named alternative that can be assigned per user for a limited time; document a captive-portal procedure (for example a browser-only portal mode in the client).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tunnel model decision and exclusion list | Security architecture / network engineering | S |
| Head-end group policy changes | Network engineering | M |
| Client profiles, always-on and kill switch | Endpoint engineering | M |
| MFA, device certificates and posture | Identity team / endpoint engineering | M |
| Least-privilege VPN pool rules / ZTNA | Network security | L |
| VPN session detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Config audit:** exported group policies show `tunnelall` (or approved inverse split only), local LAN access disabled, DNS through tunnel and timeouts set.
- **Client tests:** on a connected test laptop, the route table shows the default route via the tunnel, `nslookup` uses corporate resolvers, and local subnet hosts are unreachable.
- **Leak testing:** in an isolated, authorized lab, a test DHCP server offering option 121 routes and a test local subnet overlapping corporate ranges confirm the kill switch keeps traffic inside the tunnel.
- **Egress parity:** a URL in a blocked category is blocked when browsing from a VPN-connected remote device.
- **Posture and MFA:** an unmanaged device or one without EDR is refused or placed in the quarantine pool; password-only login fails.

## 8. Detection and monitoring

**Log sources:** VPN head-end authentication and session logs (start, end, assigned IP, client version, posture result), IdP sign-in logs, firewall logs for VPN pools, EDR on remote endpoints.

**Key signals:**
- Concurrent sessions for one user from different public IPs or countries; impossible travel between sessions.
- Logins from hosting-provider or anonymizer ASNs, or from unknown client versions or OS types.
- Posture check failures followed by successful connection (policy gap).
- VPN-pool addresses scanning internal ranges or using admin protocols (RDP, SMB admin shares, WinRM) outside their role.
- Group policy changes that enable split tunneling or local LAN access.

```spl
index=vpn sourcetype IN ("cisco:asa","fortigate_event","pan:globalprotect") action=success
| iplocation src_ip
| stats dc(src_ip) AS ips dc(Country) AS countries values(Country) AS country_list
        earliest(_time) AS first latest(_time) AS last BY user
| where countries > 1 OR ips > 3
| convert ctime(first) ctime(last)
```

**Expected false positives:** users switching between home and mobile hotspots, travelers, carrier-grade NAT and mobile IP geolocation errors, and shared service accounts (which should be removed).

## 9. Incident response playbook

1. **Triage:** identify the user, device, source IPs, session times and internal destinations accessed from the assigned VPN address.
2. **Contain:** terminate active sessions at the head-end, disable the account or revoke its device certificate, and block the source IPs.
3. **Scope:** review firewall and server logs for activity from the VPN address during the session; check the remote device through EDR for malware or remote-access tools.
4. **Eradicate:** reset credentials and MFA registrations, reimage the device if compromised, and remove any persistence on internal hosts.
5. **Recover:** restore access with a new device certificate after posture checks pass.
6. **Lessons learned:** close the policy gap (split tunnel, local LAN access, missing posture or MFA), narrow the pool's reach, and tune session anomaly detections.

## 10. Implementation checklist

- [ ] Tunnel model documented; full tunnel or approved inverse split only
- [ ] Head-end group policies set to tunnel-all with DNS through the tunnel
- [ ] Local LAN access disabled and not user-controllable
- [ ] Always-on VPN with trusted network detection deployed
- [ ] Kill switch or host-firewall lockdown active while connected
- [ ] Clients updated with vendor mitigations for route-injection leaks
- [ ] Phishing-resistant MFA plus device certificate required
- [ ] Posture checks gate access; non-compliant devices quarantined
- [ ] Least-privilege rules per VPN group; ZTNA plan for applications
- [ ] Idle, absolute and concurrent-session limits configured
- [ ] VPN session anomaly detections live in the SIEM
- [ ] Alert on group policy changes enabling split tunnel or local LAN access

## 11. References

- NIST SP 800-46 Rev. 2, Guide to Enterprise Telework, Remote Access, and BYOD Security
- NIST SP 800-207, Zero Trust Architecture
- CISA / NSA Cybersecurity Information Sheet: Selecting and Hardening Remote Access VPN Solutions
- Leviathan Security Group research: TunnelVision (CVE-2024-3661); Vanhoef et al., TunnelCrack research (USENIX Security 2023)
- Cisco Secure Client administrator guide (local LAN access, always-on, trusted network detection); Cisco ASA VPN configuration guide (group policy split tunneling)
- Microsoft documentation: Always On VPN ProfileXML options (RoutingPolicyType, TrustedNetworkDetection)
- Fortinet FortiOS administration guide: SSL VPN portals and split tunneling
- MITRE ATT&CK T1133 External Remote Services; T1078 Valid Accounts
