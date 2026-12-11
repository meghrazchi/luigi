# Karma and probe-request attacks

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [Rogue access point](../13-wireless/06-rogue-access-point.md), [SSL stripping](../10-network/11-ssl-stripping.md), [LLMNR / NBT-NS / mDNS poisoning](../18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md), [Insecure network communication and missing pinning](../20-mobile/02-insecure-network-communication-and-missing-pinning.md)
> **Standards:** CWE-300 (Channel Accessible by Non-Endpoint) / CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) / MITRE ATT&CK T1557 (Adversary-in-the-Middle) / CAPEC-615 (Evil Twin Wi-Fi Attack)

## 1. Summary

Wi-Fi clients remember networks they have joined and look for them using probe requests. Karma-style attacks answer those probes with a malicious access point that claims to be whatever network the device asks for, so the device auto-joins an attacker-controlled network without user interaction. Probe requests also leak the list of saved networks, which reveals where a person has been and which corporate SSIDs they use. The control that matters most is ensuring devices never auto-join open or unverified networks: remove open networks from managed profiles, require 802.1X with strict server certificate validation, and keep an always-on VPN.

## 2. How the attack works

A client's preferred network list (PNL) holds the SSIDs it will join automatically. To find them it either listens for beacons (passive scanning) or sends probe requests (active scanning). A directed probe names a specific SSID; a wildcard probe asks any AP to respond.

- **Karma (2004).** The original technique by Dino Dai Zovi and Shane Macaulay: a malicious AP replies to every directed probe with a probe response for the requested SSID. If the saved network is open, the device associates automatically.
- **MANA (2014).** An evolution that collects SSIDs seen in probes from all nearby devices and advertises them back to other clients ("loud" mode), because modern clients stopped sending many directed probes.
- **Known beacons (2018).** The attacker broadcasts beacons for a list of commonly saved open SSIDs (coffee chains, airports, hotels, carrier hotspots), hoping a nearby device has one saved.
- **PNL leakage.** Directed probes reveal saved SSIDs, including corporate and home names, allowing tracking and targeted evil-twin preparation. Hidden SSIDs make this worse, because clients must actively probe for them by name everywhere they go.
- **Device tracking.** Static MAC addresses in probes let passive sensors track a device across locations; MAC randomization reduces but does not eliminate this.

**What Karma cannot do on its own.** It cannot complete a WPA2/WPA3-Personal handshake without the real passphrase, and it cannot pass 802.1X if the client validates the server certificate and name. Its success therefore depends on open networks in the PNL or on badly configured enterprise profiles.

**Why it matters.** Once associated, the attacker controls DHCP, DNS and routing for the victim: captive-portal phishing, credential capture through LLMNR/NBT-NS or WPAD, SSL stripping of non-HSTS sites and attacks on exposed services follow. Laptops leaving the office are the typical victims.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Device sends probes for saved SSIDs"] --> B["Malicious AP answers as any requested SSID"]
    B --> C["Device auto-joins open look-alike network"]
    C --> D["Attacker controls DHCP, DNS and gateway"]
    D --> E["Phishing portal, credential capture or MitM"]
    R["MAC randomization, no hidden SSIDs"] -.blocks.-> A
    P["Managed profiles: no open networks, manual join"] -.blocks.-> C
    X["802.1X with strict server cert validation"] -.blocks.-> C
    V["Always-on VPN and HSTS"] -.blocks.-> E
    L["Disable LLMNR, NBT-NS and WPAD"] -.blocks.-> E
    B --> D1["WIDS: one BSSID advertising many SSIDs"]
    C --> D2["EDR: VPN down on untrusted network"]
```

## 4. Threat model

- **Preconditions:** a client with auto-join enabled for at least one open network in its PNL, or an 802.1X profile without server certificate validation; Wi-Fi radio enabled outside trusted locations; attacker within radio range.
- **Assets at risk / impact:** credentials (portal phishing, NTLM hashes, cleartext protocols), session cookies on non-HSTS sites, exposure of endpoint services, privacy (location history from PNL and MAC tracking).
- **Affected environments:** laptops and phones of travelling staff, kiosks and IoT with open-network profiles, BYOD; any OS, though older OS versions with directed probing and static MACs leak most.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Remove open-network profiles from managed devices; no auto-join for public networks | Prevent | P1 |
| Endpoint | 802.1X profiles pinned to trusted root CA and server names | Prevent | P1 |
| Endpoint | Always-on VPN with trusted network detection | Prevent | P1 |
| Endpoint | MAC address randomization enabled | Prevent | P2 |
| Endpoint | Disable LLMNR, NBT-NS and WPAD auto-discovery | Prevent | P1 |
| Infrastructure | Broadcast corporate SSIDs (do not hide them) | Prevent | P2 |
| Application | HSTS and TLS everywhere on internal and external services | Prevent | P2 |
| Monitoring | WIDS detection of Karma behavior and SSID impersonation | Detect | P2 |
| Monitoring | Alert when managed endpoints run without VPN on untrusted networks | Detect | P2 |
| User | Awareness: forget public networks after use, turn Wi-Fi off when not needed | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Pull Wi-Fi profiles from a sample of managed endpoints and from MDM; count open networks and profiles set to connect automatically.
- Review 802.1X profiles for server certificate validation, trusted root CA and server name settings.
- Check whether any corporate SSID is hidden; hidden SSIDs force directed probes everywhere.
- Confirm VPN posture (always-on or user-initiated) and LLMNR/NBT-NS/WPAD status.

```powershell
# Windows: list saved profiles and their connection mode
netsh wlan show profiles
netsh wlan show profile name="Example-SSID" | Select-String "Authentication|Connection mode"
```

### Phase 2 — Implement

1. **Remove open networks and auto-join.** Deploy Wi-Fi profiles only through MDM/GPO, and remove stale ones.

```powershell
# Set an existing open profile to manual connect, or delete it
netsh wlan set profileparameter name="Example-Open" connectionmode=manual
netsh wlan delete profile name="Example-Open"
```

```bash
# macOS: review and remove saved networks
networksetup -listpreferredwirelessnetworks en0
sudo networksetup -removepreferredwirelessnetwork en0 "Example-Open"
# Linux NetworkManager: no auto-connect, random MAC per connection
nmcli connection modify "Example-Open" connection.autoconnect no
nmcli connection modify "Example-Open" 802-11-wireless.cloned-mac-address random
```

2. **Pin enterprise profiles.** In Intune/Jamf/GPO Wi-Fi profiles, set the trusted root CA for the RADIUS server certificate, list the exact server names, and prevent users from trusting new servers. Without this, a Karma AP running a fake RADIUS server can collect credentials.
3. **Always-on VPN.** Configure the VPN client to connect automatically on any network not detected as trusted, and to block traffic until connected where the product supports it.
4. **Kill name-resolution fallbacks.** Disable LLMNR (GPO: Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution), disable NetBIOS over TCP/IP via DHCP or adapter settings, and disable WPAD auto-detection.
5. **Unhide SSIDs** on controllers; hiding adds no security and increases probe leakage.
6. **Keep MAC randomization on** (iOS/Android private addresses, Windows random hardware addresses) for non-corporate networks.

### Phase 3 — Roll out

- **Pilot:** apply profile cleanup and VPN policy to IT staff and frequent travellers; collect helpdesk issues for hotel and airline portals.
- **Broad:** push to all managed devices by MDM group; publish guidance for BYOD.
- **Enforce:** compliance policy flags devices with open auto-join profiles or VPN disabled.
- **Compatibility risks:** always-on VPN can block captive-portal sign-in (use the vendor's captive-portal detection exception); disabling LLMNR/NetBIOS can break legacy name lookups. **Rollback:** keep the previous profile and VPN policy versions in MDM for one-click reassignment.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Wi-Fi profile audit and cleanup | Endpoint management | M |
| 802.1X profile pinning | Identity / network engineering | S |
| Always-on VPN policy | Network security | M |
| LLMNR/NetBIOS/WPAD hardening | Windows platform team | S |
| WIDS Karma detection | SOC / wireless team | S |

## 7. Verification and testing

- **Profile checks:** MDM reports zero managed devices with open networks set to auto-connect; spot-check with `netsh wlan show profiles` or `networksetup -listpreferredwirelessnetworks`.
- **Enterprise profile checks:** connecting a test device to a lab RADIUS server with an untrusted certificate fails without any user prompt to trust it.
- **VPN:** on a lab open network, the managed device brings up the VPN and blocks other traffic until connected.
- **Name resolution:** confirm the GPO registry value `EnableMulticast=0` under `HKLM\Software\Policies\Microsoft\Windows NT\DNSClient`.
- **Lab test:** in an RF-shielded lab, use your WIDS vendor's test mode or an authorized, in-scope assessment to confirm devices do not join an impersonated open SSID.

## 8. Detection and monitoring

**Log sources:** WIDS/WIPS sensors, controller rogue-AP reports, EDR/VPN client telemetry, MDM compliance data.

**Key signals:**
- A single BSSID responding to probes for many different SSIDs (Karma/MANA signature).
- A non-corporate AP advertising a corporate SSID or a common public SSID near your sites.
- Managed endpoints connected to Wi-Fi with the VPN tunnel down for an extended period.

```kql
// Placeholder table: WirelessIDS_CL from your WIDS syslog connector
WirelessIDS_CL
| where EventType_s == "ProbeResponse"
| summarize SSIDs = dcount(SSID_s), SampleSSIDs = make_set(SSID_s, 10) by BSSID_s, Sensor_s, bin(TimeGenerated, 10m)
| where SSIDs > 5
```

**Expected false positives:** multi-SSID enterprise APs (one radio advertising several SSIDs from related BSSIDs), mobile hotspots and carrier Wi-Fi offload equipment. Allowlist known infrastructure BSSIDs.

## 9. Incident response playbook

1. **Triage:** confirm the WIDS alert, record BSSID, SSIDs advertised, sensor location and time; identify any managed devices that associated.
2. **Contain:** locate the device physically if on premises; disconnect affected endpoints from Wi-Fi and force VPN.
3. **Scope:** review DNS, proxy and VPN logs of affected endpoints for the association window; check for NTLM authentication to unknown hosts and for phishing-portal submissions.
4. **Eradicate:** reset credentials that may have been exposed; remove offending open profiles from the affected devices.
5. **Recover:** confirm devices are back on trusted networks with compliant profiles and VPN.
6. **Lessons learned:** extend profile cleanup, tighten VPN enforcement and update travel guidance.

## 10. Implementation checklist

- [ ] Open-network profiles removed from managed devices or set to manual connect
- [ ] Wi-Fi profiles deployed only via MDM/GPO
- [ ] 802.1X profiles pinned to trusted root CA and server names
- [ ] Users cannot trust new RADIUS certificates
- [ ] Always-on VPN on untrusted networks
- [ ] LLMNR, NetBIOS over TCP/IP and WPAD disabled
- [ ] Corporate SSIDs broadcast, not hidden
- [ ] MAC randomization enabled for non-corporate networks
- [ ] WIDS rule for one BSSID answering many SSIDs
- [ ] Alert on managed endpoints with VPN down on Wi-Fi
- [ ] Traveller awareness guidance published

## 11. References

- Dai Zovi and Macaulay, "Attacking Automatic Wireless Network Selection" (2005)
- SensePost, "MANA" research presented at DEF CON 22 (2014)
- NIST SP 800-153 — Guidelines for Securing Wireless Local Area Networks
- Microsoft documentation: Wi-Fi settings profiles in Intune and `netsh wlan` reference
- Apple Platform Deployment guide — Wi-Fi payload settings and private Wi-Fi address
- CIS Microsoft Windows Benchmarks — DNS Client and NetBIOS settings
- MITRE ATT&CK T1557 — Adversary-in-the-Middle
