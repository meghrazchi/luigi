# Wi-Fi attacks (deauth / evil twin / KRACK)

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [Wi-Fi deauthentication](../13-wireless/02-wi-fi-deauthentication.md), [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Rogue access point](../13-wireless/06-rogue-access-point.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** CWE-300 (Channel Accessible by Non-Endpoint) / CWE-323 (Reusing a Nonce, Key Pair in Encryption) / MITRE ATT&CK T1557 (Adversary-in-the-Middle) / CVE-2017-13077 (KRACK)

## 1. Summary

Classic 802.11 management frames were unauthenticated, so anyone could forcibly disconnect clients and lure them to an "evil twin" AP advertising the same SSID, often with a captive portal that phishes credentials. Protocol flaws such as KRACK attacked the WPA2 handshake itself to reinstall keys. The controls that matter most are WPA3 with 802.11w Protected Management Frames required, plus EAP-TLS with strict server-certificate validation so clients refuse impostor networks.

## 2. How the attack works

Deauthentication floods knock clients off so they reconnect to the attacker's stronger-signal twin. The twin is often paired with a captive portal that phishes the Wi-Fi or corporate password, or it relays traffic as a man-in-the-middle. KRACK replayed handshake messages to make a client reinstall an already-used key, resetting nonces so traffic could be decrypted. FragAttacks later showed design and implementation flaws in frame aggregation and fragmentation. WPA3 (SAE) and 802.11w protected management frames address much of this, but only if required rather than optional, and only if clients validate the authentication server.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker sends forged deauth frames"] --> A2["Clients disconnect"]
    A2 --> A3["Clients roam to evil twin with same SSID"]
    A3 --> A4["Captive portal phishes credentials"]
    A3 --> A5["Attacker relays traffic as MitM"]
    A6["Attacker replays handshake messages"] --> A7["Key reinstallation, traffic decrypted"]
    C1["802.11w PMF required"] -.blocks.-> A1
    C2["EAP-TLS with pinned RADIUS CA and server name"] -.blocks.-> A3
    C3["No user override of new servers via GPO or Intune"] -.blocks.-> A4
    C4["Always-on VPN and TLS everywhere"] -.blocks.-> A5
    C5["Patched clients and APs, wpa_disable_eapol_key_retries"] -.blocks.-> A7
    D1["Detect: WIPS deauth flood and rogue SSID alarms"] -.monitors.-> A1
    D2["Detect: NPS 6273 and WLAN-AutoConfig failure clusters"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** attacker within radio range; PMF disabled or optional with legacy clients; PSK or PEAP/MSCHAPv2 without strict server validation; unpatched clients/APs.
- **Assets at risk / impact:** corporate credentials, session data, network access, device compromise through MitM; availability of wireless service.
- **Affected environments:** enterprise WLANs, IoT devices with Wi-Fi (often lacking PMF support), hostapd-based APs, consumer routers, Windows/macOS/mobile clients.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| AP/controller | WPA3-Enterprise (or WPA2/WPA3 transition) with PMF required; SAE with PMF for PSK | Prevent | P1 |
| Authentication | EAP-TLS with machine/user certificates | Prevent | P1 |
| Client profile | Pinned RADIUS root CA and server name; no prompts to trust new servers | Prevent | P1 |
| Patch | KRACK/FragAttacks fixes on APs and clients; `wpa_disable_eapol_key_retries=1` | Prevent | P1 |
| Transport | Always-on VPN, TLS for applications | Prevent | P2 |
| WIPS | Rogue/impersonation detection, deauth-flood signatures | Detect | P1 |
| Response | Containment only where legally permitted | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export controller/AP configs: per SSID, record AKM (PSK, SAE, 802.1X), PMF state, EAP method.
- Export client Wi-Fi profiles from GPO/Intune/Jamf; check for server-certificate validation, pinned server names and trusted root CA.
- Inventory client and IoT capabilities (PMF, WPA3) to plan transition.
- Check AP and client patch levels for KRACK (CVE-2017-13077 and related) and FragAttacks.

### Phase 2 — Implement

1. **APs/controllers.** WPA3-Enterprise (or WPA2/WPA3 transition) with 802.11w PMF Required; for PSK networks use SAE with PMF required.

```ini
# hostapd.conf (enterprise, PMF required)
wpa=2
ieee8021x=1
wpa_key_mgmt=WPA-EAP-SHA256
rsn_pairwise=CCMP
ieee80211w=2
wpa_disable_eapol_key_retries=1
```

2. **EAP-TLS.** Issue machine/user certificates from your PKI. Clients must validate the RADIUS server certificate against a specific trusted root and server name, and users must not be allowed to accept new servers (Windows GPO "Wireless Network (IEEE 802.11) Policies" or an Intune Wi-Fi profile).

```xml
<!-- Windows WLAN profile excerpt (EAP-TLS server validation) -->
<ServerValidation>
  <DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>
  <ServerNames>radius.corp.example.com</ServerNames>
  <TrustedRootCA>REPLACE-WITH-ROOT-CA-THUMBPRINT</TrustedRootCA>
</ServerValidation>
```

3. **Patch** all APs and clients for KRACK/FragAttacks; on hostapd-based APs set `wpa_disable_eapol_key_retries=1` for legacy-client KRACK mitigation.
4. **WIPS.** Turn on the controller's WIPS/rogue detection (for example Cisco aWIPS, Aruba RAPIDS, Juniper Mist) with rules for corporate-SSID impersonation. Use containment only against devices on your premises and only where legally permitted.
5. **Transport protection.** Deploy always-on VPN for laptops on non-corporate networks so a successful twin association still yields no cleartext.

### Phase 3 — Roll out

- **Pilot:** one site/SSID with PMF required and EAP-TLS profile; monitor association failures.
- **Broad:** migrate SSIDs; place legacy IoT that cannot do PMF on a separate isolated SSID.
- **Enforce:** remove PSK and PEAP from corporate SSIDs; retire transition mode on sensitive SSIDs.
- **Compatibility risks:** older clients fail with PMF required; certificate deployment gaps lock users out. Rollback: revert SSID to PMF optional temporarily for the affected device group only.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SSID security reconfiguration | Wireless network engineer | M |
| PKI and EAP-TLS certificate deployment | Identity / PKI team | L |
| Client profile hardening (GPO/Intune/Jamf) | Endpoint management | M |
| WIPS tuning | Network security | M |
| AP/client patching | Infrastructure ops | M |

## 7. Verification and testing

- Controller/AP config shows "PMF: Required" and WPA3/EAP-TLS for corporate SSIDs.
- On clients, `netsh wlan show interfaces` shows the expected authentication type; the deployed client profile pins the RADIUS root CA and server names.
- Passive wireless survey confirms beacons advertise RSN capabilities with MFP required.
- Authorized, in-scope test: a test AP broadcasting the corporate SSID with a different certificate must be refused by managed clients without any user prompt.

```bash
# Linux client check (NetworkManager) that a profile pins CA and server name
nmcli -g 802-1x.ca-cert,802-1x.domain-suffix-match,802-11-wireless-security.pmf \
  connection show "Corp-WiFi"
```

## 8. Detection and monitoring

- **Log sources:** WIPS/controller events, NPS/RADIUS logs, Windows `Microsoft-Windows-WLAN-AutoConfig/Operational`, MDM.
- **Key signals:** deauth/disassociation floods, rogue APs advertising corporate SSIDs, NPS Security log event 6273 (access denied) spikes, WLAN-AutoConfig events 8002 (connection failure) and 8003 (disconnect) clustering across many clients.

```kusto
// KQL: many clients disconnecting at one site within 5 minutes
Event
| where Source == "Microsoft-Windows-WLAN-AutoConfig" and EventID in (8002, 8003)
| summarize Clients = dcount(Computer) by bin(TimeGenerated, 5m)
| where Clients > 20
```

- **Expected false positives:** AP reboots or firmware upgrades, RF interference, roaming storms during building moves.

## 9. Incident response playbook

1. **Triage:** confirm WIPS alarm location and SSID/BSSID; check whether any clients associated to the rogue BSSID.
2. **Contain:** locate the device physically; where legally permitted, apply containment; reset credentials of users who entered passwords on a captive portal.
3. **Eradicate:** remove the device; fix any profile that allowed connection without server validation.
4. **Recover:** confirm clients are on legitimate BSSIDs; review VPN logs for sessions during the window.
5. **Lessons learned:** close gaps in PMF/EAP-TLS rollout; add the rogue signature to WIPS rules.

## 10. Implementation checklist

- [ ] SSID inventory with AKM, PMF and EAP method recorded
- [ ] PMF required on all corporate SSIDs
- [ ] WPA3-Enterprise or SAE in place of WPA2-PSK
- [ ] EAP-TLS certificates deployed to managed devices
- [ ] Client profiles pin root CA and RADIUS server name; user prompts disabled
- [ ] APs and clients patched for KRACK and FragAttacks
- [ ] `wpa_disable_eapol_key_retries=1` on hostapd APs serving legacy clients
- [ ] WIPS rogue/impersonation and deauth-flood rules enabled
- [ ] Always-on VPN on laptops
- [ ] Alerts on NPS 6273 spikes and WLAN 8002/8003 clusters
- [ ] Legacy non-PMF devices isolated on a separate SSID

## 11. References

- IEEE 802.11-2020 (including 802.11w Protected Management Frames)
- Wi-Fi Alliance WPA3 Specification
- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- NIST SP 800-97, Establishing Wireless Robust Security Networks
- Microsoft documentation: Wireless Network (IEEE 802.11) Policies and Intune Wi-Fi settings
- hostapd configuration reference (hostapd.conf)
