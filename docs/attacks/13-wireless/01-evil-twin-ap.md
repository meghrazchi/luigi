# Evil twin AP

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [Wi-Fi deauthentication](../13-wireless/02-wi-fi-deauthentication.md), [Rogue access point](../13-wireless/06-rogue-access-point.md), [Wi-Fi attacks (deauth / evil twin / KRACK)](../07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [SSL stripping](../10-network/11-ssl-stripping.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** CWE-300 (Channel Accessible by Non-Endpoint) / CWE-295 (Improper Certificate Validation) / MITRE ATT&CK T1557 (Adversary-in-the-Middle) / CAPEC-615 (Evil Twin Wi-Fi Attack)

## 1. Summary

An evil twin is an attacker-controlled access point that mimics a legitimate SSID so clients connect through it. Once associated, users may hand credentials to a captive portal and all their traffic passes through the attacker. The control that matters most is 802.1X with EAP-TLS deployed through managed profiles that pin the RADIUS server name and issuing CA, so managed clients cryptographically refuse any network that cannot prove it is yours.

## 2. How the attack works

A rogue access point mimics a legitimate SSID so clients connect through the attacker. The attacker broadcasts a stronger-signal clone of a trusted network, often with a captive portal styled like a corporate or hotel login page, and frequently combines it with deauthentication to push clients off the real AP. Clients that auto-join by SSID name, or that accept any RADIUS certificate when using PEAP, associate to the twin. The attacker then captures Wi-Fi or corporate credentials and man-in-the-middles all traffic from connected clients, attempting downgrades of unprotected protocols.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker sets up AP with corporate SSID"] --> A2["Deauth or stronger signal lures clients"]
    A2 --> A3["Client auto-joins by SSID name"]
    A3 --> A4["Captive portal requests credentials"]
    A3 --> A5["Fake RADIUS accepts PEAP and harvests hashes"]
    A3 --> A6["Traffic routed through attacker"]
    C1["PMF required on legitimate SSIDs"] -.blocks.-> A2
    C2["Managed profiles only, no open auto-join"] -.blocks.-> A3
    C3["EAP-TLS with pinned server name and root CA"] -.blocks.-> A5
    C4["User training: never enter passwords on Wi-Fi portals"] -.blocks.-> A4
    C5["Always-on VPN and HSTS"] -.blocks.-> A6
    D1["Detect: WIPS rogue AP, SSID spoofing, honeypot AP"] -.monitors.-> A1
    D2["Detect: client association to BSSID not in inventory"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** attacker within radio range of users (office, café, airport); clients that join by SSID name alone; PSK or PEAP without strict server validation; users able to accept unknown certificates.
- **Assets at risk / impact:** corporate credentials and NTLM/MSCHAPv2 hashes, session cookies, cleartext traffic, device compromise via malicious downloads.
- **Affected environments:** corporate laptops and phones, guest/visitor networks, remote workers on public Wi-Fi, IoT devices with saved SSIDs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | WPA2/WPA3-Enterprise with EAP-TLS | Prevent | P1 |
| Client profile | Pin RADIUS server name and issuing CA; no prompts to trust new servers | Prevent | P1 |
| Deployment | Managed Wi-Fi profiles via Intune/GPO/Jamf; remove ad-hoc saved networks | Prevent | P1 |
| Transport | Always-on VPN on untrusted networks | Prevent | P1 |
| Radio | PMF required to resist deauth lures | Prevent | P2 |
| WIPS | Rogue and SSID-spoofing detection; containment only on own premises where legal | Detect | P1 |
| People | Training not to enter credentials on Wi-Fi captive portals | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all deployed Wi-Fi profiles from Intune/GPO/Jamf and record EAP type, server validation, pinned names and trusted CAs.
- Identify SSIDs using PSK or PEAP-MSCHAPv2 and the device populations relying on them.
- Check whether users can add arbitrary networks or accept new certificates on managed devices.
- Confirm WIPS coverage per AP group and whether rogue/spoofing rules are enabled.

### Phase 2 — Implement

1. **EAP-TLS everywhere for corporate SSIDs**, deployed only through managed profiles; issue device/user certificates via SCEP/PKCS from your PKI.
2. **Windows profiles:** enable "Verify the server's identity by validating the certificate", set "Connect to these servers" to the RADIUS FQDN, select the specific trusted root CA, and enable "Don't prompt user to authorize new servers or trusted CAs".

```xml
<ServerValidation>
  <DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>
  <ServerNames>radius.corp.example.com</ServerNames>
  <TrustedRootCA>REPLACE-WITH-ROOT-CA-THUMBPRINT</TrustedRootCA>
</ServerValidation>
```

3. **Apple profiles (Jamf/Intune):** set the EAP type and trusted server names, and anchor to the root CA payload.

```xml
<key>EAPClientConfiguration</key>
<dict>
  <key>AcceptEAPTypes</key><array><integer>13</integer></array>
  <key>TLSTrustedServerNames</key><array><string>radius.corp.example.com</string></array>
</dict>
<key>PayloadCertificateAnchorUUID</key><array><string>ROOT-CA-PAYLOAD-UUID</string></array>
```

4. **Linux (NetworkManager):** set `802-1x.ca-cert` to the root CA and `802-1x.domain-suffix-match` to the RADIUS name.

```bash
nmcli connection modify "Corp-WiFi" \
  802-1x.eap tls \
  802-1x.ca-cert /etc/pki/corp/root-ca.pem \
  802-1x.domain-suffix-match radius.corp.example.com \
  802-11-wireless-security.pmf required
```

5. **WIPS:** enable rogue-AP, SSID-spoofing and honeypot-AP detection on the controller. Use containment only against devices on your own premises and as local regulations permit.
6. **Always-on VPN** for laptops on untrusted networks (for example Windows Always On VPN or a vendor client in always-on mode with lockdown).
7. **Awareness:** teach users that corporate credentials are never requested by a Wi-Fi captive portal.

### Phase 3 — Roll out

- **Pilot:** IT and a volunteer group get the hardened profile; monitor RADIUS rejections.
- **Broad:** deploy by device group; remove legacy PEAP profiles once certificates are confirmed.
- **Enforce:** disable PEAP on the RADIUS policy for corporate SSIDs; block user-added corporate SSID profiles.
- **Compatibility risks:** RADIUS certificate renewal under a different CA or name breaks pinned clients — plan renewals with the same issuing CA and names. Rollback: re-deploy the previous profile to affected groups.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| PKI certificate issuance for devices | Identity / PKI team | L |
| Wi-Fi profile hardening per OS | Endpoint management | M |
| RADIUS/NPS policy changes | Network / identity engineer | M |
| WIPS configuration | Wireless engineer | S |
| Always-on VPN | Network security | M |

## 7. Verification and testing

- Inspect deployed profiles (`netsh wlan show profiles name="Corp" key=clear` shows auth settings, or the macOS profile payload) to confirm server-name and CA pinning.
- Confirm WIPS is enabled on all AP groups and rogue/spoofing rules are active.
- Authorized, in-scope test: a lab AP broadcasting the corporate SSID with a RADIUS certificate from a different CA must be refused by managed clients with no user prompt.
- RADIUS policy audit: no PEAP/MSCHAPv2 allowed on corporate SSIDs.

```powershell
# Check exported WLAN profile XML for server pinning
netsh wlan export profile name="Corp" folder=$env:TEMP | Out-Null
$x = [xml](Get-Content "$env:TEMP\Wi-Fi-Corp.xml")
$x.OuterXml -match "<ServerNames>radius\.corp\.example\.com</ServerNames>"
$x.OuterXml -match "<DisableUserPromptForServerValidation>true"
```

## 8. Detection and monitoring

- **Log sources:** WIPS/controller alarms, RADIUS/NPS logs, endpoint WLAN logs, EDR network telemetry.
- **Key signals:** WIPS "rogue AP" / "SSID spoofing" / "honeypot AP" events, NPS event 6273 spikes, clients associating to BSSIDs not in the AP inventory.

```kusto
// KQL: clients connected to corporate SSID via a BSSID not in AP inventory
let known = externaldata(BSSID:string)[@"https://storage.example/ap_inventory.csv"] with (format="csv");
WlanConnections_CL
| where SSID_s == "Corp"
| where BSSID_s !in (known)
| summarize Clients = dcount(DeviceName_s) by BSSID_s, bin(TimeGenerated, 15m)
```

- **Expected false positives:** newly installed APs not yet in inventory, neighboring organizations with similar SSIDs, mobile hotspots named after the corporate SSID.

## 9. Incident response playbook

1. **Triage:** confirm the rogue BSSID, location and whether any managed clients associated.
2. **Contain:** physically locate the device; apply containment where legally permitted; disable affected user accounts' sessions.
3. **Eradicate:** reset credentials of users who connected or entered passwords; remove profiles lacking server pinning.
4. **Recover:** confirm users reconnect to legitimate BSSIDs; review VPN and SSO logs for suspicious sign-ins during the window.
5. **Lessons learned:** close profile gaps; extend WIPS coverage to the affected area.

## 10. Implementation checklist

- [ ] All Wi-Fi profiles inventoried with EAP type and server validation
- [ ] EAP-TLS certificates issued to managed devices
- [ ] Windows profiles pin RADIUS server name and root CA, user prompts disabled
- [ ] Apple and Linux profiles pin server names and CA
- [ ] PEAP/MSCHAPv2 removed from corporate SSIDs
- [ ] PMF required on corporate SSIDs
- [ ] WIPS rogue, SSID-spoofing and honeypot detection enabled on all AP groups
- [ ] Always-on VPN deployed to laptops
- [ ] Alert on associations to BSSIDs outside inventory
- [ ] User awareness guidance on captive portals published

## 11. References

- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- NIST SP 800-97, Establishing Wireless Robust Security Networks
- Microsoft documentation: Configure Wi-Fi settings in Intune; Wireless Network (IEEE 802.11) Policies
- Apple Platform Deployment: Wi-Fi payload settings
- Wi-Fi Alliance WPA3 Specification
- CIS Controls v8, Control 12 (Network Infrastructure Management)
