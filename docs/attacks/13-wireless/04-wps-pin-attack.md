# WPS PIN attack

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Rogue access point](../13-wireless/06-rogue-access-point.md)
> **Standards:** CWE-307 (Improper Restriction of Excessive Authentication Attempts) / CWE-521 / MITRE ATT&CK T1110 (Brute Force) / CVE-2011-5053

## 1. Summary

Wi-Fi Protected Setup (WPS) lets a device join with an 8-digit PIN instead of the passphrase. Because the PIN is validated in two halves and the last digit is a checksum, the effective search space is tiny, and many routers lack lockout, so an attacker in range can recover the PIN — and with it the network passphrase — in hours, regardless of how strong the passphrase is. The control that matters most is disabling WPS entirely and replacing devices that cannot truly disable it.

## 2. How the attack works

The weak WPS PIN is brute-forced to recover the network key. The 8-digit PIN is validated in two halves, and the final digit is a checksum, cutting the search space from 10^8 to roughly 11,000 attempts. Many consumer routers do not lock out after repeated failures, so the PIN falls in hours. Once the PIN is found, the AP hands over the WPA passphrase, so even a long random passphrase offers no protection. Some devices also have weak PIN generation that makes guessing faster, and some keep WPS active even after it is switched off in the user interface.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker in range detects WPS-enabled AP"] --> A2["Repeated registrar PIN attempts"]
    A2 --> A3["First half of PIN confirmed"]
    A3 --> A4["Second half and checksum recovered"]
    A4 --> A5["AP reveals WPA passphrase"]
    A5 --> A6["Attacker joins network"]
    C1["WPS disabled, no WPS IE in beacons"] -.blocks.-> A1
    C2["Firmware that truly disables WPS or device replaced"] -.blocks.-> A1
    C3["AP PIN lockout after failed attempts"] -.blocks.-> A2
    C4["Enterprise 802.1X SSIDs, which do not use WPS"] -.blocks.-> A5
    C5["Network segmentation of SOHO and IoT SSIDs"] -.blocks.-> A6
    D1["Detect: WPS registration failure or lockout logs"] -.monitors.-> A2
    D2["Detect: WIDS repeated EAP-WSC exchanges"] -.monitors.-> A2
```

## 4. Threat model

- **Preconditions:** WPS PIN mode enabled (often by default on consumer and SOHO equipment); attacker in radio range; AP without effective lockout.
- **Assets at risk / impact:** the WPA passphrase and therefore network access; everything reachable from that network, including home networks of remote workers and branch offices.
- **Affected environments:** consumer and SOHO routers, branch-office APs, ISP-provided gateways, printers and IoT devices that expose WPS, hostapd configurations with WPS enabled.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| AP config | Disable WPS (PIN and push-button) | Prevent | P1 |
| Firmware | Update firmware; replace devices that keep WPS active | Prevent | P1 |
| Authentication | WPA3/WPA2 with strong passphrase, per-device PSK, or 802.1X | Prevent | P1 |
| AP config | If WPS must remain: AP-PIN lockout (`ap_setup_locked=1` in hostapd) | Prevent | P2 |
| Procurement | Require ability to disable WPS in purchasing standards | Prevent | P3 |
| Monitoring | WPS failure/lockout logs; WIDS EAP-WSC alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- From an authorized device, passively scan sites and record APs whose beacons include a WPS information element.
- Inventory router/AP models and firmware, including ISP-provided gateways at branch offices and remote workers' home routers if in scope of policy.
- Check vendor advisories for models known to keep WPS active when disabled in the UI.

### Phase 2 — Implement

1. **Disable WPS** (both PIN and push-button) in the AP/router admin interface. Enterprise controllers typically do not offer WPS at all.
2. **hostapd:** set `wps_state=0` or omit the WPS options entirely.

```ini
# hostapd.conf — no WPS
wps_state=0
# do not set: eap_server, wps_pin_requests, config_methods, ap_pin
wpa=2
wpa_key_mgmt=SAE WPA-PSK
ieee80211w=1
```

3. **OpenWrt-based devices:** ensure WPS is not enabled on wireless interfaces.

```bash
# Remove WPS on all wifi-iface sections, then reload
for s in $(uci show wireless | grep "=wifi-iface" | cut -d. -f2 | cut -d= -f1); do
  uci -q delete wireless."$s".wps_pushbutton
  uci -q delete wireless."$s".wps_label
done
uci commit wireless && wifi reload
```

4. **Update firmware**, since some consumer routers keep WPS active after it is switched off in the UI. Replace devices that cannot truly disable it.
5. **Strong authentication:** WPA3/WPA2 with a strong passphrase, per-device PSKs, or 802.1X.
6. **If WPS must stay** (rare), choose firmware with AP-PIN lockout after failed attempts; hostapd locks the AP PIN with `ap_setup_locked=1`. Prefer push-button only over PIN.
7. **Procurement standard:** new network equipment must allow WPS to be fully disabled.

### Phase 3 — Roll out

- **Pilot:** disable WPS at one site; confirm device onboarding procedures (printers, IoT) still work using passphrase or per-device PSK.
- **Broad:** push configuration via management platform or site checklist; publish home-router guidance for remote workers.
- **Enforce:** periodic scans; non-compliant devices replaced.
- **Compatibility risks:** devices onboarded only via WPS need an alternative method. Rollback is not recommended; provide a manual onboarding procedure instead.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| WPS scan of all sites | Network security | S |
| Configuration change and firmware updates | Network operations | S |
| Replacement of non-compliant devices | IT procurement | M |
| Remote-worker guidance | Security awareness | S |

## 7. Verification and testing

- In a passive scan from an authorized device (for example `iw dev wlan0 scan`), confirm that the AP's beacon has no "WPS:" information element.
- Configuration review confirms `wps_state=0` or no WPS options in hostapd configs, and WPS disabled in router admin exports.
- Re-scan after firmware updates and factory resets, which can re-enable WPS.

```bash
# Authorized passive scan: list SSIDs still advertising WPS
sudo iw dev wlan0 scan | awk '/^BSS/{bss=$2} /SSID:/{ssid=$0} /WPS:/{print bss, ssid}'
```

```bash
# Repo gate: no hostapd config may enable WPS
! grep -RnE '^(wps_state=[12]|ap_pin=|config_methods=.*(label|keypad|display))' configs/hostapd/
```

## 8. Detection and monitoring

- **Log sources:** AP/router logs, WIDS/WIPS, periodic RF scan results.
- **Key signals:** WPS registration failures or lockout events, WIDS alerts for repeated EAP-WSC exchanges, reappearance of WPS IEs in scans.

```yaml
title: Repeated WPS registration failures on access point
logsource: { product: wireless_ap, service: syslog }
detection:
  selection:
    message|contains:
      - "WPS"
  failure:
    message|contains:
      - "fail"
      - "locked"
  condition: selection and failure
level: medium
falsepositives:
  - A user mistyping a WPS PIN during legitimate setup
```

- **Expected false positives:** legitimate onboarding attempts on devices where WPS was intentionally kept.

## 9. Incident response playbook

1. **Triage:** confirm whether lockout occurred or attempts succeeded; check for new unknown clients on the network.
2. **Contain:** disable WPS immediately; change the WPA passphrase (it must be assumed exposed if the PIN was recovered).
3. **Eradicate:** remove unknown clients; check for changes to router configuration (DNS, port forwards).
4. **Recover:** redistribute the new passphrase; update firmware or replace the device.
5. **Lessons learned:** add the model to the replacement list; strengthen periodic scanning.

## 10. Implementation checklist

- [ ] Authorized scan of all sites for WPS-enabled beacons
- [ ] WPS (PIN and push-button) disabled on all APs and routers
- [ ] hostapd configs contain no WPS options or `wps_state=0`
- [ ] Firmware updated; devices that cannot disable WPS replaced
- [ ] Passphrase rotated on any AP where WPS had been enabled
- [ ] Alternative onboarding procedure for IoT/printers documented
- [ ] Procurement standard requires WPS to be fully disableable
- [ ] Periodic re-scan scheduled, including after resets and updates
- [ ] Alerts on WPS failures and EAP-WSC exchanges

## 11. References

- US-CERT Vulnerability Note VU#723755 (WPS PIN brute-force weakness)
- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- Wi-Fi Alliance Wi-Fi Protected Setup specification
- hostapd configuration reference (WPS options)
- CISA guidance on securing home and small-office network devices
