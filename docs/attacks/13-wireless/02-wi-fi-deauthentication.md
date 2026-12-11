# Wi-Fi deauthentication

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Wi-Fi attacks (deauth / evil twin / KRACK)](../07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-306 (Missing Authentication for Critical Function) / MITRE ATT&CK T1498 (Network Denial of Service) / IEEE 802.11w

## 1. Summary

Classic 802.11 management frames such as deauthentication and disassociation were unauthenticated, so anyone in range can forge them to knock clients off a network. Attackers use this as a denial of service, to force reconnections so they can capture WPA handshakes, or to push victims onto an evil twin. The control that matters most is 802.11w Protected Management Frames set to required (mandatory under WPA3), so clients ignore forged management frames.

## 2. How the attack works

An attacker within radio range forges deauthentication or disassociation frames that appear to come from the AP (or from the client). Because classic management frames carry no integrity protection, the client obeys and drops off the network. The attacker uses this to harvest WPA handshakes as the client reconnects (feeding offline passphrase cracking), to steer victims onto a stronger-signal evil twin, or simply to deny wireless service. Continuous floods keep clients disconnected.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker forges deauth or disassoc frames"] --> A2["Client disconnects"]
    A2 --> A3["Client reconnects and handshake is captured"]
    A2 --> A4["Client joins evil twin"]
    A2 --> A5["Sustained flood denies service"]
    A3 --> A6["Offline PSK cracking"]
    C1["802.11w PMF required, sae_require_mfp"] -.blocks.-> A1
    C2["WPA3-SAE or 802.1X removes crackable handshake"] -.blocks.-> A6
    C3["EAP-TLS server pinning"] -.blocks.-> A4
    C4["Wired fallback for critical stations"] -.blocks.-> A5
    D1["Detect: WIDS deauth and disassoc flood alarms"] -.monitors.-> A1
    D2["Detect: controller disconnect spikes then unknown BSSIDs"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** attacker within radio range; PMF disabled or optional with clients that do not negotiate it; legacy clients without 802.11w support.
- **Assets at risk / impact:** wireless availability (point-of-sale, scanners, VoIP, medical carts), PSK confidentiality via handshake capture, credentials via follow-on evil twin.
- **Affected environments:** WPA2-Personal and WPA2-Enterprise networks without PMF, IoT devices lacking PMF, hostapd-based and consumer APs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Radio | 802.11w PMF required (mandatory for WPA3) | Prevent | P1 |
| Authentication | WPA3-SAE or WPA3-Enterprise; avoid long-lived transition mode on sensitive SSIDs | Prevent | P1 |
| Authentication | EAP-TLS with server pinning to defeat evil-twin follow-on | Prevent | P1 |
| Segmentation | Legacy non-PMF devices on a separate SSID/VLAN | Prevent | P2 |
| Monitoring | WIDS deauth/disassociation flood signatures | Detect | P1 |
| Resilience | Wired or cellular fallback for critical wireless stations | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List all SSIDs with their PMF setting (disabled / optional / required) and AKM.
- Identify client populations that cannot negotiate PMF (older IoT, scanners, printers).
- Confirm WIDS signatures for deauth/disassociation floods are enabled and routed to the SOC.

### Phase 2 — Implement

1. **Require PMF.** PMF is mandatory for WPA3. On WPA2-Enterprise SSIDs, set PMF to "required" where clients support it, otherwise "optional" as an interim step.
2. **Vendor settings.** Cisco Catalyst 9800: under the WLAN, `security pmf mandatory`. hostapd: `ieee80211w=2`. Aruba/Meraki: set the PMF/802.11w option in the SSID security profile.

```text
! Cisco Catalyst 9800 WLAN
wlan CORP 1 CORP
 security wpa akm dot1x-sha256
 security pmf mandatory
 no shutdown
```

3. **Move to WPA3.** WPA3-SAE for personal or WPA3-Enterprise; avoid long-lived transition modes on sensitive SSIDs.

```ini
# hostapd.conf — WPA3-Personal with mandatory PMF
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_require_mfp=1
```

4. **Isolate legacy clients** that cannot use PMF on a dedicated SSID and VLAN with restricted access.
5. **WIDS signatures** for deauth/disassociation floods enabled and forwarded to the SIEM.
6. **Evil-twin follow-on:** ensure EAP-TLS profiles pin the RADIUS server and CA (see [Evil twin AP](../13-wireless/01-evil-twin-ap.md)).

### Phase 3 — Roll out

- **Pilot:** set PMF required on one SSID/site; watch association failures by client type.
- **Broad:** apply to all corporate SSIDs; move incompatible devices to the legacy SSID.
- **Enforce:** retire PMF optional; plan replacement of devices that cannot support PMF.
- **Compatibility risks:** some older clients fail to associate with PMF required or with SHA-256 AKMs. Rollback: revert the SSID to optional while the affected device group is moved.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| PMF configuration per SSID | Wireless engineer | S |
| Client compatibility testing | Endpoint / IoT owners | M |
| Legacy SSID and VLAN | Network engineer | S |
| WIDS signature tuning and SIEM routing | Network security / SOC | S |

## 7. Verification and testing

- Review the WLAN configuration on the controller (`show wlan id <n>` on Cisco) for PMF required.
- In a passive wireless survey, confirm beacons advertise the RSN capabilities "MFP required" and "MFP capable".
- Client side: on Linux, `iw dev wlan0 link` and `wpa_cli status` show the association; NetworkManager profile `802-11-wireless-security.pmf` is `required`.
- Authorized, in-scope lab test: with PMF required, a test client must remain associated when unprotected management frames are received (performed only on your own lab network with written approval).

```bash
# Config gate: every hostapd config in the repo must require PMF
for f in configs/hostapd/*.conf; do
  grep -qx 'ieee80211w=2' "$f" || { echo "PMF not required in $f"; exit 1; }
done
```

## 8. Detection and monitoring

- **Log sources:** WIDS/WIPS alarms, controller syslog, client disconnect telemetry.
- **Key signals:** deauthentication/disassociation-flood alarms, sudden spikes of client disconnects, repeated reassociations followed by new unknown BSSIDs appearing.

```spl
index=wireless sourcetype=wlc_syslog ("deauth" OR "disassoc")
| bin _time span=1m
| stats count dc(client_mac) as clients by _time, ap_name
| where count > 200 OR clients > 25
```

- **Expected false positives:** AP reboots, channel changes, controller failover, mass client roaming.

## 9. Incident response playbook

1. **Triage:** confirm the flood in WIDS; determine affected SSIDs/APs and whether new BSSIDs appeared simultaneously.
2. **Contain:** move critical stations to wired or alternate connectivity; locate the source using AP triangulation.
3. **Eradicate:** remove the device if on premises; involve facilities or authorities as appropriate (jamming and interference may be reportable to the spectrum regulator).
4. **Recover:** verify clients reassociate to legitimate APs; reset PSKs if handshake capture on a PSK SSID is suspected.
5. **Lessons learned:** accelerate PMF-required rollout on SSIDs where it was optional.

## 10. Implementation checklist

- [ ] SSID inventory with PMF state recorded
- [ ] PMF required on all corporate SSIDs
- [ ] `sae_require_mfp=1` / `ieee80211w=2` on hostapd APs
- [ ] WPA3-SAE or WPA3-Enterprise deployed; transition mode time-limited
- [ ] Legacy non-PMF clients isolated on separate SSID/VLAN
- [ ] EAP-TLS profiles pin RADIUS server and CA
- [ ] WIDS deauth/disassociation flood signatures enabled
- [ ] Alerts forwarded to SIEM with thresholds tuned
- [ ] Wired fallback for critical stations documented

## 11. References

- IEEE 802.11-2020 (Protected Management Frames, formerly 802.11w)
- Wi-Fi Alliance WPA3 Specification
- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- Cisco Catalyst 9800 Series Configuration Guide: 802.11w (PMF)
- hostapd configuration reference
