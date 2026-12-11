# KRACK and FragAttacks

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [Wi-Fi attacks (deauth / evil twin / KRACK)](../07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [Nonce reuse](../15-cryptography-data/11-nonce-reuse.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [WPA3 Dragonblood](../13-wireless/10-wpa3-dragonblood.md)
> **Standards:** CWE-323 (Reusing a Nonce, Key Pair in Encryption) / CWE-294 (Authentication Bypass by Capture-replay) / MITRE ATT&CK T1557 (Adversary-in-the-Middle) / T1040 (Network Sniffing)

## 1. Summary

KRACK (Key Reinstallation Attacks, 2017) and FragAttacks (Fragmentation and Aggregation Attacks, 2021) are two families of flaws in the IEEE 802.11 standard and its implementations, both published by Mathy Vanhoef. KRACK tricks a device into reinstalling an in-use key so packet numbers and nonces are reused, which lets an in-range attacker replay, decrypt and sometimes forge frames. FragAttacks abuse frame fragmentation and A-MSDU aggregation to inject or exfiltrate frames, even on WPA3. The control that matters most is patching every client, access point and embedded Wi-Fi stack, then treating Wi-Fi as an untrusted transport protected by TLS and VPN.

## 2. How the attack works

Both families need an attacker within radio range, usually positioned as a channel-based man-in-the-middle (cloning the real AP on another channel and relaying frames). Neither reveals the Wi-Fi password.

**KRACK — key reinstallation.** WPA2 handshakes are designed so that lost messages can be retransmitted. When a client receives message 3 of the 4-way handshake again, a vulnerable implementation reinstalls the already-installed pairwise key and resets its transmit packet number and replay counter. Re-using a nonce with the same key breaks the security of CCMP and especially TKIP and GCMP: keystream can be recovered, frames replayed and, with TKIP/GCMP, forged.

- **Variants:** the CVE set covers the 4-way handshake (CVE-2017-13077 pairwise key, CVE-2017-13078 GTK, CVE-2017-13079 IGTK), the group-key handshake (CVE-2017-13080 GTK, CVE-2017-13081 IGTK), Fast BSS Transition reassociation on the AP side (CVE-2017-13082), PeerKey and TDLS (CVE-2017-13084, CVE-2017-13086), and WNM-Sleep mode responses (CVE-2017-13087, CVE-2017-13088).
- **Worst case:** wpa_supplicant 2.4 and 2.5 (used by Android 6 and many Linux systems) installed an all-zero key after reinstallation, so traffic could be fully decrypted.
- **Why patching both sides matters:** most KRACK variants are client-side bugs, but the FT variant (CVE-2017-13082) is AP-side, and AP-side mitigations can shield unpatched clients.

**FragAttacks — fragmentation and aggregation.** Three design flaws affect every Wi-Fi security protocol since WEP, including WPA3:

- **Aggregation attack (CVE-2020-24588):** the "A-MSDU present" flag in the QoS header is not authenticated, so a frame can be reinterpreted as an aggregate and attacker-chosen subframes injected.
- **Mixed key attack (CVE-2020-24587):** fragments of one frame encrypted under different keys can be reassembled together.
- **Fragment cache attack (CVE-2020-24586):** fragments are not cleared from memory on (re)connection, so a stale fragment can be combined with a new one.

Implementation flaws are often easier to exploit: accepting plaintext frames in a protected network (CVE-2020-26140, CVE-2020-26143), accepting plaintext A-MSDUs that look like EAPOL or RFC1042 headers (CVE-2020-26144), forwarding EAPOL frames to unauthenticated senders (CVE-2020-26139), non-consecutive packet numbers in fragments (CVE-2020-26146), mixed plaintext and encrypted fragments (CVE-2020-26147), and others in the CVE-2020-26139 to CVE-2020-26147 range.

**Why it matters.** Patching of embedded devices (printers, cameras, IoT, industrial Wi-Fi modules) lags years behind laptops and phones. A single unpatched device can let an attacker inject packets into the network, for example pointing a client at a malicious DNS server, or reach internal devices behind NAT.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker in radio range"] --> B["Channel-based MitM clone of AP"]
    B --> C["Replays handshake message or crafts fragments"]
    C --> D["Victim reinstalls key or reassembles mixed frames"]
    D --> E["Nonce reuse or injected frames accepted"]
    E --> F["Decrypt, replay or inject plaintext traffic"]
    OCV["Operating channel validation and PMF"] -.blocks.-> B
    P1["Patched client and AP firmware"] -.blocks.-> D
    P2["AP mitigation wpa_disable_eapol_key_retries"] -.blocks.-> C
    CC["CCMP or GCMP-256 only, no TKIP"] -.blocks.-> E
    TLS["TLS, VPN and DNS over TLS end to end"] -.blocks.-> F
    B --> DET1["WIDS alert: same SSID and BSSID on second channel"]
    C --> DET2["WIDS alert: repeated EAPOL message 3 or odd fragments"]
```

## 4. Threat model

- **Preconditions:** attacker within radio range of victim and AP; at least one side running an unpatched 802.11 stack; for KRACK most variants need a client-side bug; for FragAttacks implementation flaws a single vulnerable device is enough; for the design flaws, fragmentation or A-MSDU must be in use.
- **Assets at risk / impact:** confidentiality and integrity of any traffic not protected by an upper-layer encryption protocol (legacy HTTP, DNS, SMB without signing, IoT telemetry); injection of frames to redirect DNS or attack devices on the LAN; replay of commands to IoT and OT devices.
- **Affected environments:** WPA2-Personal and WPA2-Enterprise (KRACK); WEP through WPA3 (FragAttacks); Linux, Android, Windows, macOS/iOS, OpenBSD and embedded RTOS Wi-Fi stacks; enterprise APs with 802.11r Fast Transition; IoT, printers, medical and industrial devices that rarely get firmware updates.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | OS and Wi-Fi driver updates covering KRACK (Oct 2017) and FragAttacks (May 2021) | Prevent | P1 |
| Infrastructure | AP / controller firmware with the vendor fixes, including FT fix | Prevent | P1 |
| Infrastructure | AP-side KRACK mitigation `wpa_disable_eapol_key_retries=1` where clients cannot be patched | Prevent | P2 |
| Infrastructure | CCMP or GCMP only; disable TKIP and WEP | Prevent | P1 |
| Infrastructure | Protected Management Frames (`ieee80211w`) and Operating Channel Validation (`ocv=1`) | Prevent | P2 |
| Infrastructure | Disable 802.11r FT on SSIDs whose clients or APs cannot be patched | Prevent | P3 |
| Network | Isolate unpatchable IoT on a separate SSID/VLAN with ACLs | Prevent | P1 |
| Application | TLS everywhere, DNS over TLS/HTTPS, always-on VPN on untrusted Wi-Fi | Prevent | P1 |
| Monitoring | WIDS detection of multi-channel AP clones and handshake anomalies | Detect | P2 |
| Process | Asset inventory with Wi-Fi chipset and firmware versions | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an inventory of every Wi-Fi-capable device: laptops, phones, APs, controllers, printers, cameras, scanners, medical and industrial devices. Record OS build, driver version, Wi-Fi chipset and firmware.
- Map vendor advisories for KRACK (CVE-2017-13077 to CVE-2017-13088) and FragAttacks (CVE-2020-24586/24587/24588 and CVE-2020-26139 to CVE-2020-26147) to that inventory; flag "no fix available" devices.
- Audit SSID configs on controllers: cipher suites (look for TKIP), PMF mode, 802.11r enabled or not, and which SSIDs carry unpatchable devices.
- Check which internal services still use cleartext protocols that would be exposed if the Wi-Fi layer is broken.

### Phase 2 — Implement

1. **Patch endpoints and APs.** Apply the OS cumulative updates and driver updates that include the fixes, and AP/controller firmware from the vendor advisory. On Linux the fixes ship in `wpa_supplicant`/`hostapd` 2.7+ and in the kernel `mac80211` stack; verify versions:

```bash
wpa_supplicant -v | head -1
hostapd -v 2>&1 | head -1
uname -r
# Debian/Ubuntu: confirm security updates are installed
apt list --installed 2>/dev/null | grep -E 'wpasupplicant|hostapd|linux-image'
```

2. **Harden hostapd-based APs.** Use CCMP only, require PMF where clients support it, enable operating channel validation, and enable the KRACK AP-side workaround if unpatched clients remain.

```ini
# /etc/hostapd/hostapd.conf (excerpt)
wpa=2
wpa_key_mgmt=WPA-PSK-SHA256 SAE
rsn_pairwise=CCMP
ieee80211w=2
ocv=1
# Mitigates client-side KRACK on the 4-way and group-key handshakes.
# May cause interoperability issues with clients on lossy links.
wpa_disable_eapol_key_retries=1
```

3. **Handle Fast Transition carefully.** If any AP in a mobility domain cannot be patched for CVE-2017-13082, disable 802.11r on that SSID (remove `FT-PSK`/`FT-EAP` from `wpa_key_mgmt` or untick FT in the controller).
4. **Segment unpatchable devices.** Put IoT and legacy devices on a dedicated SSID mapped to a dedicated VLAN, with default-deny ACLs to corporate networks and only the destinations they need.
5. **Make the transport irrelevant.** Enforce HTTPS with HSTS, SMB signing/encryption, DNS over TLS or HTTPS on managed clients, and an always-on VPN for staff on untrusted networks. KRACK and FragAttacks only expose what is not already encrypted above Wi-Fi.
6. **Enforce update compliance** through MDM/Intune/Jamf compliance policies: block network access for clients below the patched OS build.

### Phase 3 — Roll out

- **Pilot:** patch one AP group and a representative set of clients; watch connection success rates, roaming failures and battery drain.
- **Broad:** roll firmware by site during maintenance windows; push client updates through normal patch rings.
- **Enforce:** compliance rules block unpatched clients; TKIP removed from every SSID; IoT VLAN ACLs reviewed.
- **Compatibility risks:** `wpa_disable_eapol_key_retries=1` can cause handshake failures for clients that lose message 3; removing TKIP breaks very old devices; PMF `ieee80211w=2` blocks clients without PMF support (use `1` during transition). **Rollback:** keep previous controller config exports and AP firmware images; revert per SSID.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Wi-Fi device and firmware inventory | IT asset management | M |
| AP / controller firmware and SSID hardening | Network engineering | M |
| Client OS and driver patching, compliance policy | Endpoint management | M |
| IoT segmentation | Network / OT engineering | M |
| WIDS rules and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **Version checks:** compare reported OS, driver and AP firmware versions against the vendor advisories; script the comparison from MDM and controller exports.
- **Config checks:** controller export shows no TKIP, PMF set, FT disabled where required; on hostapd, `grep -E 'rsn_pairwise|ieee80211w|ocv|wpa_disable_eapol_key_retries' /etc/hostapd/hostapd.conf`.
- **Lab testing:** in an isolated RF lab or shielded box, use the researchers' published test tools for KRACK and FragAttacks against your own sample devices to confirm patched behavior before broad rollout (authorized, in scope).
- **Upper-layer checks:** confirm with a scan that internal services require TLS and that managed clients use encrypted DNS.

## 8. Detection and monitoring

**Log sources:** WIDS/WIPS (controller-integrated or overlay sensors), AP and controller syslog, hostapd logs, MDM compliance reports.

**Key signals:**
- An AP advertising your SSID and BSSID on a different channel (multi-channel MitM, a prerequisite for both families).
- Repeated EAPOL-Key message 3 retransmissions to one client, or unexpected group-key handshakes.
- Plaintext data frames or malformed fragments on a protected BSS.

```kql
// Placeholder table: WirelessIDS_CL from your WIDS syslog connector
WirelessIDS_CL
| where AlertType_s in ("AP impersonation", "Channel-based MitM", "Spoofed BSSID")
| summarize Alerts = count(), Channels = make_set(Channel_d) by BSSID_s, SSID_s, bin(TimeGenerated, 15m)
| where Alerts > 3 or array_length(Channels) > 1
```

**Expected false positives:** neighboring networks reusing a common SSID, AP channel changes by radio resource management, and lossy links that legitimately retransmit handshake messages.

## 9. Incident response playbook

1. **Triage:** confirm the WIDS alert (BSSID, channel, location), check whether the impersonated BSSID belongs to you, and identify associated clients.
2. **Contain:** locate the transmitter with sensor triangulation; enable WIPS containment only where legally permitted; move affected users to wired or VPN.
3. **Scope:** list clients that were associated during the window and their patch status; review DNS and proxy logs for redirections or injected traffic.
4. **Eradicate:** patch the vulnerable clients or APs involved; remove TKIP and disable FT if they were the vector.
5. **Recover:** rotate credentials that may have crossed in cleartext; re-image IoT devices if injected traffic reached them.
6. **Lessons learned:** close inventory gaps, shorten firmware patch SLAs, and extend segmentation for unpatchable devices.

## 10. Implementation checklist

- [ ] Wi-Fi device inventory with chipset, driver and firmware versions
- [ ] Client OS and driver updates covering KRACK and FragAttacks deployed
- [ ] AP and controller firmware patched, including the 802.11r FT fix
- [ ] TKIP and WEP removed from every SSID
- [ ] PMF and operating channel validation enabled where supported
- [ ] `wpa_disable_eapol_key_retries=1` set where unpatched clients remain
- [ ] FT disabled on SSIDs with unpatchable APs
- [ ] Unpatchable IoT isolated on its own SSID/VLAN with default-deny ACLs
- [ ] TLS, encrypted DNS and always-on VPN enforced on managed clients
- [ ] MDM compliance blocks unpatched clients
- [ ] WIDS alerts for multi-channel AP clones and handshake anomalies
- [ ] Lab verification of patched behavior on sample devices

## 11. References

- Vanhoef and Piessens, "Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2" (ACM CCS 2017)
- Vanhoef, "Fragment and Forge: Breaking Wi-Fi Through Frame Aggregation and Fragmentation" (USENIX Security 2021)
- Wi-Fi Alliance security updates on KRACK (2017) and FragAttacks (2021)
- CERT/CC Vulnerability Note VU#228519 (KRACK)
- IEEE 802.11-2020 (Protected Management Frames, Operating Channel Validation)
- hostapd and wpa_supplicant security advisories and `hostapd.conf` reference
- NIST SP 800-153 — Guidelines for Securing Wireless Local Area Networks
