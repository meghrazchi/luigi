# WPA3 Dragonblood

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** Medium · **Related:** [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [PMKID attack](../13-wireless/08-pmkid-attack.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [KRACK and FragAttacks](../13-wireless/07-krack-and-fragattacks.md)
> **Standards:** CWE-208 (Observable Timing Discrepancy) / CWE-757 (Selection of Less-Secure Algorithm During Negotiation) / CWE-400 (Uncontrolled Resource Consumption) / MITRE ATT&CK T1110.002 (Brute Force: Password Cracking)

## 1. Summary

Dragonblood is a set of weaknesses in WPA3-Personal's Simultaneous Authentication of Equals (SAE, the "Dragonfly" handshake) and in EAP-pwd, published by Mathy Vanhoef and Eyal Ronen in 2019. Downgrade attacks push clients back to WPA2 in transition mode, side channels in the password-to-curve-point conversion leak information that enables offline password partitioning, and the costly handshake can be abused for denial of service. Patched implementations and the later hash-to-element (H2E) method close the side channels. The control that matters most is running patched SAE with H2E, strong groups and PMF required, and leaving WPA2/WPA3 transition mode as soon as clients allow.

## 2. How the attack works

SAE replaces the WPA2 4-way handshake's password-derived PMK with a password-authenticated key exchange, which is meant to make offline dictionary attacks impossible. Dragonblood showed several ways the original design and implementations fell short.

- **Transition-mode downgrade.** In WPA3-SAE transition mode an SSID accepts both WPA2-PSK and SAE with the same password. A rogue AP advertising only WPA2 can get a WPA3-capable client to start a WPA2 handshake, capturing enough to run an offline dictionary attack on the shared password.
- **Security group downgrade.** SAE lets peers negotiate an elliptic or finite-field group. Forged rejections can push a client to a weaker group the AP still offers.
- **Timing side channel (CVE-2019-9494 family).** The original "hunting and pecking" conversion of a password into a group element loops a password-dependent number of times. With MODP groups and Brainpool curves, response timing leaks information about the password.
- **Cache side channel (CVE-2019-9494 for SAE, CVE-2019-9495 for EAP-pwd).** An attacker able to run unprivileged code on the victim device observes memory-access patterns of the same loop. Leaks from several handshakes allow partitioning a dictionary offline, so the password can be recovered cheaply.
- **Denial of service.** SAE commit processing is expensive. A flood of forged commit frames can exhaust AP CPU; the anti-clogging token mechanism mitigates this only partly.
- **Implementation bugs.** hostapd/wpa_supplicant fixes covered SAE confirm-state handling (CVE-2019-9496) and EAP-pwd reflection and missing commit validation (CVE-2019-9497, CVE-2019-9498, CVE-2019-9499). A follow-up timing leak in the Brainpool fix was later tracked as CVE-2019-13377.

**Fixes and the standard's response.** Vendors patched constant-time behavior in 2019 (hostapd/wpa_supplicant 2.8 and later). The IEEE 802.11 working group and Wi-Fi Alliance then added hash-to-element (H2E), which derives the group element deterministically without a password-dependent loop, plus "transition disable" signaling so that a network can tell clients to stop accepting WPA2.

**Why it matters.** WPA3 is often deployed in transition mode for years. As long as WPA2 remains on an SSID with the same password, WPA3 clients can be downgraded and the password is as exposed as under WPA2.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker in range"] --> B["Rogue AP or forged SAE frames"]
    B --> C1["Client downgraded to WPA2 handshake"]
    B --> C2["Client pushed to weak SAE group"]
    B --> C3["Side channel observed during SAE"]
    B --> C4["Commit flood against AP"]
    C1 --> D["Offline dictionary or partitioning attack"]
    C2 --> D
    C3 --> D
    D --> E["Password recovered, network joined"]
    C4 --> F["AP CPU exhaustion, outage"]
    T["WPA3-only SSID or transition_disable"] -.blocks.-> C1
    G["sae_groups restricted to 19 20 21"] -.blocks.-> C2
    H["Patched SAE with H2E sae_pwe"] -.blocks.-> C3
    AC["Anti-clogging threshold and rate limits"] -.blocks.-> C4
    P["Long random password"] -.blocks.-> D
    B --> DET["WIDS: SSID advertised with weaker security"]
```

## 4. Threat model

- **Preconditions:** WPA3-Personal (SAE) or EAP-pwd in use; for downgrade, an SSID in WPA2/WPA3 transition mode or clients without transition-disable support; for side channels, unpatched implementations and, for cache attacks, attacker code running on the victim device; attacker within radio range.
- **Assets at risk / impact:** the network password and therefore network access; traffic of WPA2-downgraded clients; AP availability under commit floods.
- **Affected environments:** WPA3-Personal APs and clients from 2018–2019 without patches, hostapd/wpa_supplicant before 2.8, FreeRADIUS and other EAP-pwd servers, transition-mode SSIDs on any vendor.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Infrastructure | AP/controller firmware and client OS with Dragonblood fixes | Prevent | P1 |
| Infrastructure | SAE hash-to-element (`sae_pwe=1` H2E only, or `2` both during migration) | Prevent | P1 |
| Infrastructure | Restrict groups to NIST elliptic curves (`sae_groups=19 20 21`) | Prevent | P1 |
| Infrastructure | WPA3-only SSIDs; `transition_disable` signaling during migration | Prevent | P1 |
| Infrastructure | PMF required (`ieee80211w=2`, `sae_require_mfp=1`) | Prevent | P1 |
| Infrastructure | Anti-clogging threshold and controller rate limits for SAE commits | Prevent | P2 |
| Secret | Long random SAE password, unique per site | Prevent | P2 |
| Authentication | Prefer 802.1X EAP-TLS over EAP-pwd for enterprise | Prevent | P2 |
| Monitoring | WIDS for downgraded SSID impersonation and commit floods | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every SSID using SAE or transition mode, the AP firmware versions and the client population that still needs WPA2.
- Check vendor advisories for Dragonblood and for H2E support on APs and client chipsets.
- On hostapd-based systems record `hostapd -v` and the current `sae_groups`, `sae_pwe`, `ieee80211w` and `wpa_key_mgmt` values.
- Find any RADIUS deployment offering EAP-pwd and confirm its version.

### Phase 2 — Implement

1. **Patch.** Upgrade AP firmware, hostapd/wpa_supplicant (2.8 or later; current releases include later fixes) and client OS/driver to versions with the Dragonblood and CVE-2019-13377 fixes.
2. **Configure SAE securely (WPA3-only SSID):**

```ini
# /etc/hostapd/hostapd.conf (excerpt) - WPA3-Personal only
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_require_mfp=1
# 1 = hash-to-element only, 2 = both H2E and hunting-and-pecking
sae_pwe=1
sae_groups=19 20 21
sae_anti_clogging_threshold=5
sae_password=<long-random-secret-from-vault>
```

3. **If transition mode is unavoidable,** keep it time-boxed, use `sae_pwe=2`, set PMF to optional for WPA2 clients, and signal transition disable so WPA3-capable clients that have connected once refuse WPA2 afterwards:

```ini
# Transition mode excerpt - temporary
wpa_key_mgmt=WPA-PSK SAE
ieee80211w=1
sae_pwe=2
# Bit 0x01: WPA3-Personal transition disable
transition_disable=0x01
```

4. **Separate legacy clients.** Rather than long-lived transition mode, place WPA2-only devices on their own SSID with a different password and a restricted VLAN.
5. **Client side (Linux wpa_supplicant):** enable H2E and require PMF for SAE profiles.

```ini
# /etc/wpa_supplicant/wpa_supplicant.conf (excerpt)
sae_pwe=2
network={
    ssid="Example-WPA3"
    key_mgmt=SAE
    ieee80211w=2
    sae_password="<from-vault>"
}
```

6. **Enterprise:** replace EAP-pwd with EAP-TLS, or patch the RADIUS server and restrict EAP-pwd groups.

### Phase 3 — Roll out

- **Pilot:** enable `sae_pwe=2` and restricted groups on one SSID; verify that each client model still connects and which ones negotiate H2E.
- **Broad:** move SSIDs to WPA3-only as legacy clients are retired; move stragglers to the legacy SSID.
- **Enforce:** `sae_pwe=1` (H2E only) once all clients support it; transition mode removed.
- **Compatibility risks:** older WPA3 clients may not support H2E or group 20/21; some IoT lacks PMF. **Rollback:** revert per SSID to `sae_pwe=2` or transition mode from the saved config export.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Firmware and client patching | Network engineering / endpoint management | M |
| SAE configuration hardening | Network engineering | S |
| Legacy SSID separation | Network engineering | M |
| EAP-pwd retirement | Identity / RADIUS team | M |
| WIDS rules | SOC / wireless team | S |

## 7. Verification and testing

- **Config:** `grep -E 'sae_pwe|sae_groups|ieee80211w|transition_disable|wpa_key_mgmt' /etc/hostapd/hostapd.conf`, or the equivalent controller export, matches the standard.
- **Beacon check:** in a lab capture of your own AP, the RSN element shows SAE only (no PSK AKM) and PMF required on WPA3-only SSIDs, and the RSN Extension element indicates H2E support.
- **Client check:** `wpa_cli status` on a Linux test client shows `key_mgmt=SAE`; the AP log shows the negotiated group.
- **Lab testing:** authorized, in-scope tests in an isolated lab using vendor-provided or certification test plans confirm that clients refuse a WPA2-only impersonation after transition disable has been received.

## 8. Detection and monitoring

**Log sources:** WIDS/WIPS sensors, AP/controller syslog, hostapd logs, RADIUS logs.

**Key signals:**
- An AP advertising a corporate WPA3 SSID with WPA2-only security (downgrade setup).
- A burst of SAE commit frames from many MACs to one AP, or anti-clogging tokens being issued constantly.
- WPA3-capable clients unexpectedly connecting with WPA2-PSK on a transition SSID.

```spl
index=wireless sourcetype=wids_alerts
  (alert_type="SSID security mismatch" OR alert_type="SAE commit flood")
| stats count values(bssid) AS bssids values(security) AS security BY ssid, sensor, alert_type
| where count > 0
```

*(Index, sourcetype and alert names are placeholders; map them to your WIDS vendor's alert catalog.)*

**Expected false positives:** neighboring networks reusing a generic SSID name with different security, roaming storms after an outage, and client firmware bugs that retry SAE aggressively.

## 9. Incident response playbook

1. **Triage:** confirm the mismatch or flood alert; identify the transmitter location and affected SSID.
2. **Contain:** for floods, apply controller rate limits or temporarily move clients to another band; for a downgrade AP, locate and remove it and switch the SSID to WPA3-only if possible.
3. **Scope:** list clients that connected with WPA2 during the window; assume the password may be exposed if downgrades succeeded.
4. **Eradicate:** rotate the SAE password; apply pending firmware fixes.
5. **Recover:** redistribute the new password via MDM; confirm clients reconnect with SAE and H2E.
6. **Lessons learned:** set an end date for transition mode and track legacy client retirement.

## 10. Implementation checklist

- [ ] AP, controller, client and RADIUS software patched for Dragonblood and CVE-2019-13377
- [ ] `sae_pwe` set to H2E (1) or both (2) during migration
- [ ] `sae_groups=19 20 21`, no MODP or Brainpool groups
- [ ] PMF required on WPA3-only SSIDs
- [ ] Transition mode time-boxed with `transition_disable` enabled
- [ ] Legacy WPA2 devices on a separate SSID and VLAN with a different password
- [ ] Anti-clogging threshold and commit rate limits set
- [ ] EAP-pwd replaced by EAP-TLS or patched and restricted
- [ ] WIDS alerts for security mismatch and commit floods
- [ ] SAE password random, long and stored in the vault

## 11. References

- Vanhoef and Ronen, "Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd" (IEEE S&P 2020)
- Wi-Fi Alliance WPA3 Specification and WPA3 Security Considerations
- IEEE 802.11-2020 — SAE and hash-to-element
- RFC 7664 — Dragonfly Key Exchange
- RFC 5931 — Extensible Authentication Protocol (EAP) Authentication Using Only a Password (EAP-pwd)
- hostapd/wpa_supplicant 2019 security advisories (SAE and EAP-pwd)
- NIST SP 800-153 — Guidelines for Securing Wireless Local Area Networks
