# PMKID attack

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Weak password policy](../09-authentication-session/19-weak-password-policy.md), [WPA3 Dragonblood](../13-wireless/10-wpa3-dragonblood.md), [Rogue network implants / drop boxes](../27-physical-security/04-rogue-network-implants-drop-boxes.md)
> **Standards:** CWE-521 (Weak Password Requirements) / CWE-916 (Use of Password Hash With Insufficient Computational Effort) / MITRE ATT&CK T1110.002 (Brute Force: Password Cracking) / T1040 (Network Sniffing)

## 1. Summary

The PMKID attack, published in 2018 by the hashcat project, recovers a value from a WPA/WPA2-Personal access point that can be cracked offline to reveal the pre-shared key. Unlike classic handshake capture it needs no connected client and no deauthentication: a single association attempt to the AP can be enough. Any SSID protected by a guessable passphrase is effectively exposed to anyone who drives past. The control that matters most is removing guessable PSKs: move to WPA3-SAE or 802.1X, and where WPA2-PSK must remain use a long random passphrase that is rotated.

## 2. How the attack works

To speed up roaming, WPA2 supports PMK caching. The AP can include a PMK identifier (PMKID) in the RSN information element of the first EAPOL-Key message of the 4-way handshake. The PMKID is computed as an HMAC-SHA1 over the fixed label "PMK Name", the AP MAC address and the client MAC address, keyed with the PMK. In WPA2-Personal the PMK is derived directly from the passphrase and SSID with PBKDF2 (4096 iterations of HMAC-SHA1).

Every input except the passphrase is public. An attacker who obtains one PMKID can therefore guess passphrases offline: derive the PMK for each guess, compute the PMKID and compare. No further radio contact is needed and the AP sees nothing more.

- **Clientless.** The attacker associates to the AP itself, so no legitimate client needs to be present and no deauthentication flood is needed, which removes the most visible signal of classic handshake capture.
- **Scope.** Only APs that include the PMKID KDE in message 1 are affected; many consumer routers and some enterprise APs did, especially with roaming features enabled. Vendors have since changed behavior on some models.
- **Why the password is the whole story.** PBKDF2 with 4096 iterations is cheap for GPUs. Short, dictionary-based or pattern-based passphrases fall quickly; a long random passphrase is not practically crackable.
- **Not affected:** WPA2/WPA3-Enterprise (the PMK comes from a per-session EAP exchange, not the passphrase) and WPA3-SAE (the PMK is not derivable from an offline guess).

**Real-world context.** The technique made PSK auditing trivial and is widely used by penetration testers and attackers alike. Shared PSKs printed on office walls, reused across sites and never rotated are a common finding, and a recovered PSK grants network access and enables decryption of captured WPA2-Personal traffic.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker in range of AP"] --> B["Association attempt to AP"]
    B --> C["AP sends EAPOL message 1 with PMKID"]
    C --> D["PMKID taken offline"]
    D --> E["Offline passphrase guessing"]
    E --> F["PSK recovered, network joined"]
    F --> G["Lateral movement or traffic decryption"]
    S["WPA3-SAE or 802.1X"] -.blocks.-> C
    V["Vendor firmware omitting PMKID for PSK"] -.blocks.-> C
    P["Long random PSK, rotated"] -.blocks.-> E
    N["NAC and segmentation for PSK SSIDs"] -.blocks.-> G
    B --> D1["WIDS: incomplete handshakes from unknown MACs"]
    F --> D2["NAC: unknown device on PSK SSID"]
```

## 4. Threat model

- **Preconditions:** an SSID using WPA/WPA2-Personal (PSK); an AP that includes the PMKID in EAPOL message 1; a passphrase that is within reach of dictionary, rule-based or brute-force guessing; attacker within radio range for a few seconds.
- **Assets at risk / impact:** network access to whatever the PSK SSID reaches (often the same VLAN as staff devices or IoT); decryption of captured WPA2-Personal traffic with the recovered PSK; reuse of the PSK on other sites or systems.
- **Affected environments:** small offices, branches and retail sites using PSK; guest and IoT SSIDs; consumer routers used by remote workers; warehouse and scanner SSIDs that cannot do 802.1X.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | WPA2/WPA3-Enterprise (802.1X with EAP-TLS) for corporate SSIDs | Prevent | P1 |
| Authentication | WPA3-SAE for PSK-style SSIDs, transition mode only temporarily | Prevent | P1 |
| Secret | PSK of at least 20 random characters, unique per site, rotated | Prevent | P1 |
| Secret | Per-device or per-group PSK (vendor "private PSK" features) | Prevent | P2 |
| Infrastructure | AP firmware that does not include the PMKID in message 1 for PSK SSIDs | Prevent | P2 |
| Network | PSK SSIDs on isolated VLANs with default-deny ACLs | Prevent | P1 |
| Network | NAC device profiling on PSK SSIDs | Detect | P2 |
| Monitoring | WIDS for repeated associations that never complete the handshake | Detect | P3 |
| Response | PSK rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every SSID from controllers and standalone APs; list authentication mode (PSK, SAE, 802.1X), cipher and VLAN.
- For each PSK SSID record passphrase length, age, how it is distributed and whether it is reused at other sites.
- Check AP vendor advisories and documentation for PMKID behavior on PSK SSIDs and whether a firmware change or setting disables it.
- With written authorization, run an internal audit that checks whether each PSK would survive a standard wordlist plus rules (done by the security team, offline, against PMKIDs from your own APs).

### Phase 2 — Implement

1. **Move corporate SSIDs to 802.1X.** Use EAP-TLS with device certificates issued through MDM, and enforce server certificate validation in the Wi-Fi profile.
2. **Use WPA3-SAE where a shared secret is unavoidable.** On hostapd:

```ini
# /etc/hostapd/hostapd.conf (excerpt) - WPA3-Personal only
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_pwe=2
sae_groups=19 20
sae_password=<long-random-secret-from-vault>
```

3. **Harden remaining WPA2-PSK SSIDs.** Generate the passphrase from a CSPRNG, store it in the password vault, make it unique per site and rotate on a schedule and when staff leave.

```bash
# Generate a 24-character random passphrase (letters and digits)
python3 -c "import secrets,string; a=string.ascii_letters+string.digits; print(''.join(secrets.choice(a) for _ in range(24)))"
```

4. **Reduce PMKID exposure.** Apply AP firmware that omits the PMKID for PSK networks where the vendor offers it. On hostapd-based APs, disable PMKSA caching on PSK SSIDs that do not need fast roaming with `disable_pmksa_caching=1` and `okc=0`, then verify the behavior in the lab, since the effect depends on version.
5. **Use per-device PSKs** (vendor features such as identity PSK / multi-PSK) for scanners and IoT so one recovered key does not expose every device and can be revoked alone.
6. **Contain the blast radius.** Map PSK SSIDs to dedicated VLANs with ACLs, and enable NAC profiling so unknown device types are quarantined.

### Phase 3 — Roll out

- **Pilot:** one site moves corporate devices to 802.1X and the PSK SSID to WPA3-SAE transition mode; track connection failures by device type.
- **Broad:** migrate site by site; publish new PSKs only through the vault or MDM profiles, never on signage.
- **Enforce:** remove WPA2-only mode from SAE SSIDs once legacy clients are retired; set a PSK rotation SLA.
- **Compatibility risks:** older clients and IoT may not support SAE or PMF; disabling PMKSA caching can slow roaming. **Rollback:** keep transition mode available per SSID, and keep the previous SSID config export.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SSID inventory and PSK audit | Network engineering / security | S |
| 802.1X with EAP-TLS rollout | Network and identity teams | L |
| WPA3-SAE migration | Network engineering | M |
| PSK vaulting and rotation process | IT operations | S |
| NAC and VLAN segmentation | Network engineering | M |

## 7. Verification and testing

- **Config checks:** controller exports show no WPA2-PSK on corporate SSIDs; SAE SSIDs show PMF required.
- **Passphrase checks:** the vault shows PSK length ≥ 20, unique per site, last rotation within policy.
- **PMKID exposure:** in a lab, inspect EAPOL message 1 from each AP model with a protocol analyzer and confirm whether the RSN PMKID field is present after the firmware or config change.
- **Audit:** an authorized, in-scope internal assessment confirms that current PSKs are not recovered with standard wordlists and rules.
- **NAC:** joining the PSK SSID with an unprofiled test device lands it in quarantine.

## 8. Detection and monitoring

**Log sources:** WIDS/WIPS sensors, controller and AP syslog (association and authentication events), NAC and DHCP logs.

**Key signals:**
- Association attempts from unknown or randomized MACs that receive EAPOL message 1 but never send message 2.
- Many such attempts across multiple SSIDs or APs in a short time.
- New, unprofiled devices joining a PSK SSID after such activity.

```spl
index=wireless sourcetype=controller_syslog event_type=assoc_success
| join type=left client_mac [ search index=wireless sourcetype=controller_syslog event_type=4way_complete | eval done=1 ]
| where isnull(done)
| bin _time span=10m
| stats dc(client_mac) AS macs dc(ap_name) AS aps BY _time, ssid
| where macs > 10
```

*(Index, sourcetype and field names are placeholders; map them to your controller's log schema.)*

**Expected false positives:** clients with a wrong saved password, devices roaming at cell edges, and phones probing with randomized MACs. The attack itself can be nearly silent, so prevention matters far more than detection.

## 9. Incident response playbook

1. **Triage:** confirm unexplained handshake-incomplete bursts or unknown devices on a PSK SSID; identify sites and SSIDs.
2. **Contain:** quarantine unknown devices via NAC; if compromise of the PSK is suspected, rotate it immediately.
3. **Scope:** review DHCP, NAC and firewall logs for devices that joined with the PSK and what they reached.
4. **Eradicate:** rotate the PSK (and any place it was reused), remove unknown devices, and review the SSID for 802.1X or SAE migration.
5. **Recover:** redistribute the new PSK through MDM or the vault; confirm legitimate devices reconnect.
6. **Lessons learned:** accelerate migration away from PSK, adopt per-device PSKs and tighten VLAN ACLs.

## 10. Implementation checklist

- [ ] Inventory of all SSIDs with authentication mode and VLAN
- [ ] Corporate SSIDs on 802.1X with EAP-TLS and server certificate validation
- [ ] Remaining shared-secret SSIDs on WPA3-SAE with PMF required
- [ ] Any WPA2-PSK passphrase ≥ 20 random characters, unique per site
- [ ] PSKs stored in the vault and rotated on schedule and on staff exit
- [ ] AP firmware or settings reviewed for PMKID behavior on PSK SSIDs
- [ ] Per-device PSKs for IoT and scanners where supported
- [ ] PSK SSIDs isolated on VLANs with default-deny ACLs
- [ ] NAC profiling quarantines unknown devices
- [ ] WIDS alert for incomplete-handshake bursts
- [ ] PSK rotation runbook tested

## 11. References

- hashcat project announcement of the PMKID-based WPA/WPA2 attack (2018)
- IEEE 802.11-2020 — RSNA key management and PMKSA caching
- Wi-Fi Alliance WPA3 Specification and WPA3 Security Considerations
- NIST SP 800-153 — Guidelines for Securing Wireless Local Area Networks
- NIST SP 800-63B — Digital Identity Guidelines (memorized secret strength)
- CIS Controls v8 — Control 12 (Network Infrastructure Management)
- hostapd `hostapd.conf` reference (SAE, PMF and PMKSA caching options)
