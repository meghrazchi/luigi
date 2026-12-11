# WPA/WPA2 handshake cracking

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [Wi-Fi deauthentication](../13-wireless/02-wi-fi-deauthentication.md), [WPS PIN attack](../13-wireless/04-wps-pin-attack.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md)
> **Standards:** CWE-521 (Weak Password Requirements) / CWE-916 / MITRE ATT&CK T1110.002 (Brute Force: Password Cracking) / T1040 (Network Sniffing)

## 1. Summary

On WPA/WPA2-Personal networks, anyone in range can capture the 4-way handshake (passively, or by forcing a reconnect) and then guess the passphrase offline at GPU speed with no further interaction with the network. Weak or reused pre-shared keys fall quickly, and one leaked PSK exposes everyone on the SSID. The control that matters most is to remove the shared key: use 802.1X/EAP-TLS for corporate SSIDs, and WPA3-SAE (which resists offline guessing) or per-device PSKs elsewhere.

## 2. How the attack works

The attacker captures the WPA/WPA2 4-way handshake, either by waiting passively for a client to join or by forcing a reconnect with forged deauthentication frames. The handshake contains values derived from the passphrase, so the attacker can test candidate passphrases offline with wordlists and GPUs, without any further interaction with the network and without triggering lockouts. Weak pre-shared keys fall in minutes to hours. Some APs additionally expose a PMKID that allows the same offline guessing without any client present. Once the PSK is recovered, the attacker can join the network and decrypt captured traffic from other clients on WPA2-Personal.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker in range of WPA2-PSK SSID"] --> A2["Forces reconnect with forged deauth"]
    A1 --> A3["Passively captures handshake or PMKID"]
    A2 --> A3
    A3 --> A4["Offline passphrase guessing on GPUs"]
    A4 --> A5["PSK recovered, attacker joins network"]
    A5 --> A6["Lateral movement or traffic decryption"]
    C1["PMF required"] -.blocks.-> A2
    C2["802.1X EAP-TLS: no shared key exists"] -.blocks.-> A3
    C3["WPA3-SAE resists offline guessing"] -.blocks.-> A4
    C4["Random 20+ char PSK or per-device PSK"] -.blocks.-> A4
    C5["Guest and IoT VLAN isolation, internet-only ACLs"] -.blocks.-> A6
    D1["Detect: WIDS deauth alarms"] -.monitors.-> A2
    D2["Detect: PSK association from MAC not in inventory"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** WPA/WPA2-Personal with a guessable passphrase; attacker in radio range at least once while a client connects (or PMKID exposed); no PMF to stop forced reconnections.
- **Assets at risk / impact:** network access to whatever the SSID reaches, confidentiality of traffic of other clients on the same PSK, lateral movement to internal systems.
- **Affected environments:** small offices, branch sites, IoT/OT SSIDs, guest Wi-Fi, home networks of remote workers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | WPA2/WPA3-Enterprise (802.1X/EAP-TLS) for corporate SSIDs | Prevent | P1 |
| Authentication | WPA3-SAE where PSK unavoidable | Prevent | P1 |
| Key quality | Random passphrase of at least 20 characters, or per-device/identity PSK (iPSK, MPSK, DPSK) | Prevent | P1 |
| Segmentation | Guest/IoT on isolated VLANs with client isolation and internet-only ACLs | Prevent | P1 |
| Key mgmt | PSKs in a secrets manager; rotate on schedule and on staff departure | Prevent | P2 |
| Radio | PMF required to hinder forced reconnects | Prevent | P2 |
| Monitoring | WIDS deauth alarms; unknown MACs on PSK SSIDs | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all SSIDs and their AKM (PSK, SAE, 802.1X); for PSK SSIDs, record passphrase length/age, who knows it, and what VLAN it maps to.
- Check whether PSKs appear in documentation, tickets or printed signs.
- Identify devices that cannot do 802.1X or SAE (printers, IoT) and size per-device PSK needs.

### Phase 2 — Implement

1. **Corporate SSIDs on 802.1X/EAP-TLS** so there is no shared key to crack.

```ini
# hostapd.conf — WPA2/3-Enterprise
wpa=2
wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256
ieee8021x=1
auth_server_addr=10.0.0.10
auth_server_port=1812
auth_server_shared_secret=<from-secret-store>
ieee80211w=1
```

2. **Where PSK is unavoidable**, use WPA3-SAE with a random passphrase of at least 20 characters, or per-device/identity PSKs (Cisco iPSK, Aruba MPSK, Ruckus DPSK) so one leak does not expose everyone.

```bash
# Generate a random 24-character passphrase and store it in the secrets manager
PSK=$(python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(24)))')
vault kv put secret/wifi/guest psk="$PSK" rotated_at="$(date -u +%FT%TZ)"
unset PSK
```

3. **Segment guest and IoT** SSIDs onto isolated VLANs with client isolation and internet-only ACLs.

```text
! Example ACL for guest VLAN: internet only
ip access-list extended GUEST-INTERNET-ONLY
 permit udp any host 10.0.0.53 eq domain
 deny   ip any 10.0.0.0 0.255.255.255
 deny   ip any 172.16.0.0 0.15.255.255
 deny   ip any 192.168.0.0 0.0.255.255
 permit ip any any
```

4. **Key management.** Store PSKs in a secrets manager; rotate guest keys on a schedule and all PSKs when staff with access leave.
5. **PMF** set to at least optional (required where clients support it) to hinder forced reconnects.

### Phase 3 — Roll out

- **Pilot:** one branch migrates its corporate SSID to EAP-TLS and IoT to per-device PSK.
- **Broad:** migrate all sites; deprecate shared PSKs for corporate access.
- **Enforce:** policy that no corporate SSID uses a shared PSK; guest PSK rotation automated.
- **Compatibility risks:** older devices lack SAE or 802.1X; WPA3 transition mode keeps WPA2-PSK handshakes crackable for legacy clients. Rollback: keep a time-boxed legacy SSID with a strong random PSK on an isolated VLAN.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| 802.1X/EAP-TLS migration | Wireless + identity teams | L |
| Per-device PSK for IoT | Network engineer | M |
| Guest/IoT VLAN isolation | Network engineer | S |
| PSK storage and rotation | IT operations | S |

## 7. Verification and testing

- Audit SSID configurations on the controller for AKM type (802.1X or SAE) and PMF state.
- Confirm VLAN isolation for guest SSIDs with an authorized connectivity test: from a guest client, internal ranges must be unreachable while internet access works.
- Confirm PSK length and last-rotation date from the secrets manager metadata.
- Authorized, in-scope assessment may test PSK strength against a policy wordlist using only handshakes captured on your own network with written approval.

```bash
# Authorized guest-isolation check run from a test client on the guest SSID
for h in 10.0.0.1 10.10.20.5 172.16.0.10; do
  timeout 3 bash -c "</dev/tcp/$h/443" 2>/dev/null && echo "FAIL: $h reachable" || echo "ok: $h blocked"
done
```

## 8. Detection and monitoring

- **Log sources:** WIDS/WIPS alarms, controller association logs, DHCP logs, NAC/asset inventory.
- **Key signals:** WIDS deauth alarms (often used to force handshakes), successful PSK associations from MAC addresses not in the asset inventory, repeated association failures.

```kusto
// KQL: successful associations on PSK SSIDs from MACs not in asset inventory
WlanAssoc_CL
| where AuthType_s == "PSK" and Result_s == "success"
| join kind=leftanti (AssetInventory_CL | project ClientMac_s = Mac_s) on ClientMac_s
| summarize FirstSeen=min(TimeGenerated), APs=make_set(AP_s) by ClientMac_s, SSID_s
```

- **Expected false positives:** randomized MAC addresses on phones (use per-device PSK identity rather than MAC where possible), new legitimate devices not yet inventoried.

## 9. Incident response playbook

1. **Triage:** determine which SSID and PSK may be compromised and what the VLAN can reach.
2. **Contain:** rotate the PSK immediately; block unknown MACs; for per-device PSK, revoke the specific key.
3. **Eradicate:** investigate unknown devices on the VLAN; check for lateral movement from the wireless segment.
4. **Recover:** redistribute the new key through managed channels; confirm only known devices reconnect.
5. **Lessons learned:** prioritize migration of that SSID to 802.1X or SAE; tighten segmentation.

## 10. Implementation checklist

- [ ] SSID inventory with AKM and PSK age/length
- [ ] Corporate SSIDs use 802.1X/EAP-TLS
- [ ] PSK SSIDs use WPA3-SAE where clients support it
- [ ] PSKs are random and at least 20 characters, or per-device PSKs
- [ ] PSKs stored in a secrets manager; rotation schedule defined
- [ ] PSK rotation triggered on staff departure
- [ ] Guest/IoT VLANs isolated with internet-only ACLs and client isolation
- [ ] PMF enabled (required where possible)
- [ ] Alerts on deauth floods and unknown devices on PSK SSIDs

## 11. References

- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- NIST SP 800-97, Establishing Wireless Robust Security Networks
- Wi-Fi Alliance WPA3 Specification (SAE)
- IEEE 802.11-2020
- CIS Controls v8, Controls 12 and 13
