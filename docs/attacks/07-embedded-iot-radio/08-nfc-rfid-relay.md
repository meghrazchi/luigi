# NFC / RFID relay

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [RF replay / jamming / signal injection](../07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [Tailgating / impersonation](../12-social-engineering/10-tailgating-impersonation.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** CWE-294 (Authentication Bypass by Capture-replay) / CWE-290 (Authentication Bypass by Spoofing) / ISO/IEC 14443 / EMV Contactless specifications

## 1. Summary

Contactless cards and keys answer any reader in range. In a relay attack two attacker devices bridge the distance — one near the victim's card or fob, one near the real reader or car — forwarding the legitimate exchange in real time, so the system believes the credential is present. No cloning or cryptographic break is needed, only low-latency forwarding. The control that matters most is proving physical proximity (distance bounding / UWB secure ranging, tight reader timeouts) and requiring explicit user intent for high-value actions.

## 2. How the attack works

Relay defeats the assumption that proximity equals intent. One device is held near the victim's card, phone or key fob; the other is near the genuine reader. The devices forward each message of the exchange as it happens, so the cryptography completes successfully. It has been used against contactless payments and keyless-entry cars, relaying a key fob inside a house to the car parked outside. Legacy credentials (125 kHz prox, MIFARE Classic) are additionally clonable, which makes the problem worse, but relay works even against strong cryptography.

## 3. Attack and defense diagram

```mermaid
sequenceDiagram
    participant V as Victim card or fob
    participant L as Attacker leech device
    participant G as Attacker ghost device
    participant R as Genuine reader or car
    R->>G: Challenge
    G->>L: Forward challenge over fast link
    L->>V: Challenge
    V->>L: Valid response
    L->>G: Forward response
    G->>R: Response arrives late
    Note over R: Defense: distance bounding or UWB ranging rejects added latency
    Note over V: Defense: motion-sleep fob, Faraday pouch, user intent required
```

```mermaid
flowchart TD
    A1["Leech device near victim credential"] --> A2["Ghost device near reader"]
    A2 --> A3["Real-time forwarding of exchange"]
    A3 --> A4["Door opens, car unlocks or payment approved"]
    C1["Faraday pouch and motion-sleep fobs"] -.blocks.-> A1
    C2["Distance bounding, RRP, UWB secure ranging"] -.blocks.-> A3
    C3["Tight reader response timeouts"] -.blocks.-> A3
    C4["PIN, biometric or device unlock for high value"] -.blocks.-> A4
    D1["Detect: badge use while holder is elsewhere"] -.monitors.-> A4
    D2["Detect: unlock without UWB ranging in telematics"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** attacker can get close to the victim's credential (crowds, outside a house) and to the reader; system relies on proximity alone without distance verification or user intent.
- **Assets at risk / impact:** physical access to buildings and secure areas, vehicle theft, fraudulent contactless payments.
- **Affected environments:** access-control badges (13.56 MHz and 125 kHz), passive keyless entry vehicles, EMV contactless cards and mobile wallets, transit systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Payments | EMV relay-resistance protocol (for example Mastercard RRP) kernels; CDCVM and contactless limits | Prevent | P1 |
| Credentials | Replace 125 kHz prox and MIFARE Classic with DESFire/Plus EV-series or equivalent | Prevent | P1 |
| Credentials | Proximity check / distance bounding where supported | Prevent | P2 |
| Reader–controller | OSDP v2 Secure Channel | Prevent | P1 |
| Reader | Tight response timeouts; PIN/biometric at high-security doors | Prevent | P1 |
| Vehicles | UWB (IEEE 802.15.4z) secure ranging, CCC Digital Key 3.0; motion-sleep fobs; Faraday pouches | Prevent | P1 |
| Monitoring | Correlate access logs with presence and travel; telematics anomalies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the credential inventory from the access-control system: credential technology per cardholder and per door.
- Record reader models and firmware, reader–controller protocol (Wiegand vs. OSDP), and Secure Channel status.
- For fleet vehicles: identify passive entry systems and whether UWB ranging is supported.
- For merchants: request vendor attestation of terminal kernel versions and relay-resistance support.

### Phase 2 — Implement

1. **Payments.** Use terminals and kernels supporting EMV relay resistance (for example Mastercard RRP); keep contactless limits and CDCVM requirements; require device unlock for mobile wallets except where a deliberate exception (for example transit express mode) is accepted.
2. **Physical access credentials.** Replace 125 kHz prox and MIFARE Classic with secure-messaging credentials (MIFARE DESFire/Plus EV-series or equivalent). Enable proximity-check features where credential and reader support them.
3. **Reader to controller.** Use OSDP v2 Secure Channel instead of Wiegand; disable install mode after commissioning so keys cannot be re-keyed in the field.
4. **Reader timing.** Configure the tightest response timeouts the reader allows so added relay latency fails the transaction; require PIN or biometric at high-security doors.
5. **Access-control policy (example).**

```yaml
# Access policy excerpt (vendor-neutral representation)
doors:
  - id: DC-01-server-hall
    credential_types_allowed: [desfire_ev3]
    second_factor: pin
    osdp_secure_channel: required
    anti_passback: hard
  - id: LOBBY-01
    credential_types_allowed: [desfire_ev3, mobile_credential]
    osdp_secure_channel: required
```

6. **Vehicles.** Prefer UWB secure-ranging keys such as CCC Digital Key 3.0; disable passive entry where not needed; use fobs with motion-sensor sleep; issue Faraday pouches for fleet keys and home storage.
7. **User guidance.** Train staff to store badges in shielding sleeves where relay risk is high and report lost cards immediately.

### Phase 3 — Roll out

- **Pilot:** one building with new credentials and OSDP Secure Channel; verify throughput at peak entry.
- **Broad:** reissue credentials by risk tier (sensitive doors first); keep multi-technology readers temporarily.
- **Enforce:** disable legacy credential technologies on readers once reissue is complete.
- **Compatibility risks:** multi-tech readers keep the weak technology enabled until explicitly turned off; tighter timeouts may reject slow phones. Rollback: per-door policy can temporarily re-allow a credential type with logging.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Credential migration and reissue | Physical security / facilities | L |
| Reader firmware and OSDP Secure Channel | Access-control integrator | M |
| Payment terminal attestation | Payments / merchant operations | S |
| Fleet vehicle key policy | Fleet management | S |
| Access-log correlation rules | SOC | M |

## 7. Verification and testing

- Inventory credential types and confirm no legacy prox/Classic cards remain on sensitive doors (report from the access-control system).
- Confirm OSDP Secure Channel is active per reader (controller status page or export).
- Obtain vendor attestation that terminals run RRP-capable kernels.
- Authorized, in-scope physical security test by a qualified tester, with written approval, to confirm high-security doors require the second factor and reject delayed responses.

```sql
-- Find doors still accepting legacy credential technologies
SELECT d.door_id, d.zone, c.tech
FROM door_credential_policy d
JOIN credential_tech c ON c.id = d.tech_id
WHERE c.tech IN ('prox_125khz', 'mifare_classic')
  AND d.zone IN ('restricted', 'datacenter');
```

## 8. Detection and monitoring

- **Log sources:** access-control event logs, HR/presence data, VPN/SSO sign-ins, vehicle telematics, payment fraud systems.
- **Key signals:** badge use while the holder is logged in elsewhere or already inside, impossible physical travel, reader timing/communication errors, vehicle unlocks without UWB ranging, contactless-transaction fraud alerts.

```kusto
// KQL: badge entry while the same user is VPN-connected from another country
let badges = PhysicalAccess_CL | project BadgeTime=TimeGenerated, User=UserPrincipalName_s, Site=Site_s;
SigninLogs
| where AppDisplayName has "VPN"
| join kind=inner badges on $left.UserPrincipalName == $right.User
| where abs(datetime_diff('minute', TimeGenerated, BadgeTime)) < 30
| where Location != SiteCountry(Site)    // SiteCountry = your lookup function
```

- **Expected false positives:** shared or borrowed badges (itself a policy violation), VPN egress location inaccuracies, clock skew between systems.

## 9. Incident response playbook

1. **Triage:** review the access event, CCTV, and the holder's location; for vehicles, review telematics and key ranging data.
2. **Contain:** suspend the credential; increase guard presence or require second factor at affected doors.
3. **Eradicate:** reissue a secure credential; disable legacy technology on implicated readers.
4. **Recover:** restore access; for payments, follow the card network's dispute process.
5. **Lessons learned:** prioritize migration of the door or credential type involved; update awareness guidance.

## 10. Implementation checklist

- [ ] Credential inventory per cardholder and per door
- [ ] Legacy 125 kHz prox and MIFARE Classic retired on sensitive doors
- [ ] Multi-tech readers configured to disable legacy technologies
- [ ] OSDP v2 Secure Channel enabled on all readers
- [ ] Reader response timeouts tightened
- [ ] PIN or biometric required at high-security doors
- [ ] Payment terminals confirmed RRP-capable; CDCVM policy in place
- [ ] Fleet vehicles use UWB keys or have passive entry disabled; motion-sleep fobs
- [ ] Faraday pouches/shielding sleeves issued where risk is high
- [ ] SOC correlation of badge events with presence and travel

## 11. References

- ISO/IEC 14443 (proximity cards) and ISO/IEC 7816-4
- EMV Contactless Specifications for Payment Systems (EMVCo), relay-resistance protocol
- SIA Open Supervised Device Protocol (OSDP) v2 / IEC 60839-11-5
- Car Connectivity Consortium Digital Key Release 3.0
- IEEE 802.15.4z (UWB enhanced ranging)
- NIST SP 800-116, Guidelines for the Use of PIV Credentials in Facility Access
