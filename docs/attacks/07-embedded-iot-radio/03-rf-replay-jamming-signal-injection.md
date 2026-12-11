# RF replay / jamming / signal injection

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Replay attack](../15-cryptography-data/06-replay-attack.md), [NFC / RFID relay](../07-embedded-iot-radio/08-nfc-rfid-relay.md), [GPS spoofing](../07-embedded-iot-radio/07-gps-spoofing.md), [Bluetooth / BLE attacks](../07-embedded-iot-radio/05-bluetooth-ble-attacks.md)
> **Standards:** CWE-294 (Authentication Bypass by Capture-replay) / CWE-319 / CWE-345 (Insufficient Verification of Data Authenticity) / CAPEC-60

## 1. Summary

With an inexpensive software-defined radio, an attacker can record a wireless command (key fob, garage remote, sensor beacon) and replay it, jam a frequency to deny service, or inject crafted frames. Any system without message authentication and freshness accepts the replayed or injected message as genuine. The control that matters most is authenticated encryption on every frame with a monotonic counter or challenge-response, persisted and enforced by the receiver.

## 2. How the attack works

An attacker captures the raw signal of a legitimate transmission and later retransmits it to reproduce the command. Fixed-code systems are trivially replayed. Even some rolling-code systems have been defeated by jamming the receiver while capturing codes, then replaying an unused one later (the "RollJam" technique). Jamming alone is a denial of service, for example suppressing an alarm sensor's report, and signal injection can feed false readings to a receiver that assumes the airwaves are trustworthy. These attacks need no access to the device and can be carried out from a distance.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker records legitimate RF frame"] --> A2["Retransmits frame later"]
    A1 --> A3["Jams receiver while capturing rolling code"]
    A3 --> A2
    A4["Attacker crafts injected frame"] --> A5["Receiver processes command or reading"]
    A2 --> A5
    A6["Attacker jams channel"] --> A7["Sensor reports lost, alarm suppressed"]
    C1["AEAD with MAC verified before any action"] -.blocks.-> A4
    C2["Monotonic counter persisted in NVM and window check"] -.blocks.-> A2
    C3["Bidirectional challenge-response instead of one-way code"] -.blocks.-> A3
    C4["Secured profiles: Z-Wave S2, Zigbee 3.0, LoRaWAN 1.1, BLE LESC"] -.blocks.-> A5
    C5["Supervision heartbeats and fail-safe state"] -.blocks.-> A7
    D1["Detect: counter and MAC rejection logs"] -.monitors.-> A5
    D2["Detect: RSSI noise floor and jam alarms"] -.monitors.-> A6
```

## 4. Threat model

- **Preconditions:** attacker within radio range (extended by directional antennas); protocol lacks authentication, uses fixed codes, or uses one-way rolling codes; receiver does not persist counters or verify MACs before acting.
- **Assets at risk / impact:** physical access (doors, garages, vehicles), safety and alarm systems, industrial telemetry integrity, availability of sensor networks.
- **Affected environments:** sub-GHz remotes (315/433/868/915 MHz), alarm sensors, smart-home meshes, LoRaWAN, proprietary ISM-band industrial links, vehicle keyless entry.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Protocol | AEAD (AES-CCM/GCM) on every frame, MAC verified first | Prevent | P1 |
| Protocol | Monotonic counter or nonce, window check, NVM persistence before action | Prevent | P1 |
| Protocol | Challenge-response for access control instead of one-way codes | Prevent | P1 |
| Standards | Use Z-Wave S2, Zigbee 3.0 install codes, LoRaWAN 1.1 with frame-counter checks, BLE LE Secure Connections | Prevent | P1 |
| Key mgmt | Per-device keys; authenticated resynchronization only | Prevent | P2 |
| Availability | Supervision heartbeats, jam detection (EN 50131), defined fail-safe state | Detect/Respond | P1 |
| Monitoring | Forward counter/MAC failures and jam alarms | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory RF products and protocols: frequency, modulation, protocol name and version, whether frames are encrypted and authenticated, and how freshness is enforced.
- Read the protocol spec and receiver code: is the MAC checked before any action; is the counter persisted before executing; what happens on resync; is there a look-ahead window and how large.
- Identify safety-relevant functions (alarms, locks, actuators) and define the required behavior on loss of link.
- Check network-server settings for LoRaWAN (frame-counter checks must not be disabled for convenience).

### Phase 2 — Implement

1. **Authenticated encryption with freshness.** Every command frame carries a counter or nonce and an AEAD tag computed over header and payload.
2. **Receiver rules.** Reject frames whose counter is not greater than the last accepted value or falls outside a small look-ahead window; persist the counter before acting; resynchronize only through an authenticated procedure.

```c
/* Receiver: accept only authenticated, fresh frames (aead_verify = your AEAD library) */
if (!aead_verify(key, f.nonce, f.hdr, f.payload, f.tag)) return REJECT;
if (f.counter <= st.last_counter || f.counter > st.last_counter + MAX_WINDOW)
    return REJECT;
st.last_counter = f.counter;
nvm_commit(&st);              /* persist before executing the command */
execute(f.payload);
```

3. **Challenge-response for access control.** Prefer bidirectional protocols: the receiver sends a fresh random challenge; the key responds with a MAC over the challenge. A captured response is useless for the next challenge.

```c
/* Lock side: issue challenge, verify response within a time limit */
uint8_t chal[16];
rng_fill(chal, sizeof chal);
radio_send(CHALLENGE, chal, sizeof chal);
if (!radio_recv(RESPONSE, &resp, RESP_TIMEOUT_MS)) return DENY;
uint8_t expect[16];
cmac_aes128(dev_key, chal, sizeof chal, expect);
return ct_equal(expect, resp.mac, 16) ? GRANT : DENY;   /* constant-time compare */
```

4. **Use standard secured profiles** rather than custom schemes: Z-Wave S2, Zigbee 3.0 with install codes, LoRaWAN 1.1 with frame-counter checks enabled on the network server, BLE LE Secure Connections.
5. **Per-device keys.** Derive keys per device from a root held in an HSM; never use one fleet-wide key for all units.
6. **Jamming resilience.** Monitor RSSI/noise floor; implement supervision heartbeats (for alarm panels, RF supervision and jam detection per EN 50131) and a fail-safe state for loss of link (alarm on supervision loss, actuators to safe position).

### Phase 3 — Roll out

- **Pilot:** new protocol version on one product line with dual-stack receivers in the lab.
- **Broad:** migrate products; for fixed-code legacy products, plan hardware replacement since firmware alone cannot fix them.
- **Enforce:** receivers reject legacy unauthenticated frames once all transmitters are upgraded.
- **Compatibility risks:** paired remotes and sensors must be re-enrolled; counter desynchronization after battery changes needs an authenticated resync path; jam-alarm thresholds may need tuning per site. Rollback: keep firmware able to temporarily accept a migration window, then close it.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Protocol design review and AEAD framing | Firmware / crypto engineer | M |
| Counter persistence and resync logic | Firmware engineer | M |
| Supervision and fail-safe behavior | Systems / safety engineer | M |
| Key provisioning per device | Manufacturing / PKI | M |
| Telemetry for rejections and jam alarms | Platform team | S |

## 7. Verification and testing

- **Code review:** MAC verification occurs before any side effect; counter persists across power loss; resync is authenticated.
- **Unit tests:** frames with a reused counter, a counter beyond the window, or a bad tag are rejected; state survives simulated power loss.

```c
/* Unity-style unit test */
void test_replayed_frame_rejected(void) {
    frame_t f = make_valid_frame(&key, 42);
    TEST_ASSERT_EQUAL(ACCEPT, rx_handle(&f));
    TEST_ASSERT_EQUAL(REJECT, rx_handle(&f));          /* same counter again */
    simulate_power_cycle();
    TEST_ASSERT_EQUAL(REJECT, rx_handle(&f));          /* still rejected after reboot */
}
```

- **Lab test (authorized, RF-shielded enclosure, own devices only):** confirm the device rejects a retransmitted previously accepted frame, and raises a supervision fault when the link is lost.
- **Configuration check:** LoRaWAN network-server device profiles have frame-counter checks enabled; Zigbee networks require install codes.

## 8. Detection and monitoring

- **Log sources:** receiver/gateway event logs, alarm panel logs, LoRaWAN network-server logs, spectrum/RSSI monitoring.
- **Key signals:** counter-rejection and MAC-failure events, network-server frame-counter errors, jam/noise-floor alarms, supervision timeouts for critical sensors.

```spl
index=iot sourcetype=rf_gateway (event="COUNTER_REJECT" OR event="MAC_FAIL" OR event="JAM_DETECTED")
| bin _time span=10m
| stats count by _time, site, device_id, event
| where (event="JAM_DETECTED") OR count>=5
```

- **Expected false positives:** counter resets after battery replacement, RF interference from legitimate equipment, weak links at range edges.

## 9. Incident response playbook

1. **Triage:** correlate rejection or jam events with physical events (door opened, alarm silent) and site location.
2. **Contain:** for suspected jamming of safety systems, dispatch a physical check and switch to a backup path (cellular or wired); disable remote-open for affected locks.
3. **Eradicate:** if a key or code was compromised, revoke the transmitter and re-enroll; for fixed-code systems, replace hardware.
4. **Recover:** verify counters and supervision are healthy; re-enable functions.
5. **Lessons learned:** tune jam thresholds; accelerate migration away from protocols lacking freshness.

## 10. Implementation checklist

- [ ] RF protocol inventory with authentication/freshness status per product
- [ ] AEAD on every frame; MAC verified before any action
- [ ] Monotonic counter with bounded look-ahead window
- [ ] Counter persisted to NVM before executing commands
- [ ] Authenticated resynchronization procedure
- [ ] Challenge-response used for access-control devices
- [ ] Standard secured profiles (Z-Wave S2, Zigbee 3.0, LoRaWAN 1.1, BLE LESC) where applicable
- [ ] Per-device keys derived from an HSM-held root
- [ ] Supervision heartbeats, jam detection and fail-safe state defined
- [ ] Rejection and jam events forwarded and alerted
- [ ] Unit and shielded-lab replay rejection tests in the release process

## 11. References

- EN 50131 series, Alarm systems — Intrusion and hold-up systems (RF supervision and interference detection)
- LoRaWAN 1.1 Specification (LoRa Alliance); Z-Wave S2 security specification; Zigbee 3.0 specification
- Bluetooth Core Specification: LE Secure Connections
- NIST SP 800-38C (CCM) and SP 800-38D (GCM)
- MITRE CWE-294 and CAPEC-60
