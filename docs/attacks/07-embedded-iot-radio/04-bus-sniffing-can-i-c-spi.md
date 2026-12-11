# Bus sniffing (CAN, I²C, SPI)

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Firmware dumping via SPI / I²C flash](../07-embedded-iot-radio/02-firmware-dumping-via-spi-i-c-flash.md), [Serial (UART) console access](../07-embedded-iot-radio/01-serial-uart-console-access.md), [Power / EM side-channel analysis](../04-firmware-hardware/08-power-em-side-channel-analysis-spa-dpa.md), [Replay attack](../15-cryptography-data/06-replay-attack.md)
> **Standards:** CWE-319 (Cleartext Transmission of Sensitive Information) / CWE-345 / CWE-1314 / ISO/SAE 21434 / UN R155

## 1. Summary

Internal buses such as CAN, I²C and SPI were designed for trusted enclosures, so frames carry no authentication and any node can transmit. An attacker who taps the bus can read every message and, on broadcast buses like CAN, inject frames that safety-critical components obey. The most important control is architectural: segment domains behind a filtering gateway and authenticate safety-relevant messages (AUTOSAR SecOC), so a single compromised or added node cannot speak for others.

## 2. How the attack works

Tapping the wires with a logic analyzer or bus interface reveals all traffic. On a broadcast bus like CAN there is no sender identity, so an attacker can inject frames that other components accept as genuine — the basis of demonstrated vehicle attacks that controlled braking and steering after reaching the bus. A single compromised node (for example infotainment reached remotely) or an added node (via OBD-II or a spliced harness) can speak for any other. On I²C/SPI links to secure elements or sensors, sniffing exposes secrets and readings in cleartext, and interposers can modify them.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker reaches bus via OBD-II, harness or compromised ECU"] --> A2["Sniffs traffic and learns message IDs"]
    A2 --> A3["Injects spoofed frames"]
    A3 --> A4["Safety-critical ECU acts on forged command"]
    A1 --> A5["Taps I2C or SPI link to secure element"]
    A5 --> A6["Reads secrets or readings in cleartext"]
    C1["Physical access control and connector protection"] -.blocks.-> A1
    C2["Central gateway forwards only DBC-listed IDs"] -.blocks.-> A3
    C3["AUTOSAR SecOC MAC plus freshness value"] -.blocks.-> A4
    C4["UDS 0x27 or 0x29 with vehicle-state checks"] -.blocks.-> A3
    C5["Encrypted SE sessions such as SCP03"] -.blocks.-> A6
    D1["Detect: CAN IDS timing and ID allowlist"] -.monitors.-> A3
    D2["Detect: SecOC verification-failure counters and DTCs"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** physical access to the bus (OBD-II port, harness, connector) or remote compromise of any node on it; no message authentication; flat bus topology without gateway filtering.
- **Assets at risk / impact:** vehicle and machine safety (braking, steering, actuators), confidentiality of keys traversing I²C/SPI, integrity of sensor readings, diagnostic functions (reflashing, immobilizer).
- **Affected environments:** automotive and heavy-vehicle CAN/CAN FD/CAN XL, industrial fieldbuses built on CAN (CANopen, J1939), embedded boards with secure elements, sensors and EEPROMs on I²C/SPI.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Central gateway segments domains, forwards only communication-matrix IDs | Prevent | P1 |
| Message | AUTOSAR SecOC (truncated CMAC plus freshness) on safety-relevant PDUs; CANsec on CAN XL | Prevent | P1 |
| Diagnostics | UDS SecurityAccess (0x27) / Authentication (0x29) with vehicle-state gating | Prevent | P1 |
| Keys | Per-ECU keys, not one fleet-wide key | Prevent | P1 |
| Node | SocketCAN `CAN_RAW_FILTER` allowlists on Linux gateways/ECUs | Prevent | P2 |
| Board | Encrypted/authenticated SE sessions (SE050 SCP03, ATECC608 encrypted reads) | Prevent | P2 |
| Monitoring | CAN IDS (ID allowlist, periodic timing, payload range) per UN R155 / ISO/SAE 21434 | Detect | P1 |
| Response | Vehicle SOC with defined escalation and OTA response | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map bus topology: which ECUs share which bus, where external interfaces (OBD-II, telematics, infotainment, charging) connect.
- Compare the DBC/communication matrix with observed traffic on a test vehicle or bench to identify which IDs are safety-relevant.
- Identify which PDUs are authenticated today and how keys are managed.
- For boards: list I²C/SPI links carrying secrets or security decisions (secure element, TPM, fingerprint sensor).

### Phase 2 — Implement

1. **Gateway segmentation.** Place a central gateway between domains (OBD-II/infotainment vs. powertrain/chassis). Configure it to forward only the IDs and directions in the communication matrix; drop everything else.
2. **SecOC.** Authenticate safety-relevant PDUs with AUTOSAR SecOC (truncated CMAC plus freshness value); on CAN XL consider CANsec. Provision keys per ECU through a secure key-management process, not one fleet-wide key.
3. **Diagnostics gating.** Require UDS SecurityAccess (0x27) or Authentication (0x29, certificate-based) and check vehicle state (stationary, ignition mode) before allowing routines, writes or reflashing.
4. **Linux ECU filtering.** Restrict accepted frames with SocketCAN allowlists.

```c
struct can_filter allow[] = {
    { .can_id = 0x123, .can_mask = CAN_SFF_MASK },
    { .can_id = 0x2A0, .can_mask = CAN_SFF_MASK },
};
setsockopt(s, SOL_CAN_RAW, CAN_RAW_FILTER, allow, sizeof(allow));
```

5. **Linux gateway routing with `cangw`.** Explicitly route only approved IDs between interfaces.

```bash
# Flush existing rules, then forward only approved IDs from chassis (can0) to body (can1)
cangw -F
cangw -A -s can0 -d can1 -f 123:7FF
cangw -A -s can0 -d can1 -f 2A0:7FF
```

6. **Board-level links.** Use encrypted/authenticated session modes to secure elements (for example SE050 with SCP03, ATECC608 encrypted reads) so sniffed traffic is useless; bind host and SE with a pairing key.
7. **CAN IDS.** Deploy an IDS that checks an ID allowlist, periodic-message timing and payload ranges, and reports to a vehicle SOC as required by UN R155 / ISO/SAE 21434 monitoring.

### Phase 3 — Roll out

- **Pilot:** SecOC on a subset of PDUs on a HIL bench; measure bus load and latency (MAC and freshness add bytes; CAN classic has only 8-byte payloads).
- **Broad:** extend to all safety-relevant PDUs and enforce gateway filtering in the next platform generation.
- **Enforce:** ECUs drop unauthenticated safety PDUs; diagnostic access requires authentication.
- **Compatibility risks:** freshness desync after ECU replacement, aftermarket tools needing diagnostic access, bus-load limits. Rollback: SecOC supports configurable verification behavior during development; production must not ship with verification disabled.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Topology and communication-matrix review | E/E architect | M |
| Gateway filtering configuration | Gateway ECU team | M |
| SecOC and key management | Cybersecurity engineering / supplier | L |
| Diagnostic authentication | Diagnostics team | M |
| CAN IDS and vehicle SOC integration | Vehicle SOC / platform | L |

## 7. Verification and testing

- Diff gateway routing tables against the DBC/communication matrix; any route not in the matrix is a defect.
- On a HIL bench, confirm frames with bad SecOC MACs or stale freshness values are dropped and counted, and that unauthenticated diagnostic sessions are refused.
- Unit test SocketCAN filter setup and the gateway's rule loader.

```python
# pytest with python-can on a virtual bus (vcan0) - verifies gateway drops unlisted IDs
import can
def test_gateway_drops_unlisted_id(gateway_under_test):
    src = can.Bus(channel="vcan0", interface="socketcan")
    dst = can.Bus(channel="vcan1", interface="socketcan")
    src.send(can.Message(arbitration_id=0x7AB, data=b"\x00", is_extended_id=False))
    assert dst.recv(timeout=0.5) is None
```

- Authorized penetration testing of the vehicle per ISO/SAE 21434 validation, in scope and on test vehicles only.

## 8. Detection and monitoring

- **Log sources:** CAN IDS findings, SecOC verification-failure counters, DTCs, gateway logs, telematics uplink to vehicle SOC.
- **Key signals:** unknown IDs on a bus, timing deviations on periodic messages, diagnostic requests while moving, spikes in SecOC MAC failures.

```yaml
title: Diagnostic session request while vehicle is moving
logsource: { product: vehicle_ids, service: can }
detection:
  selection:
    service_id: [ "0x10", "0x27", "0x29", "0x31", "0x34" ]
  moving:
    vehicle_speed_kph|gt: 5
  condition: selection and moving
level: high
falsepositives:
  - Authorized telematics diagnostics configured to run while driving
```

- **Expected false positives:** workshop diagnostic tools, ECU replacements with freshness resync, bus errors from wiring faults.

## 9. Incident response playbook

1. **Triage:** correlate IDS alerts across the fleet; determine whether one vehicle (physical tampering) or many (remote vector) are affected.
2. **Contain:** for remote vectors, disable the affected external interface or service via backend; notify drivers if safety-relevant.
3. **Eradicate:** develop and sign an OTA fix (gateway rules, ECU firmware); rotate SecOC keys if exposed.
4. **Recover:** roll out OTA in stages; confirm IDS signals return to baseline.
5. **Lessons learned:** update the TARA (threat analysis and risk assessment), the communication matrix and IDS rules; report as required under UN R155.

## 10. Implementation checklist

- [ ] Bus topology and external interfaces documented
- [ ] Gateway forwards only communication-matrix IDs between domains
- [ ] SecOC enabled on safety-relevant PDUs with per-ECU keys
- [ ] Freshness management and resync procedure tested
- [ ] UDS 0x27/0x29 authentication with vehicle-state gating
- [ ] SocketCAN filters or `cangw` allowlists on Linux ECUs/gateways
- [ ] Secure-element links use encrypted/authenticated sessions
- [ ] CAN IDS deployed and connected to vehicle SOC
- [ ] HIL tests for bad-MAC, stale-freshness and unlisted-ID frames
- [ ] Incident playbook aligned with UN R155 reporting

## 11. References

- AUTOSAR Specification of Secure Onboard Communication (SecOC)
- ISO/SAE 21434, Road vehicles — Cybersecurity engineering
- UNECE Regulation No. 155 (Cyber security and cyber security management system)
- ISO 14229 (Unified Diagnostic Services)
- Linux kernel documentation: SocketCAN
- NXP SE050 documentation (SCP03); Microchip ATECC608 datasheet
