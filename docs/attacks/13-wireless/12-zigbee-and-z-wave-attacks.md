# Zigbee and Z-Wave attacks

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [RF replay / jamming / signal injection](../07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Physical access control system compromise](../27-physical-security/06-physical-access-control-system-compromise.md), [Bluetooth attacks](../13-wireless/05-bluetooth-attacks.md), [Unauthenticated industrial protocol commands (Modbus/DNP3)](../22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md)
> **Standards:** CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-319 (Cleartext Transmission of Sensitive Information) / CWE-294 (Authentication Bypass by Capture-replay) / CWE-757 (Selection of Less-Secure Algorithm During Negotiation)

## 1. Summary

Zigbee (IEEE 802.15.4) and Z-Wave (sub-GHz) are low-power mesh protocols used in smart buildings, door locks, alarm sensors, lighting, HVAC and smart meters. Their security depends heavily on how devices join the network: legacy joining exposes the network key under well-known default keys, Zigbee Touchlink can be abused to steal or reset devices, and Z-Wave S2 devices can be downgraded to the weaker S0 scheme. An attacker within radio range can then sniff, inject or replay commands, for example to unlock doors or silence sensors. The control that matters most is secure onboarding: Zigbee 3.0 install codes with Touchlink disabled, Z-Wave S2 only with DSK verification, and short, supervised join windows.

## 2. How the attack works

Both protocols encrypt application traffic with AES-128, but the network key must first reach new devices. Most real-world weaknesses sit in that onboarding step, in legacy fallback modes and in devices that never update firmware.

**Zigbee**
- **Default trust-center link key.** Zigbee Home Automation and many Zigbee 3.0 devices without install codes receive the network key encrypted with a globally known default link key. Anyone who captures the join can decrypt the network key and then all traffic.
- **Touchlink commissioning.** Zigbee Light Link (ZLL) Touchlink lets a nearby controller reset or steal a device to a new network. The ZLL master key leaked publicly in 2015, and research such as "IoT Goes Nuclear" (Ronen et al., 2017) showed Touchlink abuse and worm-like spread across smart bulbs at range.
- **Insecure rejoin and permit-join.** Networks left open for joining, or that accept unsecured rejoins, let rogue devices enter.
- **Replay and frame-counter issues.** Devices that do not persist or check frame counters accept replayed commands.
- **Hub vulnerabilities.** Compromise of the bridge or hub exposes the whole mesh; for example CVE-2020-6007 affected the Philips Hue Bridge and was reachable through Zigbee.

**Z-Wave**
- **S0 legacy security.** S0 delivers the network key during inclusion encrypted with a fixed, publicly known temporary key, so capturing the inclusion exposes the key. S0 also has notable message overhead and no authentication of the inclusion.
- **S2 downgrade ("Z-Shave", 2018).** Research by Pen Test Partners showed that inclusion could be manipulated so an S2-capable device joins with S0, reintroducing the key exposure. S2 itself uses ECDH (Curve25519) with an out-of-band DSK PIN and is sound when the controller refuses the downgrade and the DSK is checked.
- **Non-secure devices.** Many sensors and older devices use no encryption at all, so their commands can be replayed or forged.

**Shared risks.** Jamming suppresses alarms and sensor reports; low-cost radios make sniffing easy; long device lifetimes mean insecure firmware stays deployed for a decade.

**Why it matters.** These protocols increasingly control physical outcomes: building access, alarm systems, HVAC in server rooms, energy metering and patient-room equipment. A weak join can turn a nearby attacker into an operator of the building.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker with low-power radio in range"] --> B1["Captures device join or inclusion"]
    A --> B2["Touchlink reset or steal of device"]
    A --> B3["Forces S2 device down to S0"]
    B1 --> C["Network key recovered"]
    B3 --> C
    B2 --> D["Device moved to attacker network"]
    C --> E["Sniff, inject or replay commands"]
    D --> E
    E --> F["Doors unlocked, alarms silenced, devices bricked"]
    IC["Zigbee 3.0 install codes, unique link keys"] -.blocks.-> B1
    TL["Touchlink disabled on coordinator and devices"] -.blocks.-> B2
    S2["S2-only inclusion with DSK verification"] -.blocks.-> B3
    PJ["Short supervised permit-join windows"] -.blocks.-> B1
    FC["Frame counter checks and firmware updates"] -.blocks.-> E
    SEG["Hub segmentation and no remote unlock without approval"] -.blocks.-> F
    B1 --> DET1["Hub log: unexpected join or rejoin"]
    E --> DET2["Alert: device offline or command at odd hours"]
```

## 4. Threat model

- **Preconditions:** attacker within radio range (tens of meters, more with directional antennas); devices joined with default or legacy keys, Touchlink enabled, S0 or non-secure Z-Wave devices, or an open permit-join window; hub firmware with known flaws.
- **Assets at risk / impact:** physical security (locks, alarms, access control), safety and comfort systems (HVAC, lighting), privacy (occupancy sensing), availability of the hub and devices, and pivot into IP networks through the hub.
- **Affected environments:** smart offices and buildings, hotels, healthcare rooms, retail, residential deployments managed by facilities teams, smart meters (Zigbee Smart Energy), and home-office setups of staff.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Procurement | Buy only Zigbee 3.0 devices supporting install codes and Z-Wave S2 devices | Prevent | P1 |
| Onboarding | Zigbee install-code joining; reject joins using the default link key | Prevent | P1 |
| Onboarding | Z-Wave S2 only for locks, alarms and access control; verify DSK; reject S0 fallback | Prevent | P1 |
| Onboarding | Permit-join only during supervised windows, then closed | Prevent | P1 |
| Device | Touchlink disabled on coordinator and devices where configurable | Prevent | P1 |
| Network key | Unique random network key and PAN ID per site; rotate after compromise | Prevent | P2 |
| Hub | Hub/bridge firmware patched; hub on an isolated VLAN with egress control | Prevent | P1 |
| Application | No automated unlock based only on wireless sensor input; tamper alerts | Prevent | P2 |
| Monitoring | Hub logs for joins, rejoins, device leave and offline events; RF jamming detection | Detect | P2 |
| Response | Re-keying and device re-inclusion runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every hub, coordinator and end device: protocol, model, firmware, security level (Zigbee join method; Z-Wave S2 Access Control, S2 Authenticated, S2 Unauthenticated, S0, none).
- Identify safety- and security-critical devices (locks, alarm panels, access readers) and their current security level.
- Check hub settings: permit-join state, Touchlink, allowed security classes, remote access and cloud integrations.
- Confirm where hubs sit on the IP network and what they can reach.

### Phase 2 — Implement

1. **Set procurement standards:** Zigbee 3.0 with install codes, Z-Wave Plus v2 with S2 and SmartStart, documented firmware update process and vendor security contact.
2. **Harden the Zigbee coordinator.** Example for a Zigbee2MQTT-based coordinator (keys vary by release; check your version's documentation): no permanent permit-join, unique network key and PAN ID.

```yaml
# zigbee2mqtt configuration.yaml (excerpt)
# Older releases: permit_join: false. Newer releases start with joining closed
# and open it only on demand, time-limited, from the UI or MQTT API.
advanced:
  network_key: GENERATE     # random 128-bit network key on first start
  pan_id: GENERATE
  ext_pan_id: GENERATE
  log_level: info
frontend:
  enabled: true
  host: 127.0.0.1           # admin UI not exposed to the LAN
```

3. **Use install codes.** Enter each device's install code (printed on device or packaging, delivered via QR code) into the coordinator before joining, so the trust center derives a unique link key; configure the trust center to refuse joins that use the default key where the stack allows.
4. **Disable Touchlink** on the coordinator and on bulbs/remotes that expose a setting; prefer devices without Touchlink for sensitive areas.
5. **Z-Wave S2 only for critical devices.** In the controller, grant S2 Access Control to locks and access devices, verify the 5-digit DSK PIN against the device label during inclusion, and refuse inclusion if the controller falls back to S0. Use SmartStart provisioning lists where supported.
6. **Protect stored keys.** Keep Z-Wave S2/S0 keys and the Zigbee network key in a secret store or encrypted backup with restricted access; never commit them to configuration repositories.
7. **Isolate the hub.** Place hubs on an IoT VLAN with default-deny ACLs, allow only required cloud endpoints, and require MFA for any remote management portal.
8. **Design for failure.** Configure "device offline" and tamper alerts for locks and sensors, and do not let a single wireless sensor trigger door unlocks.

### Phase 3 — Roll out

- **Pilot:** re-include a small set of devices with install codes / S2 in one area; verify battery life, mesh stability and alert behavior.
- **Broad:** replace or re-include remaining devices by area; retire S0-only and non-secure devices in security-critical roles.
- **Enforce:** procurement standard mandatory; quarterly review of hub security levels and permit-join state.
- **Compatibility risks:** older Zigbee devices without install codes cannot join a strict trust center; re-including devices causes downtime; changing the Zigbee network key generally requires re-pairing every device. **Rollback:** keep encrypted backups of the coordinator state before changes and schedule work outside occupancy hours.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Device and hub inventory | Facilities / IoT owner | M |
| Procurement standard | Security architecture / procurement | S |
| Coordinator and controller hardening | IoT engineering | M |
| Re-inclusion with install codes and S2 | Facilities technicians | L |
| Hub segmentation | Network engineering | S |
| Monitoring and alerts | SOC / building operations | S |

## 7. Verification and testing

- **Hub configuration:** export settings and confirm permit-join off, Touchlink off, generated network key and PAN ID, and admin UI bound to localhost or a management VLAN.
- **Security level audit:** the controller's device list shows S2 Access Control for every lock and access device and no S0 or non-secure devices in critical roles.
- **Join test:** in a lab, attempting to join a test device without its install code fails; a Z-Wave inclusion with a wrong DSK is rejected.
- **Network test:** from the IoT VLAN, the hub cannot reach corporate subnets; from the corporate LAN, the hub admin UI is unreachable.
- **RF assessment:** an authorized, in-scope assessment with an 802.15.4 and sub-GHz sniffer confirms that join traffic does not expose the network key.

## 8. Detection and monitoring

**Log sources:** hub/coordinator logs (join, rejoin, leave, interview, security class), building management system alarms, IoT VLAN firewall logs, RF monitoring where deployed.

**Key signals:**
- A device join or rejoin outside an approved change window, or an unknown device IEEE address.
- Devices that leave the network, reset or go offline in clusters (Touchlink abuse, jamming).
- Lock or alarm commands at unusual times or from unexpected sources.

```yaml
title: Zigbee or Z-Wave device joined outside change window
status: experimental
logsource:
  product: iot_hub            # placeholder: hub logs forwarded to SIEM
  category: device_management
detection:
  selection:
    event_type:
      - device_joined
      - device_included
      - device_rejoined
  filter_window:
    change_window: true       # placeholder field set by change calendar enrichment
  condition: selection and not filter_window
level: high
```

**Expected false positives:** maintenance by facilities staff without a logged change, battery replacement causing rejoins, and RF interference causing transient offline events.

## 9. Incident response playbook

1. **Triage:** identify the unexpected join, leave or command; map the device to its location and function; check physical status of affected doors and alarms.
2. **Contain:** close permit-join, remove unknown devices, place guards or manual controls on affected doors, and isolate the hub's IP connectivity if compromise is suspected.
3. **Scope:** review hub logs for prior joins and command history; check the hub for firmware tampering and unknown cloud links.
4. **Eradicate:** generate a new network key / S2 keys, re-include devices with install codes or S2 DSK verification, and update hub firmware.
5. **Recover:** test every critical device end to end; restore normal automations; brief building security.
6. **Lessons learned:** replace legacy devices that forced weak modes and tighten change-window control for joins.

## 10. Implementation checklist

- [ ] Inventory of hubs and devices with protocol, firmware and security level
- [ ] Procurement standard requires Zigbee 3.0 install codes and Z-Wave S2
- [ ] Permit-join disabled except supervised windows
- [ ] Unique random Zigbee network key and PAN ID per site
- [ ] Touchlink disabled on coordinator and devices
- [ ] Locks and access devices on Z-Wave S2 Access Control with DSK verified
- [ ] No S0 or non-secure devices in security-critical roles
- [ ] Network and S2 keys stored encrypted with restricted access
- [ ] Hubs on isolated IoT VLAN, admin UI not exposed, MFA on remote access
- [ ] Hub firmware patched on a defined schedule
- [ ] Alerts for out-of-window joins, device offline clusters and unusual lock commands
- [ ] Re-keying and re-inclusion runbook tested

## 11. References

- Connectivity Standards Alliance — Zigbee 3.0 specification and Base Device Behavior (install codes, Touchlink)
- Z-Wave Alliance — Z-Wave security S2 framework and SmartStart documentation
- Ronen, Shamir, Weingarten and O'Flynn, "IoT Goes Nuclear: Creating a ZigBee Chain Reaction" (IEEE S&P 2017)
- Pen Test Partners, "Z-Shave" Z-Wave S2 downgrade research (2018)
- Check Point Research, Philips Hue Bridge vulnerability CVE-2020-6007 (2020)
- NIST SP 800-213 — IoT Device Cybersecurity Guidance for the Federal Government
- NIST IR 8259A — IoT Device Cybersecurity Capability Core Baseline
- ETSI EN 303 645 — Cyber Security for Consumer Internet of Things
