# Bluetooth / BLE attacks

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Bluetooth attacks](../13-wireless/05-bluetooth-attacks.md), [RF replay / jamming / signal injection](../07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Wi-Fi attacks (deauth / evil twin / KRACK)](../07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md)
> **Standards:** CWE-287 (Improper Authentication) / CWE-326 (Inadequate Encryption Strength) / CWE-757 (Selection of Less-Secure Algorithm During Negotiation) / CVE-2019-9506 (KNOB)

## 1. Summary

Bluetooth and BLE stacks are large, historically buggy, and their pairing schemes have had protocol weaknesses. Attacks range from zero-interaction remote code execution in the stack (BlueBorne) to forcing a weak negotiated key (KNOB) or exploiting unauthenticated "Just Works" pairing to sit in the middle. The control that matters most is a patched stack combined with LE Secure Connections only, MITM-protected pairing, and a 16-octet key requirement wherever you control both ends.

## 2. How the attack works

BlueBorne exploited stack vulnerabilities to take over devices with no user interaction. The KNOB attack manipulated the BR/EDR encryption-key negotiation so the key had a single byte of entropy and could be brute-forced. BLE "Just Works" pairing often provides no protection against a man-in-the-middle, so an attacker who is present during pairing can intercept and alter traffic. Later issues (BLURtooth cross-transport key overwrite, BLUFFS session-key derivation weaknesses) show the protocol continues to evolve. Effective range is far larger than most people assume when a directional antenna is used.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker in radio range with directional antenna"] --> A2["Discovers discoverable or advertising device"]
    A2 --> A3["Exploits unpatched stack bug"]
    A2 --> A4["Interposes during Just Works pairing"]
    A2 --> A5["Forces weak key length during negotiation"]
    A4 --> A6["Reads or modifies GATT data"]
    A5 --> A6
    A3 --> A7["Device takeover"]
    C1["Non-discoverable, radio off when unused"] -.blocks.-> A2
    C2["Patched stack and firmware for BlueBorne, KNOB, BLURtooth, BLUFFS"] -.blocks.-> A3
    C3["LE Secure Connections only with numeric comparison or passkey"] -.blocks.-> A4
    C4["Minimum 16-octet encryption key"] -.blocks.-> A5
    C5["Authenticated GATT permissions and app-layer AEAD"] -.blocks.-> A6
    D1["Detect: unexpected bonded device or pairing failures"] -.monitors.-> A4
    D2["Detect: EDR alert on Bluetooth service crash"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** Bluetooth enabled and in range (tens to hundreds of meters with antennas); unpatched stack; legacy or Just Works pairing; characteristics readable or writable without authentication.
- **Assets at risk / impact:** device takeover, data in transit (health, keyboard input, sensor data), control of actuators (locks, medical devices), lateral movement from a compromised host.
- **Affected environments:** BLE peripherals (Zephyr, NimBLE, vendor SDKs), mobile apps, Linux hosts (BlueZ), Windows/macOS endpoints, IoT gateways.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | Stack and firmware patched for known CVEs; MDM minimum OS | Prevent | P1 |
| Pairing | LE Secure Connections only, MITM protection (numeric comparison/passkey) | Prevent | P1 |
| Crypto | 16-octet encryption key where both ends are controlled (spec erratum mandates at least 7) | Prevent | P1 |
| GATT | Authenticated/encrypted permissions on sensitive characteristics | Prevent | P1 |
| Application | App-layer authenticated encryption for sensitive data | Prevent | P2 |
| Host | Radio off or service disabled where unused; non-discoverable | Prevent | P2 |
| Fleet | Intune/Policy CSP Bluetooth restrictions | Prevent | P2 |
| Monitoring | Bonding inventory, pairing failures, service crashes | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory products and endpoints with Bluetooth: chipset, stack, firmware version, pairing method, which characteristics carry sensitive data.
- Compare firmware/OS versions against fixes for BlueBorne, KNOB (CVE-2019-9506), BLURtooth and BLUFFS.
- Identify hosts that do not need Bluetooth at all (servers, kiosks).

### Phase 2 — Implement

1. **Embedded peripherals (Zephyr).** Enforce LE Secure Connections only and authenticated characteristic permissions.

```text
# prj.conf
CONFIG_BT_SMP=y
CONFIG_BT_SMP_SC_ONLY=y
CONFIG_BT_SMP_ENFORCE_MITM=y
CONFIG_BT_BONDABLE=y
```

```c
BT_GATT_SERVICE_DEFINE(lock_svc,
    BT_GATT_PRIMARY_SERVICE(BT_UUID_LOCK_SVC),
    BT_GATT_CHARACTERISTIC(BT_UUID_LOCK_CMD, BT_GATT_CHRC_WRITE,
        BT_GATT_PERM_WRITE_AUTHEN, NULL, write_lock_cmd, NULL),
);
```

2. **Android apps.** Use `PERMISSION_READ_ENCRYPTED_MITM` / `PERMISSION_WRITE_ENCRYPTED_MITM` on GATT characteristics you host; never rely on Just Works for sensitive actions.
3. **Linux (BlueZ).** Configure `/etc/bluetooth/main.conf`; on hosts that do not need Bluetooth, `systemctl disable --now bluetooth`.

```ini
# /etc/bluetooth/main.conf
[General]
SecureConnections = only
JustWorksRepairing = never
DiscoverableTimeout = 180

[Policy]
AutoEnable = false
```

4. **Key length.** Enforce a 16-octet encryption key where you control both ends (the post-KNOB spec erratum mandates at least 7 octets for BR/EDR); in Zephyr this is the default maximum key size, so do not reduce it.
5. **Windows fleet.** Intune/Policy CSP `Bluetooth/AllowDiscoverableMode` = 0 and `Bluetooth/ServicesAllowedList` limited to required profile UUIDs, or disable the radio in firmware where unused.
6. **Application-layer protection.** For sensitive payloads, add authenticated encryption (for example AES-GCM with keys established through an authenticated out-of-band exchange) so a link-layer weakness does not expose data.

### Phase 3 — Roll out

- **Pilot:** new pairing requirements on one product and a test group of endpoints; check accessory compatibility (some older headsets and keyboards lack Secure Connections).
- **Broad:** push MDM policy and firmware updates; communicate re-pairing requirements.
- **Enforce:** block non-compliant OS versions via conditional access; ship products with SC-only.
- **Compatibility risks:** legacy accessories fail to pair; `ServicesAllowedList` can break audio/input if UUIDs are missing. Rollback: revert the CSP per device group.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Firmware pairing and GATT hardening | Embedded engineer | M |
| Mobile app GATT permissions | Mobile engineer | S |
| BlueZ/endpoint configuration | Linux/endpoint admin | S |
| Intune Bluetooth policy | Endpoint management | S |
| Patch compliance tracking | Vulnerability management | M |

## 7. Verification and testing

- `btmgmt info` lists `secure-conn` in current settings; `bluetoothctl show` reports `Discoverable: no`.
- Code review of Zephyr Kconfig and Android manifests/characteristic permissions; CI asserts `CONFIG_BT_SMP_SC_ONLY=y` in production configs.
- Intune compliance reports confirm the Bluetooth CSP values; patch-level reports cover the listed CVEs.
- Integration test (own devices): attempt a Just Works pairing with a test central and confirm the peripheral refuses; confirm unauthenticated writes to protected characteristics return an insufficient-authentication error.

```bash
# CI guard for production Zephyr builds
for k in CONFIG_BT_SMP_SC_ONLY CONFIG_BT_SMP_ENFORCE_MITM; do
  grep -qx "$k=y" build/zephyr/.config || { echo "missing $k"; exit 1; }
done
```

## 8. Detection and monitoring

- **Log sources:** BlueZ journal (`bluetoothd`), Windows `Microsoft-Windows-Kernel-PnP/Configuration` device-install events, MDM device inventory, EDR, product telemetry (pairing events).
- **Key signals:** new or unexpected bonded devices on sensitive hosts, repeated pairing failures, Bluetooth service crashes, Bluetooth enabled where policy says off.

```kusto
// KQL (Defender for Endpoint): new Bluetooth devices on sensitive hosts
DeviceEvents
| where ActionType == "PnpDeviceConnected"
| extend Props = parse_json(AdditionalFields)
| where tostring(Props.ClassName) == "Bluetooth"
| where DeviceName in (SensitiveHosts)
| project Timestamp, DeviceName, tostring(Props.DeviceDescription), tostring(Props.DeviceId)
```

- **Expected false positives:** users pairing new headsets or mice; device replacements. (Define `SensitiveHosts` as a watchlist.)

## 9. Incident response playbook

1. **Triage:** identify the device, the bonded peer, and the stack version; check for related crash dumps.
2. **Contain:** remove the bond, disable Bluetooth on the host via MDM, isolate the endpoint with EDR if takeover is suspected.
3. **Eradicate:** patch the stack/firmware; reimage if code execution is suspected.
4. **Recover:** re-pair only approved peripherals under Secure Connections.
5. **Lessons learned:** tighten the profile allowlist, accelerate firmware updates for affected products.

## 10. Implementation checklist

- [ ] Bluetooth inventory with stack/firmware versions
- [ ] Patches for BlueBorne, KNOB, BLURtooth, BLUFFS applied
- [ ] `CONFIG_BT_SMP_SC_ONLY=y` and MITM enforcement in product firmware
- [ ] Sensitive characteristics use authenticated permissions
- [ ] Android GATT characteristics use `*_ENCRYPTED_MITM` permissions
- [ ] BlueZ `SecureConnections = only`, `JustWorksRepairing = never`, `AutoEnable = false`
- [ ] Bluetooth disabled on servers and kiosks
- [ ] Intune `AllowDiscoverableMode` = 0 and `ServicesAllowedList` applied
- [ ] App-layer AEAD for sensitive BLE payloads
- [ ] Alerts on new bonds on sensitive hosts and Bluetooth service crashes

## 11. References

- Bluetooth Core Specification and Bluetooth SIG KNOB security notice / erratum on minimum key length
- NIST SP 800-121 Rev. 2, Guide to Bluetooth Security
- Zephyr Project documentation: Bluetooth Security Manager and Kconfig reference
- Android developer documentation: BluetoothGattCharacteristic permissions
- Microsoft Policy CSP — Bluetooth
- BlueZ `main.conf` documentation
