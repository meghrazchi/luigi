# Bluetooth attacks

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [Bluetooth / BLE attacks](../07-embedded-iot-radio/05-bluetooth-ble-attacks.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Keylogger](../11-malware-endpoint/05-keylogger.md), [BadUSB / malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md)
> **Standards:** CWE-287 (Improper Authentication) / CWE-326 (Inadequate Encryption Strength) / CVE-2017-1000251 (BlueBorne, Linux) / CVE-2019-9506 (KNOB)

## 1. Summary

Bluetooth stack bugs and pairing weaknesses let attackers within radio range take over devices or downgrade encryption. BlueBorne showed zero-interaction remote code execution through the stack, KNOB forced the negotiated key entropy down to a single byte, and BLE "Just Works" pairing often lacks man-in-the-middle protection. For an enterprise fleet, the controls that matter most are enforced patch levels for Bluetooth stacks plus disabling or restricting Bluetooth wherever it is not needed; for products, LE Secure Connections with MITM protection.

## 2. How the attack works

Stack bugs or pairing weaknesses allow device takeover or encryption-key downgrade. BlueBorne (2017) achieved zero-interaction remote code execution via flaws in several vendors' Bluetooth stacks, reaching devices that were merely discoverable or had Bluetooth on. KNOB (CVE-2019-9506) let an attacker in range manipulate the key-length negotiation so that the session key had one byte of entropy and could be brute-forced. BLE "Just Works" pairing often lacks MITM protection, so an attacker present at pairing time can interpose. An attacker with a directional antenna can operate from far beyond typical expected range.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker in range scans for Bluetooth devices"] --> A2["Targets device with Bluetooth on"]
    A2 --> A3["Exploits unpatched stack vulnerability"]
    A2 --> A4["Downgrades key length during negotiation"]
    A2 --> A5["Interposes during Just Works pairing"]
    A3 --> A6["Code execution on endpoint"]
    A4 --> A7["Decrypts or injects traffic"]
    A5 --> A7
    C1["Bluetooth disabled on servers and kiosks"] -.blocks.-> A2
    C2["Non-discoverable, AllowDiscoverableMode 0"] -.blocks.-> A2
    C3["MDM minimum OS and firmware patch levels"] -.blocks.-> A3
    C4["16-byte keys, patched stacks reject downgrade"] -.blocks.-> A4
    C5["LE Secure Connections with MITM and app-layer AEAD"] -.blocks.-> A5
    D1["Detect: new pairing and bond events on sensitive hosts"] -.monitors.-> A5
    D2["Detect: Bluetooth enabled against policy"] -.monitors.-> A2
```

## 4. Threat model

- **Preconditions:** Bluetooth radio enabled; unpatched stack or firmware; discoverable mode or Just Works pairing; attacker within range.
- **Assets at risk / impact:** endpoint compromise, keystroke and audio interception, data exfiltration via paired devices, compromise of BLE products (locks, medical, wearables).
- **Affected environments:** Windows, macOS, Linux, Android and iOS endpoints; servers and kiosks with unused radios; BLE products and IoT gateways.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | MDM minimum OS versions covering BlueBorne, KNOB and later stack fixes; peripheral firmware updates | Prevent | P1 |
| Endpoint | Intune Bluetooth CSP: `AllowDiscoverableMode` = 0, `ServicesAllowedList` restricted | Prevent | P1 |
| Server/kiosk | Radio disabled in BIOS or service stopped | Prevent | P1 |
| Linux | `bluetooth.service` disabled where unneeded; restrictive `main.conf` | Prevent | P2 |
| Product | LE Secure Connections, MITM pairing, 16-byte keys, app-layer AEAD | Prevent | P1 |
| Monitoring | Pairing/bond events, Bluetooth device inventory, policy drift | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Pull MDM/EDR inventory: OS and Bluetooth driver versions, whether Bluetooth is enabled, paired devices per host.
- Identify host classes that do not need Bluetooth (servers, kiosks, shared terminals, secure-area workstations).
- For products you build, document pairing method and characteristic protection (see [Bluetooth / BLE attacks](../07-embedded-iot-radio/05-bluetooth-ble-attacks.md)).

### Phase 2 — Implement

1. **Patch levels.** Set minimum OS versions in MDM so devices carry the BlueBorne (2017) and KNOB (CVE-2019-9506) fixes and later Bluetooth stack patches; update Bluetooth firmware on peripherals.
2. **Windows (Intune / Policy CSP).** `Bluetooth/AllowDiscoverableMode` = 0; `Bluetooth/ServicesAllowedList` limited to the required profile UUIDs; on servers and kiosks disable the radio in BIOS or stop the service.

```powershell
# Servers/kiosks: disable Bluetooth Support Service and the radio device (run as admin)
Stop-Service -Name bthserv -Force
Set-Service -Name bthserv -StartupType Disabled
Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
  Disable-PnpDevice -Confirm:$false
```

3. **Linux (BlueZ).** Stop `bluetooth.service` where not needed (`systemctl disable --now bluetooth`, optionally `systemctl mask bluetooth`). Otherwise restrict pairing:

```ini
# /etc/bluetooth/main.conf
[General]
DiscoverableTimeout = 60
JustWorksRepairing = never
SecureConnections = only
[Policy]
AutoEnable = false
```

4. **macOS.** Use MDM restrictions and configuration profiles to control Bluetooth on managed Macs where policy requires it, and keep macOS at a supported version.
5. **BLE products.** Require LE Secure Connections with MITM protection (numeric comparison or passkey) and 16-byte encryption keys, and add application-layer authenticated encryption (for example AES-GCM with keys exchanged out of band).
6. **Peripherals policy.** Maintain an approved list of Bluetooth peripherals for sensitive roles; prefer wired input devices in high-security areas.

### Phase 3 — Roll out

- **Pilot:** apply the CSP and service changes to IT devices and a kiosk group; confirm headsets/keyboards still work with the allowed-services list.
- **Broad:** roll out by device group; communicate to users.
- **Enforce:** conditional access blocks devices below minimum OS; compliance policies flag Bluetooth enabled on prohibited host classes.
- **Compatibility risks:** an incomplete `ServicesAllowedList` breaks audio or HID; disabling radios on laptops affects collaboration headsets. Rollback: remove the CSP from the affected group.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| MDM minimum OS / patch compliance | Endpoint management | M |
| Intune Bluetooth policy | Endpoint management | S |
| Server/kiosk radio disablement | Infrastructure ops | S |
| Linux BlueZ hardening | Linux admins | S |
| BLE product pairing requirements | Product engineering | M |

## 7. Verification and testing

- `bluetoothctl show` confirms `Discoverable: no` and a current stack version; `systemctl is-enabled bluetooth` returns `disabled` or `masked` on servers.
- Intune configuration report shows the Bluetooth policy applied and compliant.
- Patch reports confirm all devices meet minimum OS/firmware.

```bash
# Linux fleet check (run via configuration management)
state=$(systemctl is-enabled bluetooth 2>/dev/null || echo absent)
case "$HOSTCLASS:$state" in
  server:enabled|kiosk:enabled) echo "NONCOMPLIANT bluetooth enabled"; exit 1 ;;
esac
grep -q '^SecureConnections *= *only' /etc/bluetooth/main.conf 2>/dev/null || echo "WARN: SC not enforced"
```

## 8. Detection and monitoring

- **Log sources:** bluetoothd journal, Windows Kernel-PnP device events and Defender for Endpoint device events, MDM inventory, EDR.
- **Key signals:** new pairing and bond events in the bluetoothd journal, new Bluetooth devices in EDR/MDM inventory on sensitive hosts, Bluetooth enabled where policy says it should be off, Bluetooth service crashes.

```kusto
// KQL (Defender for Endpoint): Bluetooth devices connected on servers or kiosks
DeviceEvents
| where ActionType == "PnpDeviceConnected"
| extend P = parse_json(AdditionalFields)
| where tostring(P.ClassName) == "Bluetooth"
| join kind=inner (DeviceInfo | where DeviceType in ("Server") or DeviceName startswith "KIOSK"
    | distinct DeviceId) on DeviceId
| project Timestamp, DeviceName, tostring(P.DeviceDescription)
```

- **Expected false positives:** technicians pairing devices during maintenance, newly purchased approved peripherals.

## 9. Incident response playbook

1. **Triage:** identify the host, paired device and stack version; check EDR for suspicious processes around the pairing or crash time.
2. **Contain:** remove the bond, disable Bluetooth via MDM, isolate the host with EDR if exploitation is suspected.
3. **Eradicate:** patch the stack/driver; reimage hosts with signs of code execution.
4. **Recover:** restore approved peripherals only; verify compliance status.
5. **Lessons learned:** tighten the profile allowlist; extend radio disablement to more host classes.

## 10. Implementation checklist

- [ ] Bluetooth inventory from MDM/EDR, including paired devices
- [ ] Minimum OS/firmware versions enforced covering BlueBorne and KNOB
- [ ] `AllowDiscoverableMode` = 0 applied to Windows fleet
- [ ] `ServicesAllowedList` restricted to required profiles
- [ ] Bluetooth disabled on servers and kiosks (BIOS or service)
- [ ] BlueZ `SecureConnections = only`, `JustWorksRepairing = never`, `AutoEnable = false`
- [ ] BLE products use LE Secure Connections with MITM and app-layer AEAD
- [ ] Approved peripheral list for sensitive roles
- [ ] Alerts on new bonds and policy drift on sensitive hosts

## 11. References

- NIST SP 800-121 Rev. 2, Guide to Bluetooth Security
- Bluetooth SIG security notices (KNOB, BLURtooth, BLUFFS)
- Microsoft Policy CSP — Bluetooth
- BlueZ `main.conf` documentation
- CIS Benchmarks for Windows, macOS and Linux (Bluetooth-related recommendations)
