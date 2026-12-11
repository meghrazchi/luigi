# JTAG / SWD debug port access

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md), [Serial (UART) console access](../07-embedded-iot-radio/01-serial-uart-console-access.md), [Firmware dumping via SPI / I²C flash](../07-embedded-iot-radio/02-firmware-dumping-via-spi-i-c-flash.md), [Bus sniffing](../07-embedded-iot-radio/04-bus-sniffing-can-i-c-spi.md)
> **Standards:** CWE-1191 (On-Chip Debug and Test Interface With Improper Access Control), CWE-1244 (Internal Asset Exposed to Unsafe Debug Access Level or State) / MITRE ATT&CK T1200 (Hardware Additions)

## 1. Summary

JTAG and SWD are a chip's manufacturing and debug interfaces; if left enabled on production hardware, anyone with brief physical access can halt the CPU, read and write all memory, and dump or replace the firmware — bypassing every software control. The control that matters most is **making debug lock (fuse/option-byte/APPROTECT) a mandatory, verified end-of-line manufacturing step**, combined with secure boot and encrypted flash so residual access yields nothing useful.

## 2. How the attack works

Hardware debug interfaces give direct read/write access to memory and the CPU. If left enabled on a production device, an attacker with physical access can halt the processor, dump memory and firmware, and bypass software protections entirely.

Through JTAG or SWD an attacker can halt the CPU, single-step it, read and write any register or memory, and dump the firmware image outright. On many consumer devices the test pads are unpopulated but still electrically live, so soldering a few wires is enough. This bypasses software authentication entirely because it operates beneath it.

Consequences that follow from an open debug port:
- Extraction of firmware, which enables offline reverse engineering and discovery of further vulnerabilities across the fleet.
- Extraction of device-unique secrets (keys, certificates, Wi-Fi credentials) stored in flash or RAM.
- Writing modified firmware or patching memory at runtime to disable checks.
- Partially locked parts can still be targeted by glitching the lock check (see the fault-injection document), which is why defense in depth matters.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker obtains device physically"] --> A2["Open enclosure and locate debug pads"]
    A2 --> A3["Connect debug probe to JTAG or SWD"]
    A3 --> A4["Halt CPU and read memory"]
    A4 --> A5["Dump firmware and secrets"]
    A5 --> A6["Clone keys or reflash modified firmware"]

    C1["Tamper-evident enclosure and case-open sensor"] -.blocks.-> A2
    C2["No headers, pads on inner layers or under BGA"] -.blocks.-> A2
    C3["Debug lock fuse: RDP2, APPROTECT, eFuse, JTAG_SMODE"] -.blocks.-> A3
    C4["Authenticated debug: ADAC or secure JTAG"] -.blocks.-> A4
    C5["Flash encryption with keys in OTP or secure element"] -.blocks.-> A5
    C6["Secure boot rejects unsigned image"] -.blocks.-> A6

    D1["Boot telemetry reports debug-lock state"] -.detects.-> C3
    D2["Tamper sensor event logged"] -.detects.-> A2
    D3["Attestation failure after reflash"] -.detects.-> A6
```

## 4. Threat model

- **Preconditions:** physical access to the device (owned, stolen, returned, or in transit/repair); debug interface not permanently disabled or authenticated; test points reachable.
- **Assets at risk / impact:** firmware IP, device identity keys and cloud credentials (enabling impersonation or fleet-wide attacks), user data, integrity of the device's firmware.
- **Affected environments:** microcontrollers (Arm Cortex-M, RISC-V, ESP32), application processors (i.MX, other Arm SoCs), routers, IoT devices, automotive ECUs, payment terminals, industrial controllers; also server boards with exposed debug headers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Silicon config | Permanent debug disable (RDP Level 2, APPROTECT, JTAG-disable eFuse, JTAG_SMODE) | Prevent | P1 |
| Manufacturing | End-of-line lock step plus automated read-back verification | Prevent / Detect | P1 |
| Silicon config | Authenticated debug (Arm PSA ADAC, i.MX secure JTAG) where field debug needed | Prevent | P1 |
| Firmware | Secure boot and flash encryption | Prevent | P1 |
| Secrets | Device keys in secure element / OTP, unique per device | Prevent | P2 |
| PCB | Remove headers, no exposed test pads, route debug on inner layers | Prevent | P2 |
| Enclosure | Tamper-evident seals, case-open sensors | Detect | P2 |
| Telemetry | Report debug-lock / secure-boot state in boot telemetry or attestation | Detect | P2 |
| Response | Revoke device credentials for unlocked or tampered units | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every SKU and its SoC/MCU, and the debug-lock mechanism the silicon offers.
- On sampled production units, read back lock state (option bytes, eFuse summary, UICR) in an authorized lab.
- Review PCB layouts for exposed headers/pads and check whether debug is enabled in the production firmware configuration.
- Determine whether secrets are per-device or shared across the fleet (shared secrets turn one dump into fleet compromise).
- Look for: RDP Level 0/1 on STM32, APPROTECT not enabled, JTAG eFuses unburned, secure boot/flash encryption disabled, populated debug headers.

### Phase 2 — Implement

1. **Make debug lock a mandatory end-of-line manufacturing step**, verified by the test station:
   - STM32: Readout Protection Level 2, which permanently disables SWD/JTAG.
   - Nordic nRF52/53/91: enable APPROTECT, plus SECUREAPPROTECT on TrustZone parts.
   - ESP32: burn the JTAG-disable eFuses and enable Secure Boot and flash encryption.
   - NXP i.MX: set the JTAG_SMODE fuse to secure JTAG or no-debug.
2. **Authenticated debug where field debugging is needed**: Arm PSA ADAC / certificate-based debug unlock, or i.MX secure JTAG with a challenge-response key held offline (in an HSM, with access logging).
3. **PCB hardening**: remove debug headers from production boards, avoid exposed test pads; where possible, route debug signals only to inner layers or under BGA packages.
4. **Pair the debug lock with secure boot and encrypted flash**, so firmware can't be extracted or replaced even if some debug access remains.
5. **Use per-device secrets** provisioned into a secure element or OTP so one compromised unit does not compromise the fleet.
6. **Firmware self-check**: at boot, read the lock state and refuse to provision cloud credentials (or report and quarantine) if unlocked.

Production lock commands (irreversible — run only in the controlled production flow):

```bash
# STM32: set RDP Level 2 with the vendor programmer during production
STM32_Programmer_CLI -c port=SWD -ob RDP=0xCC
# ESP32: review eFuse state after locking
espefuse.py summary
# Nordic: confirm APPROTECT with nrfjprog (attach should fail once locked)
nrfjprog --readregs
```

Firmware self-check of lock state (STM32 HAL example, C):

```c
#include "stm32f4xx_hal.h"
bool debug_locked(void) {
    FLASH_OBProgramInitTypeDef ob;
    HAL_FLASHEx_OBGetConfig(&ob);
    return ob.RDPLevel == OB_RDP_LEVEL_2;
}
void boot_policy(void) {
    if (!debug_locked()) {
        telemetry_report("debug_unlocked");
        disable_cloud_credentials();   /* fail closed for identity */
    }
}
```

Test-station gate (pseudo-config for the manufacturing line):

```yaml
end_of_line:
  steps:
    - program_firmware: signed_release.bin
    - enable_secure_boot: true
    - enable_flash_encryption: true
    - apply_debug_lock: rdp_level_2
    - verify:
        debugger_attach_must_fail: true
        read_back_lock_state: rdp_level_2
  on_failure: quarantine_unit
```

### Phase 3 — Roll out

- **Pilot:** lock a small batch; confirm RMA/returns process still works (locked units cannot be debugged — define a replacement or authenticated-debug path).
- **Broad:** enable the lock step on all lines; require 100% verification at the test station.
- **Enforce:** block shipment of any unit failing verification; add the check to manufacturing audit.
- **Compatibility risks:** RDP Level 2 and eFuse burns are irreversible — field firmware updates must use the secure bootloader, not the debugger; failure analysis on returned units becomes harder.
- **Rollback:** none for permanent locks; for staged rollout use reversible levels (e.g., RDP Level 1) only on engineering samples, never on shipped product.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Per-SKU lock mechanism selection | Embedded / hardware security | S |
| Test-station lock and verification step | Manufacturing test engineering | M |
| Secure boot and flash encryption enablement | Firmware engineering | M |
| Authenticated debug key infrastructure | Product security / PKI | L |
| PCB changes (headers, pad routing) | Hardware design | M |
| Telemetry and alerting on lock state | Cloud / IoT platform team | S |

## 7. Verification and testing

- Read back lock state on sampled production units: option bytes, `espefuse.py summary`, or UICR APPROTECT.
- In an authorized lab check, confirm that a debugger can no longer attach to a locked unit.
- Confirm secure boot rejects an unsigned image and flash contents read back (by authorized means) are encrypted.
- Unit test the firmware self-check: simulate unlocked state in a test build and confirm credentials are withheld and telemetry fires.
- Audit manufacturing logs: every shipped serial number has a "lock verified" record.
- For high-assurance products, commission an accredited lab physical-attack evaluation.

## 8. Detection and monitoring

**Log sources:** manufacturing test-station logs, device boot telemetry/attestation, IoT platform device registry, tamper-sensor events, RMA records.

**Key signals:**
- Any unit in the field reporting debug unlocked or secure boot disabled.
- Tamper/case-open events.
- Device identity used from two places at once (possible clone after key extraction).
- Firmware hash in attestation not matching a released build.

Example SIEM query (KQL over a custom IoT telemetry table; table and field names illustrative):

```kusto
DeviceBootTelemetry_CL
| where TimeGenerated > ago(1d)
| where debug_lock_state_s != "locked" or secure_boot_s != "enabled"
     or tamper_event_b == true
| summarize first_seen=min(TimeGenerated), last_seen=max(TimeGenerated)
    by device_id_s, fw_version_s, debug_lock_state_s, tamper_event_b
```

**Expected false positives:** engineering samples and lab units registered to production tenants, units repaired via authenticated debug, sensor faults.

## 9. Incident response playbook

1. **Triage:** identify the unit(s) reporting unlocked/tampered state; check manufacturing record and RMA history.
2. **Contain:** revoke the device's cloud credentials/certificates and block it at the IoT platform; if keys may be shared, assess fleet exposure.
3. **Investigate:** determine whether it is a manufacturing escape (lock step skipped) or field tampering; check other units from the same batch/line.
4. **Eradicate:** for manufacturing escapes, recall or lock affected units via the secure update path if the silicon allows; fix the test station gate.
5. **Recover:** reprovision new device identities; rotate any shared secrets and push firmware that no longer depends on them.
6. **Lessons learned:** add missing verification, move to per-device keys, update PCB design guidelines.

## 10. Implementation checklist

- [ ] Debug-lock mechanism identified for every SKU
- [ ] Lock step added to end-of-line flow for all production lines
- [ ] Test station verifies debugger attach fails and reads back lock state
- [ ] Secure boot enabled on all production units
- [ ] Flash encryption enabled where supported
- [ ] Per-device keys in secure element or OTP
- [ ] Debug headers removed and test pads not exposed on production PCBs
- [ ] Authenticated debug (ADAC / secure JTAG) with offline keys for field debug
- [ ] Firmware reports lock state in boot telemetry
- [ ] Alert on unlocked/tampered units in the field live
- [ ] Credential revocation procedure for compromised units documented

## 11. References

- Arm PSA Authenticated Debug Access Control (ADAC) specification
- PSA Certified Security Model and Level 2/3 requirements
- STMicroelectronics reference manuals: Readout protection (RDP) option bytes
- Nordic Semiconductor documentation: Access port protection (APPROTECT)
- Espressif ESP-IDF documentation: eFuse manager, Secure Boot V2, Flash Encryption
- NXP i.MX Security Reference Manual: Secure JTAG controller
- ETSI EN 303 645, Cyber Security for Consumer IoT
- NIST IR 8259A, IoT Device Cybersecurity Capability Core Baseline
- OWASP IoT Security Verification Standard (ISVS)
- MITRE CWE-1191 and CWE-1244
