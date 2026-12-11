# Serial (UART) console access

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Firmware dumping via SPI / I²C flash](../07-embedded-iot-radio/02-firmware-dumping-via-spi-i-c-flash.md), [JTAG / SWD debug port access](../04-firmware-hardware/03-jtag-swd-debug-port-access.md), [Bootloader attacks / defeating secure boot](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [Default credentials](../09-authentication-session/12-default-credentials.md)
> **Standards:** CWE-1191 (On-Chip Debug and Test Interface With Improper Access Control) / CWE-1299 / CWE-798 (Use of Hard-coded Credentials) / CWE-306 / ETSI EN 303 645 provisions 5.1 and 5.6

## 1. Summary

Many embedded boards ship with a development UART console still enabled. Anyone with brief physical access can attach a cheap USB-to-serial adapter and land in an unauthenticated bootloader prompt or a root shell, exposing every secret on the device and enabling persistent firmware modification. The control that matters most is a production build that has no interactive bootloader and no unauthenticated console, backed by unique per-device credentials and secure boot.

## 2. How the attack works

Embedded boards expose a UART serial console for development. If it is left active in production, connecting to those pins often drops the attacker into a bootloader or root shell with no authentication, giving direct control of the device.

On most boards the console is just three or four pads (ground, TX, RX, sometimes VCC). An attacker identifies them with a logic analyzer or multimeter, attaches a USB-to-serial adapter, and watches the boot log. Frequently the console drops to an unauthenticated bootloader prompt (for example U-Boot) that can load custom firmware or dump memory, or to a root shell with no password. From there the device's secrets and logic are fully exposed, and changes to the boot environment (such as `bootargs`) can persist across reboots.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker gains physical access to device"] --> A2["Locates UART pads on PCB"]
    A2 --> A3["Attaches USB-serial adapter and reads boot log"]
    A3 --> A4["Interrupts autoboot to bootloader prompt"]
    A3 --> A5["Reaches Linux login or root shell"]
    A4 --> A6["Alters bootargs or loads unsigned image"]
    A5 --> A7["Extracts secrets and pivots to fleet"]
    C1["Tamper-evident enclosure and seals"] -.blocks.-> A1
    C2["Depopulated header and no labeled pads"] -.blocks.-> A2
    C3["eFuse-disabled UART boot or download mode"] -.blocks.-> A3
    C4["BOOTDELAY -2 or keyed autoboot or no CMDLINE"] -.blocks.-> A4
    C5["Masked serial getty or authenticated login"] -.blocks.-> A5
    C6["Secure boot and signed read-only environment"] -.blocks.-> A6
    C7["Unique per-device credentials and keys in secure element"] -.blocks.-> A7
    D1["Detect: tamper switch event and reboot telemetry"] -.monitors.-> A1
    D2["Detect: attestation reports unexpected firmware hash"] -.monitors.-> A6
```

## 4. Threat model

- **Preconditions:** physical access to the board (supply chain, field-deployed unit, purchased device); exposed or easily located UART pads; a bootloader that allows interruption, or a console with no or a shared password.
- **Assets at risk / impact:** device firmware and configuration, per-device and fleet credentials (Wi-Fi PSKs, cloud certificates, API keys), integrity of the device's function, and any network the device can reach. A fleet-shared root password turns one compromised unit into a fleet-wide compromise.
- **Affected environments:** embedded Linux devices (routers, cameras, gateways, set-top boxes), RTOS devices with debug shells, industrial controllers, automotive ECUs, any product based on U-Boot, Barebox or vendor bootloaders.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Bootloader | Disable interactive prompt (`CONFIG_BOOTDELAY=-2`, keyed autoboot or no `CONFIG_CMDLINE`) | Prevent | P1 |
| Bootloader | Signed, read-only environment so `bootargs` cannot be altered | Prevent | P1 |
| OS | Remove serial console from bootargs, mask `serial-getty@`, or require `login` | Prevent | P1 |
| Credentials | Unique per-device password or key, or set at first use; no empty/shared hashes | Prevent | P1 |
| Boot chain | Secure boot with public-key hash burned in eFuses/OTP | Prevent | P1 |
| Hardware | Depopulate header and unlabeled test pads; disable UART boot modes via eFuses | Prevent | P2 |
| Physical | Tamper-evident seals, enclosure-open switches | Detect | P2 |
| Fleet | Remote attestation of firmware/config hash, reboot and boot-mode telemetry | Detect | P2 |
| Process | RMA/field-return procedure that re-flashes and re-keys devices | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every product SKU and board revision; record SoC, bootloader and version, and whether UART pads or headers are populated.
- On a production sample (in a lab), capture the boot log and record: does the bootloader offer an abort prompt, does the kernel log to the console, does a getty appear, and what credentials does it accept.
- Extract the production rootfs from the build output and check `/etc/shadow` for empty, default or identical hashes across units.
- Review the bootloader defconfig and environment storage: is the environment writable, unsigned or falling back to defaults?
- Check the SoC reference manual for UART/USB download boot modes and the eFuses that disable them.

### Phase 2 — Implement

1. **Lock the bootloader.** Build production images with no abort window or a keyed stop string; the strictest option removes the command line entirely.

```text
# U-Boot production defconfig fragment
CONFIG_BOOTDELAY=-2
CONFIG_AUTOBOOT_KEYED=y
CONFIG_AUTOBOOT_ENCRYPTION=y
CONFIG_AUTOBOOT_STOP_STR_SHA256="<sha256-of-service-unlock-string>"
# CONFIG_CMDLINE is not set   # strictest option: no interactive shell
```

2. **Protect the environment.** Keep the U-Boot environment read-only or compiled in (for example use a default environment only, or a signed FIT image whose configuration carries `bootargs`), so an altered environment cannot change the boot flow. Enable FIT signature verification (`CONFIG_FIT_SIGNATURE=y`) as part of the secure-boot chain.
3. **Remove or authenticate the Linux console.** Drop `console=ttyS*` from production bootargs (or keep kernel output only) and mask the serial getty.

```bash
# Production image post-build step (systemd-based rootfs)
systemctl --root="$ROOTFS" mask serial-getty@ttyS0.service
systemctl --root="$ROOTFS" mask getty@ttyS0.service
# If a console must remain, use agetty -> login (never autologin)
grep -R -- "--autologin" "$ROOTFS"/etc/systemd && exit 1 || true
```

4. **Credentials.** Generate a unique per-device password or SSH key at manufacturing, or force the user to set one at first use (ETSI EN 303 645 provision 5.1, UK PSTI regulations). Never ship a fleet-wide root password; lock the root account (`passwd -l root`) where remote admin uses keys.
5. **Hardware.** Depopulate the UART header and unlabeled test pads on production boards; burn the SoC eFuses/OTP bits that disable UART/USB download boot where available; consider routing debug signals only through a test fixture connector.
6. **Secure boot.** Burn the public-key hash for the boot chain and lock the eFuses so a modified bootloader or kernel loaded via any path will not run.
7. **Authorized service access.** If field service needs a console, gate it behind a per-device challenge-response unlock (signed token tied to device serial) rather than a static password.

### Phase 3 — Roll out

- **Pilot:** apply on one SKU's next firmware release; validate manufacturing test flows (which often rely on the console) still work via a test-mode fixture or a dedicated factory image.
- **Broad:** propagate the defconfig fragment and rootfs checks into the shared BSP/Yocto layer for all products.
- **Enforce:** CI gate fails any production build that violates the checks below; eFuse burning becomes a mandatory manufacturing step.
- **Compatibility risks:** eFuse changes are irreversible; field-return debugging becomes harder; already-shipped units need an OTA update that locks the environment. Rollback: keep a signed service-unlock path, never an unsigned one.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Bootloader defconfig and environment hardening | Embedded/BSP engineer | M |
| Console and getty removal, credential provisioning | Embedded Linux engineer | M |
| Per-device credential generation in factory | Manufacturing engineering | M |
| PCB depopulation and eFuse programming | Hardware engineer | S |
| CI gate and attestation telemetry | DevSecOps / fleet platform | M |

## 7. Verification and testing

- **CI config assertion:** fail the build if the production defconfig lacks the expected values.

```bash
#!/bin/sh
cfg=build/u-boot/.config
grep -qx 'CONFIG_BOOTDELAY=-2' "$cfg" || { echo "BOOTDELAY not -2"; exit 1; }
grep -qx '# CONFIG_CMDLINE is not set' "$cfg" || grep -qx 'CONFIG_AUTOBOOT_KEYED=y' "$cfg" \
  || { echo "interactive prompt reachable"; exit 1; }
# no empty password hashes in rootfs
awk -F: '$2=="" {print "empty hash: "$1; bad=1} END{exit bad}' rootfs/etc/shadow
```

- **Shared-hash check:** across a sample of manufactured units' provisioning records, assert that no two devices share a password hash or SSH host key.
- **Bench test (authorized, own device):** on a production unit, confirm the boot log ends without a bootloader prompt or unauthenticated shell, and that keystrokes during boot have no effect.
- **eFuse audit:** read the SoC's fuse summary in manufacturing test and assert the UART-boot-disable and secure-boot bits are set.

## 8. Detection and monitoring

- **Log sources:** device telemetry (boot reason, reboot count, boot mode), remote attestation service, tamper-switch GPIO events, manufacturing/RMA records.
- **Key signals:** unexpected reboots or watchdog resets, boot-mode changes, attestation hash mismatches, enclosure-open events, a device going offline then reappearing with a different firmware hash.

```yaml
# Fleet alert condition (pseudo-rule for your telemetry pipeline)
name: device-firmware-or-tamper-anomaly
when:
  any:
    - event: attestation_result
      condition: measured_hash not in approved_firmware_hashes
    - event: tamper_switch
      condition: state == "open" and device.status != "in_service_window"
    - event: boot_report
      condition: boot_mode != "normal" or bootargs_hash != expected
action: quarantine_device_credentials, page: iot-security-oncall
```

- **Expected false positives:** legitimate service visits and RMA handling (correlate with work orders), staged firmware rollouts where the approved hash list lags.

## 9. Incident response playbook

1. **Triage:** confirm the alert against service records; identify device ID, location, firmware version and last known-good attestation.
2. **Contain:** revoke the device's cloud certificate/tokens and move it to a quarantine policy; if a shared credential may be exposed, treat every device sharing it as affected.
3. **Eradicate:** recover the device if possible for forensic imaging; re-flash a signed image; rotate all secrets that were stored on it.
4. **Recover:** re-provision with new unique credentials; verify attestation returns to an approved hash before restoring service.
5. **Lessons learned:** if console access was achieved, trace which control failed (prompt, getty, fuses) and fix it in the BSP and CI gate; push an OTA update to the fleet.

## 10. Implementation checklist

- [ ] Production U-Boot defconfig sets `CONFIG_BOOTDELAY=-2` and keyed autoboot or no `CONFIG_CMDLINE`
- [ ] Bootloader environment is read-only or signed; FIT signature verification enabled
- [ ] `console=ttyS*` removed from production bootargs (or kernel output only)
- [ ] `serial-getty@ttyS0.service` masked or bound to authenticated `login`
- [ ] Unique per-device credentials provisioned at manufacturing or first use
- [ ] CI checks for empty or fleet-shared hashes in `/etc/shadow`
- [ ] UART header and test pads depopulated on production boards
- [ ] eFuses/OTP set to disable UART/USB download boot and enforce secure boot
- [ ] Signed challenge-response service unlock replaces static service passwords
- [ ] Tamper switches or seals on high-value devices, events sent to telemetry
- [ ] Remote attestation alerts on unknown firmware/config hashes
- [ ] Incident playbook includes credential revocation and fleet-wide rotation

## 11. References

- ETSI EN 303 645, Cyber Security for Consumer Internet of Things: Baseline Requirements
- UK Product Security and Telecommunications Infrastructure (PSTI) Act and security requirements regulations
- U-Boot documentation: Autoboot, Verified Boot (FIT signature) and Kconfig reference
- OWASP IoT Top 10 and OWASP Firmware Security Testing Methodology (FSTM)
- NIST IR 8259A, IoT Device Cybersecurity Capability Core Baseline
- MITRE CWE-1191, CWE-798, CWE-306
