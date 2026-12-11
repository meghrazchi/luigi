# Firmware dumping via SPI / I²C flash

> **Category:** Embedded / IoT / radio · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Serial (UART) console access](../07-embedded-iot-radio/01-serial-uart-console-access.md), [JTAG / SWD debug port access](../04-firmware-hardware/03-jtag-swd-debug-port-access.md), [Bootloader attacks / defeating secure boot](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md)
> **Standards:** CWE-311 (Missing Encryption of Sensitive Data) / CWE-798 (Use of Hard-coded Credentials) / CWE-1326 / ETSI EN 303 645 provisions 5.4 and 5.7

## 1. Summary

A device's firmware usually sits on an external SPI or I²C flash chip that anyone with physical access can read with an inexpensive programmer. The dump exposes the filesystem, hardcoded keys and credentials, and lets an attacker diff updates to find patched bugs or write back a modified image. The control that matters most is to keep no usable secrets in plaintext flash (flash encryption plus a secure element), combined with secure boot so a rewritten image will not run.

## 2. How the attack works

The firmware usually lives on an external SPI or I²C flash chip in a standard package. An attacker clips a programmer onto the chip in place, or desolders it, and reads the entire image with inexpensive hardware. From that image they recover the filesystem, hardcoded credentials, API keys and certificates, and can diff it against updates to find patched vulnerabilities. Writing a modified image back is the natural next step if secure boot does not prevent it. Microcontrollers with internal flash are similarly exposed through their debug interface if readout protection is not enabled.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Physical access to device"] --> A2["Identify external flash or MCU debug interface"]
    A2 --> A3["Read full flash image with programmer"]
    A3 --> A4["Extract filesystem, keys, certificates"]
    A4 --> A5["Diff updates to find patched bugs"]
    A4 --> A6["Reuse credentials against cloud or fleet"]
    A3 --> A7["Write modified image back"]
    C1["Tamper switches and seals"] -.blocks.-> A1
    C2["MCU readout protection RDP, APPROTECT"] -.blocks.-> A3
    C3["Flash encryption with key in eFuse or SE"] -.blocks.-> A4
    C4["Per-device secrets in secure element"] -.blocks.-> A6
    C5["Secure boot and signed updates with anti-rollback"] -.blocks.-> A7
    C6["CI secret scanning of release images"] -.blocks.-> A4
    D1["Detect: signature failure and attestation telemetry"] -.monitors.-> A7
    D2["Detect: per-device credential used from unknown source"] -.monitors.-> A6
```

## 4. Threat model

- **Preconditions:** physical access to one unit (purchased, stolen, field-deployed); firmware stored unencrypted, or MCU flash without readout protection; secrets stored in flash rather than in hardware-protected storage.
- **Assets at risk / impact:** firmware intellectual property, embedded credentials and certificates (often shared fleet-wide), vulnerability knowledge for remote attacks against the whole fleet, and device integrity if modified images can be written back.
- **Affected environments:** IoT and consumer devices, routers, cameras, industrial controllers, automotive ECUs, any board with external NOR/NAND/EEPROM or MCU internal flash.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Silicon | Readout protection (STM32 RDP, nRF APPROTECT, ESP32 flash encryption release mode) | Prevent | P1 |
| Data | Flash encryption and encrypted persistent storage (NVS encryption, fscrypt/dm-crypt) | Prevent | P1 |
| Keys | Per-device secrets in secure element / TPM / OP-TEE, never plaintext in flash | Prevent | P1 |
| Boot chain | Secure boot with key hash in locked eFuses/OTP; dm-verity rootfs | Prevent | P1 |
| Update | Signed update bundles plus anti-rollback counters | Prevent | P1 |
| Build | CI secret scanning of extracted release images | Prevent | P2 |
| Fleet | Report signature/anti-rollback failures; remote attestation | Detect | P2 |
| Physical | Tamper switches/seals on high-value units | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- For each product, record the storage (external SPI/I²C flash, eMMC, MCU internal flash) and the silicon security features available (readout protection, flash encryption, eFuses, secure element).
- Extract your own release image from the build output and inventory what secrets it contains: private keys, Wi-Fi PSKs, cloud credentials, shared passwords.
- Check whether secrets are fleet-wide or per-device, and whether the update format is signed and rollback-protected.
- Confirm the current state of eFuses / option bytes on a production sample.

### Phase 2 — Implement

1. **Enable readout protection.** STM32: option byte RDP Level 1 (0xBB) or irreversible Level 2 (0xCC) via STM32CubeProgrammer. Nordic nRF52/nRF53: enable APPROTECT in UICR (and on newer revisions, keep it enabled in firmware as Nordic documents). ESP32: flash encryption in release mode.
2. **Enable secure boot and flash encryption (ESP-IDF example).**

```text
# ESP-IDF sdkconfig (production)
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
CONFIG_NVS_ENCRYPTION=y
```

3. **Linux-class devices:** build a chain of NXP HABv4/AHAB (or the SoC equivalent) → signed U-Boot FIT → kernel → dm-verity rootfs; burn the public-key hash into eFuses/OTP and set the lock fuse.
4. **Move secrets off flash.** Keep per-device keys in a secure element (for example Microchip ATECC608, NXP SE050) or a TPM/OP-TEE; encrypt persistent data with fscrypt or dm-crypt using keys sealed to hardware. Device identity keys should be generated inside the secure element and never exported.
5. **Signed, rollback-protected updates.** Use Mender, SWUpdate or RAUC with signature verification, and enable anti-rollback counters so an older vulnerable image cannot be reflashed.

```text
# RAUC system.conf excerpt: verify bundles against a pinned keyring
[system]
compatible=acme-gateway
bootloader=uboot
[keyring]
path=/etc/rauc/ca.cert.pem
```

6. **Scan release images in CI** for embedded secrets (trufflehog or gitleaks on the extracted filesystem) and run a firmware review tool such as EMBA.

```yaml
# CI job: fail release if secrets are found in the image
firmware-secret-scan:
  stage: verify
  script:
    - mkdir -p out/rootfs && tar -xf build/rootfs.tar -C out/rootfs
    - gitleaks detect --no-git --source out/rootfs --exit-code 1
```

### Phase 3 — Roll out

- **Pilot:** enable on an engineering batch; verify manufacturing programming, OTA updates and field diagnostics still work with encryption and secure boot on.
- **Broad:** make eFuse burning and key provisioning a controlled manufacturing step with HSM-held signing keys.
- **Enforce:** release pipeline refuses unsigned images and images that fail secret scanning.
- **Compatibility risks:** RDP Level 2 and eFuse burns are irreversible (no debug, no recovery); a lost signing key bricks the update path; flash encryption changes manufacturing flash-programming steps. Rollback plan: staged burns, keep development-mode units separate, and back up signing keys in an HSM with split custody.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Readout protection and flash encryption | Firmware engineer | M |
| Secure boot chain and eFuse programming | BSP / security engineer | L |
| Secure element integration and key provisioning | Firmware + manufacturing | L |
| Signed OTA with anti-rollback | Platform / OTA team | M |
| CI secret scanning of images | DevSecOps | S |

## 7. Verification and testing

- **eFuse/option-byte audit:** `espefuse.py summary` shows flash-encryption and secure-boot eFuses burned and key blocks read/write-protected; STM32CubeProgrammer reports the expected RDP level; nRF UICR shows APPROTECT enabled.
- **Image check:** confirm the flash image read back on an authorized lab unit is ciphertext (high entropy, no recognizable filesystem headers).
- **Secure boot negative test:** on a lab unit, attempt an OTA install of an unsigned or older-version bundle and confirm it is rejected and logged.
- **CI:** secret scanning of the release image returns clean; a unit test asserts that the update client refuses bundles with bad signatures.

```python
# pytest: update client must reject tampered bundles (uses your test harness)
def test_rejects_tampered_bundle(update_client, signed_bundle):
    tampered = bytearray(signed_bundle)
    tampered[-100] ^= 0xFF
    result = update_client.install(bytes(tampered))
    assert result.status == "SIGNATURE_INVALID"
    assert update_client.active_version() == update_client.previous_version()
```

## 8. Detection and monitoring

- **Log sources:** device boot and update logs forwarded to fleet telemetry, remote attestation service, cloud IoT authentication logs, tamper switches.
- **Key signals:** secure-boot or signature verification failures, anti-rollback rejections, unknown firmware hashes in attestation, a device certificate used from two locations at once, credentials extracted from firmware used outside expected device IP ranges.

```kusto
// KQL: devices reporting signature or rollback failures (custom telemetry table)
DeviceBootEvents_CL
| where TimeGenerated > ago(24h)
| where EventType_s in ("SIG_VERIFY_FAIL", "ANTI_ROLLBACK_REJECT", "ATTEST_UNKNOWN_HASH")
| summarize Count = count(), FirstSeen = min(TimeGenerated) by DeviceId_s, EventType_s, FirmwareHash_s
| order by Count desc
```

- **Expected false positives:** corrupted downloads during OTA, devices in development mode, approved-hash lists not updated for a new release.

## 9. Incident response playbook

1. **Triage:** determine whether a dump exposed fleet-wide secrets (check the image inventory from Phase 1) or only per-device ones.
2. **Contain:** revoke affected device certificates and any shared credentials found in firmware; block those credentials at the cloud endpoint.
3. **Eradicate:** rotate secrets; ship an OTA update that removes hardcoded secrets and enables protections that can still be turned on in the field.
4. **Recover:** re-provision devices with per-device keys; confirm attestation hashes return to approved values.
5. **Lessons learned:** add the leaked secret type to CI scanning rules; prioritize hardware revision with secure element and readout protection.

## 10. Implementation checklist

- [ ] Storage and silicon security features inventoried for every product
- [ ] Readout protection enabled (RDP / APPROTECT / flash encryption release mode)
- [ ] Flash and persistent-data encryption enabled
- [ ] Per-device secrets stored in a secure element, TPM or OP-TEE
- [ ] Secure boot enabled with key hash burned and eFuses locked
- [ ] dm-verity or equivalent integrity on read-only root filesystem
- [ ] Update bundles signed; anti-rollback counters enabled
- [ ] Signing keys held in an HSM with split custody
- [ ] CI secret scanning and firmware review on every release image
- [ ] Signature/rollback failures and unknown hashes reported to telemetry
- [ ] Playbook for revoking credentials discovered in a dumped image

## 11. References

- Espressif ESP-IDF Programming Guide: Secure Boot V2 and Flash Encryption
- ST AN5156 / STM32 reference manuals: Readout Protection (RDP)
- Nordic Semiconductor documentation: Access port protection (APPROTECT)
- NXP AN4581 (HABv4) and AHAB application notes
- Linux kernel documentation: dm-verity, fscrypt
- ETSI EN 303 645; NIST IR 8259A; OWASP Firmware Security Testing Methodology
