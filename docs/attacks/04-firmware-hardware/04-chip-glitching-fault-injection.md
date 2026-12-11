# Chip glitching / fault injection

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [JTAG / SWD debug port access](../04-firmware-hardware/03-jtag-swd-debug-port-access.md), [Power / EM side-channel analysis](../04-firmware-hardware/08-power-em-side-channel-analysis-spa-dpa.md), [Bootloader attacks](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md), [Rowhammer](../03-cpu-side-channels/02-rowhammer.md)
> **Standards:** CWE-1247 (Improper Protection Against Voltage and Clock Glitches), CWE-1319 (Improper Protection against Electromagnetic Fault Injection), CWE-1332 (Improper Handling of Faults that Lead to Instruction Skips)

## 1. Summary

Fault injection deliberately disturbs a chip's supply voltage, clock, or exposes it to an electromagnetic or laser pulse at a precise moment so that one instruction misexecutes — turning a failed PIN or signature check into success, or unlocking a protected memory read. It needs physical access, but equipment is now cheap. The most important control is **using silicon with active glitch detectors configured to reset/zeroize, combined with fault-hardened code (redundant, inverted, randomly-timed checks that fail closed)** for every security decision.

## 2. How the attack works

By briefly disturbing a chip's power, clock, or exposing it to an electromagnetic or laser pulse at a precise moment, an attacker induces a computational error — for example skipping a security check or corrupting a comparison — that lets them bypass authentication or extract secrets.

A precisely-timed disturbance — a brief voltage drop, a clock pulse that is too fast, or an electromagnetic or laser pulse aimed at the die — causes the CPU to misexecute one instruction: skip a branch, misread a comparison, or corrupt a loaded value. Attackers use this to make a failed PIN/signature check return success, to force a secure-boot check to pass, or to dump memory that should be locked. It typically requires physical access and tuning of the glitch parameters, but equipment is now inexpensive.

Why single checks are fragile: a security decision that compiles to one compare-and-branch, with "success" encoded as 0 or 1, can be flipped by a single fault. Repeated attempts at the same deterministic moment let an attacker tune timing until it works; the defense therefore aims to (1) detect the disturbance in hardware, (2) require multiple independent faults to change the outcome, and (3) make timing unpredictable.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Physical access to target board"] --> A2["Identify timing of security check"]
    A2 --> A3["Inject voltage clock EM or laser disturbance"]
    A3 --> A4["Instruction skipped or comparison corrupted"]
    A4 --> A5["Check returns success or lock bypassed"]
    A5 --> A6["Unauthorized boot, PIN bypass, or memory dump"]

    C1["Random delays and jitter before decisions"] -.blocks.-> A2
    C2["BOR, clock monitor, voltage and light sensors reset chip"] -.blocks.-> A3
    C3["Redundant inverted checks and control-flow counters"] -.blocks.-> A4
    C4["Hamming-distant success constants and fail-closed default"] -.blocks.-> A5
    C5["Secure element evaluated against fault attacks"] -.blocks.-> A6

    D1["Reset-cause register logged each boot"] -.detects.-> A3
    D2["Tamper counters and burst-of-resets alert"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** physical possession of the device for enough time to tune parameters (often hours), ability to access power/clock lines or the package surface, a security decision implemented as a single unprotected check, and no (or permissive) on-chip glitch detection.
- **Assets at risk / impact:** secure-boot integrity, PIN/password retry limits, readout protection, cryptographic keys (fault attacks on crypto can leak keys, e.g., differential fault analysis), anti-rollback counters.
- **Affected environments:** microcontrollers and SoCs in IoT devices, hardware wallets, smart cards, payment terminals, automotive ECUs, game consoles, TPMs/secure elements of insufficient grade.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Silicon | Brown-out reset at strictest tolerable level; clock security system | Prevent / Detect | P1 |
| Silicon | Voltage, temperature, light and EM sensors on secure MCUs set to reset/zeroize | Prevent | P1 |
| Component | Secure element evaluated vs. fault attacks (CC EAL5+ AVA_VAN.5, SESIP/PSA Certified physical-attack levels) | Prevent | P1 |
| Code | Redundant inverted checks, non-trivial constants, fail-closed defaults | Prevent | P1 |
| Code | Random delays, control-flow counters | Prevent | P2 |
| Boot stack | MCUboot FIH profile, TF-M fault-injection hardening | Prevent | P1 |
| Build | Prevent compiler merging redundant checks; verify disassembly | Prevent | P2 |
| Physical | Shielding, tamper meshes, enclosure sensors | Prevent / Detect | P3 |
| Telemetry | Log reset cause and tamper counters; alert on bursts | Detect | P2 |
| Policy | Lockout / zeroize after repeated tamper events | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every security-critical decision in firmware: signature verification, PIN compare, debug unlock, rollback check, key unwrap.
- For each, review the disassembly: is it a single branch? Is "success" 0/1? Is the default path fail-open?
- List the silicon's available detectors (BOR levels, CSS, tamper pins, voltage/light sensors) and their current configuration in production option bytes.
- Check whether the secure-boot stack's FIH options are enabled.
- Decide assurance target per product (consumer IoT vs. payment/hardware wallet), which drives whether a certified secure element is required.

### Phase 2 — Implement

1. **Enable built-in glitch detectors** at the highest strictness the product can tolerate: brown-out reset (BOR) level, clock security system / clock monitors, and voltage, temperature and light sensors on secure MCUs. Configure each to reset or zeroize rather than just log.
2. **Use evaluated secure elements** for keys and PIN checks: Common Criteria EAL5+ with AVA_VAN.5, or an SESIP/PSA Certified level that covers physical attacks.
3. **Harden security-critical code:**
   - Use non-trivial constants for success and failure (not 0/1).
   - Check twice, with the comparison inverted the second time.
   - Add random delays before sensitive decisions.
   - Use control-flow counters to catch skipped steps.
   - Default to fail-closed.
4. **Use FIH options in secure-boot stacks**: MCUboot's FIH profile settings and TF-M's fault-injection hardening.
5. **Stop the compiler from merging redundant checks** (use `volatile` or the library's FIH macros), and confirm in the disassembly that both checks remain.
6. **Rate-limit and escalate**: persist a tamper counter in protected storage; after N detector-triggered resets, require a long backoff or zeroize secrets.

Redundant, fault-hardened check (C):

```c
#define AUTH_OK   0x3CA5C35Au   /* non-trivial values, Hamming-distant */
#define AUTH_FAIL 0xC35A3CA5u
volatile uint32_t r = verify_signature(img);   /* returns AUTH_OK/AUTH_FAIL */
random_delay();
if (r != AUTH_OK)  goto fail;
random_delay();
if (~r != ~AUTH_OK) goto fail;   /* second, independent check */
boot_image(img);
```

Control-flow counter pattern (C):

```c
volatile uint32_t steps = 0;
if (check_version(img) != AUTH_OK) goto fail;   steps += 3;
if (check_hash(img)    != AUTH_OK) goto fail;   steps += 5;
if (check_sig(img)     != AUTH_OK) goto fail;   steps += 7;
random_delay();
if (steps != 15u) goto fail;          /* a skipped step changes the sum */
boot_image(img);
fail:
    secure_halt();                    /* fail closed, never fall through */
```

MCUboot FIH configuration (Zephyr Kconfig fragment; option names per MCUboot docs):

```ini
# mcuboot prj.conf / board overlay
CONFIG_BOOT_FIH_PROFILE_HIGH=y
CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y
CONFIG_BOOT_VALIDATE_SLOT0=y
```

TF-M: build with the fault-injection hardening profile (`TFM_FIH_PROFILE` set to `HIGH` in the CMake configuration) for the secure image.

Reset-cause logging at boot (STM32 HAL, C):

```c
uint32_t csr = RCC->CSR;
if (__HAL_RCC_GET_FLAG(RCC_FLAG_BORRST)) log_event(EVT_RESET_BROWNOUT);
if (__HAL_RCC_GET_FLAG(RCC_FLAG_IWDGRST)) log_event(EVT_RESET_WATCHDOG);
if (__HAL_RCC_GET_FLAG(RCC_FLAG_PINRST)) log_event(EVT_RESET_PIN);
__HAL_RCC_CLEAR_RESET_FLAGS();
persist_tamper_counter_if_suspicious(csr);
```

### Phase 3 — Roll out

- **Pilot:** enable detectors at strict levels on engineering units; run environmental and power-quality testing (cold start, battery sag, motor noise) to find nuisance resets.
- **Broad:** ship hardened firmware via the signed update channel; confirm the redundant checks survive each compiler/toolchain upgrade.
- **Enforce:** make FIH-on and detector configuration part of release gating; require lab evaluation for high-assurance SKUs.
- **Compatibility risks:** strict BOR levels can cause resets on weak batteries; random delays slightly increase boot time; zeroize-on-tamper can brick units in harsh environments — tune thresholds.
- **Rollback:** detector levels in option bytes can usually be relaxed via signed update if nuisance resets appear; keep the code hardening permanently.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Security-decision inventory and disassembly review | Firmware security | M |
| Detector configuration and environmental testing | Hardware / firmware engineering | M |
| Code hardening and FIH enablement | Firmware engineering | M |
| Secure element selection and certification evidence | Hardware architecture / product security | L |
| Third-party fault-injection evaluation | Product security (vendor management) | L |
| Reset-cause telemetry and alerting | IoT platform team | S |

## 7. Verification and testing

- Review option bytes and the BOR/clock-monitor configuration in the production image.
- Confirm the redundant checks survive in the compiled binary (inspect disassembly with `objdump -d` / `arm-none-eabi-objdump -d`; add a CI script that greps for both compare sites in the target function).
- Unit tests: inject simulated faults in a host build (e.g., force `verify_signature` to return a corrupted value, skip a step counter increment) and assert that boot fails closed.
- Fault simulation tools on the compiled binary, if available in your toolchain, to estimate single-fault resistance.
- Commission a fault-injection evaluation from an accredited lab for high-assurance products (authorized, in scope).

## 8. Detection and monitoring

**Log sources:** device boot logs with reset-cause register (for example RCC_CSR on STM32), secure-element tamper counters, IoT telemetry, RMA/failure-analysis records.

**Key signals:**
- Bursts of brown-out, clock-failure or tamper resets on a single device, which suggest someone is tuning a glitch.
- Many failed signature/PIN checks interleaved with abnormal resets.
- A device suddenly booting an image that does not match a released hash.

Example alert condition (SPL, field names illustrative):

```spl
index=iot sourcetype=device:boot
  reset_cause IN ("BROWNOUT","CLOCK_FAIL","TAMPER")
| bin _time span=1h
| stats count by device_id, _time
| where count >= 20
```

**Expected false positives:** devices on failing power supplies or batteries, units in high-EMI industrial environments, lab and test units, firmware bugs causing watchdog loops.

## 9. Incident response playbook

1. **Triage:** confirm the reset-burst pattern; check device location, owner, and power history; separate hardware faults from deliberate tampering.
2. **Contain:** revoke or suspend the device's credentials; if PIN/secret retry counters may have been bypassed, treat secrets on the device as exposed.
3. **Investigate:** retrieve the device if possible for authorized failure analysis (decapsulation marks, added wires/capacitor removal on power rails).
4. **Eradicate:** rotate any keys stored on or derivable from the device; if a common firmware weakness is found, patch the check and push a signed update fleet-wide.
5. **Recover:** reprovision or replace the device with new identity; raise detector strictness if the attack succeeded.
6. **Lessons learned:** feed the attacked decision point into code review checklists; consider moving the secret into a certified secure element.

## 10. Implementation checklist

- [ ] All security-critical decisions inventoried and reviewed in disassembly
- [ ] BOR, clock monitor and available sensors enabled, set to reset/zeroize
- [ ] Non-trivial success/failure constants used everywhere
- [ ] Redundant inverted checks and random delays on each decision
- [ ] Control-flow counters on multi-step verification
- [ ] Fail-closed default paths verified
- [ ] MCUboot FIH / TF-M FIH profile enabled
- [ ] CI check that redundant checks survive compilation
- [ ] Keys and PINs held in an evaluated secure element (high-assurance SKUs)
- [ ] Reset cause and tamper counters logged and alerted on bursts
- [ ] Accredited lab fault-injection evaluation completed for high-assurance products

## 11. References

- Common Criteria: AVA_VAN.5 and the JIL "Application of Attack Potential to Smartcards" guidance
- GlobalPlatform SESIP (Security Evaluation Standard for IoT Platforms)
- PSA Certified Level 3 (physical attack resistance)
- MCUboot documentation: fault injection hardening (FIH)
- Trusted Firmware-M documentation: fault injection hardening
- Arm Platform Security Architecture: Firmware Framework guidance on physical attacks
- MITRE CWE-1247, CWE-1319, CWE-1332
- Microcontroller reference manuals: brown-out reset, clock security system, tamper detection sections
