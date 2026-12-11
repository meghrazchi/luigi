# Power / EM side-channel analysis (SPA / DPA)

> **Category:** Firmware / hardware · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md), [JTAG / SWD debug port access](../04-firmware-hardware/03-jtag-swd-debug-port-access.md), [Cache timing attacks (Flush+Reload, Prime+Probe)](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Hertzbleed (frequency side channel)](../03-cpu-side-channels/05-hertzbleed-frequency-side-channel.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md)
> **Standards:** CWE-1300 (Improper Protection of Physical Side Channels) / CWE-385 (Covert Timing Channel)

## 1. Summary

Power and electromagnetic side-channel analysis recovers secret keys by measuring a chip's power draw or EM emissions while it performs cryptography, with no software bug required. It is the classic attack against smartcards, HSMs, payment terminals and IoT devices whose keys protect many units or high-value transactions. The most important control is to keep long-term keys in certified side-channel-resistant secure hardware and to use vetted masked/blinded constant-time crypto implementations for anything that must run on general-purpose silicon.

## 2. How the attack works

A chip's instantaneous power consumption and electromagnetic emissions depend on the data and operations it is performing. By measuring these during cryptographic work, an attacker statistically recovers secret keys.

- **Simple Power Analysis (SPA)** reads a single trace (or a few) to see the operation sequence, for example square versus multiply in RSA, revealing key bits directly from secret-dependent control flow.
- **Differential and Correlation Power Analysis (DPA/CPA)** average thousands of traces to pull key bits out of tiny data-dependent variations, comparing measured leakage against a model of intermediate values for each key guess.
- **EM analysis** applies the same statistics to near-field emissions, often with a probe positioned over the crypto core, sometimes without opening the enclosure.

These attacks need only probe access (a shunt resistor, an EM probe, an oscilloscope) and the ability to trigger many crypto operations — rather than any code flaw. Their strength scales with the number of traces an attacker can collect with the same key, which is why limiting key use is an effective defense alongside implementation countermeasures.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker obtains device"] --> A2["Probe on power rail or EM probe over chip"]
    A2 --> A3["Triggers many crypto operations with same key"]
    A3 --> A4["Captures and aligns traces"]
    A4 --> A5["Statistical analysis recovers key"]
    A5 --> A6["Key reused to forge or decrypt across fleet"]

    C1["Tamper-responsive enclosure and sensors"] -.blocks.-> A2
    C2["Power filtering, shielding, noise and jitter"] -.blocks.-> A2
    C3["Rate limit, op counters and re-keying"] -.blocks.-> A3
    C4["Masking, blinding and constant-time code"] -.blocks.-> A5
    C5["Certified secure element or HSM"] -.blocks.-> A5
    C6["Per-device unique keys and diversification"] -.blocks.-> A6

    D1["Detect: tamper and enclosure-open events"] -.detects.-> A2
    D2["Detect: abnormal private key operation volume"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:**
  - Physical possession of, or close proximity to, the device (seconds to days, depending on the attack).
  - Ability to cause the device to perform cryptographic operations with the target key, ideally with known or chosen inputs.
  - An implementation whose power/EM profile depends on secret data (non-masked AES, unblinded RSA/ECC, secret-dependent branches).
- **Assets at risk / impact:** long-term symmetric and private keys, firmware decryption keys, device-identity keys, payment/PIN keys. Impact ranges from cloning a single device to fleet-wide compromise if keys are shared across units.
- **Affected environments:** smartcards, secure elements, microcontrollers in IoT, payment terminals, automotive ECUs, HSMs, hardware wallets, FPGA designs; less practical (but not impossible) against complex desktop/server CPUs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware selection | Keys in certified SE/TPM/HSM (FIPS 140-3 L3+ non-invasive, CC AVA_VAN.5) | Prevent | P1 |
| Crypto implementation | Vetted constant-time, blinded or masked libraries | Prevent | P1 |
| Key management | Per-device unique keys; key diversification; no fleet-wide secrets | Prevent | P1 |
| Protocol | Per-session derived keys, op counters, rate limits, re-key thresholds | Prevent | P2 |
| Board design | Power-rail filtering/decoupling, shielding, clock jitter, noise sources | Prevent | P2 |
| Enclosure | Tamper sensors / tamper-responsive mesh with key zeroization | Prevent/Detect | P2 |
| Engineering QA | TVLA leakage assessment and dudect timing tests | Detect | P1 |
| Operations | HSM audit logs and device op-counter monitoring | Detect | P2 |
| Process | Key compromise playbook (revoke, rotate, re-provision) | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory where secret keys are used outside certified hardware: microcontroller firmware, embedded Linux, mobile apps, FPGA logic.
- For each, record the crypto library and version, whether masking/blinding is enabled, and whether the key is unique per device or shared.
- Identify devices that an adversary can buy, steal or physically reach (field units, consumer devices).
- Collect current FIPS 140-3 / Common Criteria certificates for secure elements and HSMs, and note the certified configuration.

### Phase 2 — Implement

1. **Use vetted constant-time, blinded crypto** rather than hand-rolled code: libsodium, BoringSSL/OpenSSL (RSA blinding is on by default), mbed TLS with RSA and ECC blinding enabled, and masked AES on embedded targets. Compare secrets with `CRYPTO_memcmp()` / `sodium_memcmp()`.

```c
#include <sodium.h>
/* constant-time comparison of a received MAC with the expected one */
if (sodium_memcmp(received_mac, expected_mac, crypto_auth_BYTES) != 0) {
    return -1;   /* reject without leaking position of first mismatch */
}
```

```c
/* mbed TLS 3.x: always pass an RNG so RSA/ECC blinding is applied */
mbedtls_rsa_pkcs1_sign(&rsa, mbedtls_ctr_drbg_random, &ctr_drbg,
                       MBEDTLS_MD_SHA256, 32, hash, sig);
mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, 32,
                   mbedtls_ctr_drbg_random, &ctr_drbg);
```

2. **Move long-term keys into certified hardware** evaluated against power and EM attacks: FIPS 140-3 Level 3+ (with non-invasive testing) or Common Criteria AVA_VAN.5 — smartcard-grade SEs, TPMs and HSMs. Keep keys non-exportable and perform operations inside the module.
3. **Limit the traces an attacker can collect:**
   - Derive per-session keys instead of reusing a master key (for example HKDF from the master key plus a session nonce, executed inside the SE).
   - Rate-limit and count private-key operations.
   - Re-key after a set number of operations.

```python
# Device-side policy sketch: enforce an operation budget per key
MAX_OPS = 100_000
def sign(key_slot, msg):
    if counters[key_slot] >= MAX_OPS:
        raise KeyRetiredError("re-key required")
    counters[key_slot] += 1          # persisted in monotonic counter / SE
    return se.sign(key_slot, msg)
```

4. **Diversify keys** so each device has a unique key derived from a master key held only in the backend HSM; extracting one device's key must not compromise others.
5. **Hardware design countermeasures:** power-rail filtering and decoupling, randomized clock jitter or noise sources, shielding over the crypto core, and tamper sensors that zeroize keys on enclosure opening.
6. **Leakage testing before release:** run TVLA (fixed-vs-random Welch t-test, where |t| > 4.5 indicates leakage) in a lab with tools such as ChipWhisperer, and use dudect/ctgrind for timing regressions in CI.

### Phase 3 — Roll out

- **Pilot:** apply library changes and key diversification to one product line; run TVLA on the new build.
- **Broad:** migrate other products; provision unique keys at manufacturing through an HSM-backed provisioning station.
- **Enforce:** make passing TVLA and a valid SE certificate a release gate for any product holding long-term keys.
- **Compatibility risks:** masking/blinding costs performance and code size on small MCUs; op limits can cause field failures if set too low; re-keying requires backend support.
- **Rollback:** keep previous firmware signed but do not roll back to builds that failed leakage testing; adjust op budgets via signed config rather than removing them.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key-use inventory and threat assessment | Product security | M |
| Library migration and blinding configuration | Embedded / firmware developers | M |
| Secure element / HSM integration | Hardware and firmware engineering | L |
| Per-device key provisioning | Manufacturing / PKI team | L |
| TVLA lab testing | Hardware security lab or accredited third party | M |
| Op-counter monitoring | SOC / backend operations | S |

## 7. Verification and testing

- Keep a TVLA report for each crypto build showing no significant leakage (|t| below 4.5 across the trace set) and archive the raw configuration.
- Keep the current certificate (FIPS 140-3 / CC) for each secure element and confirm the device uses it in the certified mode.
- CI timing checks with dudect (or ctgrind/valgrind-based taint checks) on crypto routines to catch constant-time regressions.
- Unit tests asserting that RSA/ECC signing calls always pass an RNG (blinding active) and that comparisons use `CRYPTO_memcmp()`/`sodium_memcmp()`.
- Integration test: exceed the op budget and confirm the device refuses further operations and requests re-keying.
- Authorized, in-scope third-party side-channel evaluation of production hardware before launch.

## 8. Detection and monitoring

Software alone rarely detects this attack. Log sources: device tamper sensors and enclosure-open events, device operation counters reported to the backend, HSM audit logs, fleet telemetry.

```spl
index=device_telemetry sourcetype=crypto_ops
| bin _time span=1h
| stats sum(private_key_ops) AS ops BY device_id, _time
| eventstats avg(ops) AS fleet_avg, stdev(ops) AS fleet_sd
| where ops > fleet_avg + 6*fleet_sd OR ops > 10000
| table _time device_id ops fleet_avg
```

Key signals: tamper or enclosure-open events; a device performing far more private-key operations than normal; operations with repeated or patterned inputs; devices going offline after unusual activity; the same device identity seen from multiple locations (possible clone).

Expected false positives: load testing, firmware bugs causing retry loops, legitimate bulk operations (batch signing), sensor faults.

## 9. Incident response playbook

1. **Triage:** correlate tamper events, op-count anomalies and device location; determine whether the affected key is per-device or shared.
2. **Contain:** revoke the device certificate/identity in the backend, block it from services, and stop accepting signatures from the affected key.
3. **Eradicate:** rotate the compromised key; if a shared key is suspected, rotate it fleet-wide via a signed update and re-provision.
4. **Recover:** re-provision unique keys, restore service, and monitor for clones using the old identity.
5. **Lessons learned:** commission a leakage re-evaluation, tighten op limits, and move any remaining shared keys to diversified per-device keys.

## 10. Implementation checklist

- [ ] Inventory of every long-term key and where it is processed
- [ ] Long-term keys in certified SE/TPM/HSM, non-exportable
- [ ] Vetted constant-time, blinded/masked crypto library used; no hand-rolled primitives
- [ ] Secret comparisons use `CRYPTO_memcmp()` / `sodium_memcmp()`
- [ ] Per-device unique keys; no fleet-wide secret in field devices
- [ ] Per-session key derivation, op counters and re-key thresholds enforced
- [ ] Board design includes filtering, shielding and tamper sensors where risk warrants
- [ ] TVLA report on file for each crypto build; release gate enforced
- [ ] dudect/ctgrind timing checks in CI
- [ ] Op-count anomaly and tamper alerts in SIEM
- [ ] Key compromise playbook with revocation and re-provisioning path

## 11. References

- NIST FIPS 140-3 and ISO/IEC 17825 (testing methods for mitigation of non-invasive attack classes)
- Common Criteria / BSI "Application of Attack Potential to Smartcards" (JIL)
- Kocher, Jaffe, Jun, "Differential Power Analysis" (CRYPTO 1999)
- Goodwill et al., "A testing methodology for side-channel resistance validation" (TVLA, NIST NIAT 2011)
- libsodium, BoringSSL/OpenSSL and mbed TLS documentation on constant-time and blinding
- NIST SP 800-57, Recommendation for Key Management
