# Load Value Injection (LVI)

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [System Management Mode (SMM) attacks](../04-firmware-hardware/07-system-management-mode-smm-attacks.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md)
> **Standards:** CWE-1420 / CAPEC-663 / CVE-2020-0551

## 1. Summary
Load Value Injection inverts Meltdown: instead of leaking data out of speculation, the attacker injects a
chosen value into a victim's transient execution, briefly steering it to compute on attacker-controlled
data or redirect speculative control flow. It is hard to exploit but bypasses several first-generation
Meltdown mitigations and chiefly threatens Intel SGX enclaves. The control that matters most is
microcode plus rebuilding enclaves with LVI compiler hardening, enforced by a relying party that rejects
attestation quotes whose TCB status shows LVI is not mitigated.

## 2. How the attack works
LVI is the inverse of Meltdown-style leaks. Instead of leaking data out through speculation, the attacker
injects a value of their choosing into a victim's transient execution, briefly hijacking it to run
operations on attacker-influenced data.

By poisoning microarchitectural buffers, the attacker makes a faulting or assisted load in the victim
transiently return attacker-controlled data, which the victim then uses in a gadget before the pipeline
squashes the work, potentially leaking a secret or steering speculative control flow. It is difficult to
exploit but notable because it bypasses several first-generation Meltdown mitigations and chiefly
threatens enclaves such as Intel SGX, where the attacker may control the OS and can induce faults on
enclave loads.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker controls OS or co-resident code"] --> A2["Poison microarchitectural buffers"]
    A2 --> A3["Induce faulting or assisted load in victim enclave"]
    A3 --> A4["Load transiently returns injected value"]
    A4 --> A5["Victim gadget uses value, leaks or redirects speculatively"]
    C1["Intel microcode and platform updates"] -.blocks.-> A2
    C2["lfence after loads: -mlvi-hardening, SGX SDK LVI mitigation"] -.blocks.-> A4
    C3["lfence before indirect branches and ret: -mlvi-cfi"] -.blocks.-> A5
    C4["Relying party rejects OutOfDate or SWHardeningNeeded quotes"] -.blocks.-> A1
    D1["Detect: degraded TCB status in attestation logs"] -.monitors.-> C4
    D2["Detect: SGX host microcode behind baseline"] -.monitors.-> C1
```

## 4. Threat model
- **Preconditions:** affected Intel CPU without updated microcode or an enclave built without LVI
  hardening; attacker can run code on the same core and, for SGX, typically controls the untrusted OS;
  a suitable gadget exists after a load in victim code.
- **Assets at risk / impact:** secrets sealed in or processed by SGX enclaves (keys, DRM content, private
  data in confidential computing); integrity of enclave speculative control flow; trust in attestation.
- **Affected environments:** Intel SGX enclaves on affected processors (per Intel's affected-processor list);
  confidential-computing services built on SGX; to a lesser degree kernel/user boundaries on affected CPUs.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware/firmware | Intel microcode and platform (BIOS) updates for LVI | Prevent | P1 |
| Build | SGX SDK `MITIGATION-CVE-2020-0551=LOAD` or `=CF` | Prevent | P1 |
| Compiler | Clang `-mlvi-hardening` / `-mlvi-cfi`; binutils `-mlfence-*`; MSVC `/Qspectre-load` / `/Qspectre-load-cf` | Prevent | P1 |
| Relying party | Attestation policy rejects degraded TCB status | Prevent | P1 |
| Architecture | Highest-value keys in HSM or platforms where LVI is not applicable or mitigated | Prevent | P2 |
| Monitoring | Alerts on degraded TCB status and microcode lag | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory SGX-enabled hosts, CPU models and microcode revisions; compare against Intel's affected
  processor list for CVE-2020-0551.
- List every enclave you build or rely on, its SDK version and build flags (check build logs for LVI options).
- Review relying-party attestation code: which TCB statuses are currently accepted.

### Phase 2 — Implement
1. **Microcode/platform.** Apply Intel microcode and OEM BIOS updates for LVI on all SGX hosts; this also
   raises the platform TCB level reported in attestation.
2. **Rebuild enclaves with the SGX SDK LVI mitigation** (`LOAD` hardens all loads; `CF` hardens control flow only):
   ```bash
   make MITIGATION-CVE-2020-0551=LOAD
   ```
3. **Compiler/assembler hardening for enclave and sensitive code:**
   ```bash
   # Clang: lfence after loads (and CFI-style hardening of indirect branches)
   CFLAGS="-O2 -mlvi-hardening"
   CFLAGS_CF="-O2 -mlvi-cfi"
   # GNU binutils 2.35+ assembler options passed through gcc
   ASFLAGS="-Wa,-mlfence-after-load=yes -Wa,-mlfence-before-indirect-branch=all"
   ```
   Also consider `-mlfence-before-ret=` per binutils documentation; MSVC equivalents are `/Qspectre-load`
   or `/Qspectre-load-cf`.
4. **Enforce enclave TCB policy in the relying party:** reject quotes whose TCB status is `OutOfDate` or
   `SWHardeningNeeded` unless the enclave is known to be built with LVI hardening.
   ```python
   ACCEPT = {"UpToDate"}
   HARDENED_MRENCLAVES = load_allowlist()  # enclaves verified built with LVI mitigation

   def accept_quote(result) -> bool:
       status = result.tcb_status            # from DCAP quote verification
       if status in ACCEPT:
           return True
       if status == "SWHardeningNeeded" and result.mrenclave in HARDENED_MRENCLAVES:
           return True
       return False                           # OutOfDate, ConfigurationNeeded, Revoked, ...
   ```
5. **Place the highest-value keys** in HSMs or confidential-computing platforms whose vendor marks LVI as
   not applicable or mitigated.

### Phase 3 — Roll out
- **Pilot:** rebuild one enclave with `LOAD` hardening and benchmark; full load hardening can impose a
  large slowdown, so evaluate `CF` versus `LOAD` against the threat model.
- **Broad:** update microcode on all SGX hosts, then release hardened enclaves (new MRENCLAVE values require
  allowlist updates and possibly data re-sealing migration).
- **Enforce:** switch the relying-party policy from log-only to reject for degraded TCB statuses.
- **Rollback:** relying-party policy is a config switch back to log-only; keep previous enclave builds
  available, and give hardened builds a higher ISVSVN so older versions can be rejected later.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Microcode/BIOS on SGX hosts | Infrastructure / hardware ops | M |
| Enclave rebuild with LVI flags | Enclave developers | M |
| Performance evaluation LOAD vs CF | Performance engineering | M |
| Attestation policy enforcement | Relying-party service owners | S |
| HSM/confidential-computing migration | Security architecture | L |

## 7. Verification and testing
- Check `/sys/devices/system/cpu/vulnerabilities/*` and the microcode revision on SGX hosts.
- Inspect enclave build logs for the LVI options, or disassembly (`objdump -d enclave.so | grep -c lfence`)
  for inserted `lfence` instructions after loads and before indirect branches/returns.
- Confirm attestation verification (for example Intel DCAP quote verification) returns an acceptable TCB status.
- Relying-party unit tests: quotes with `OutOfDate`, `ConfigurationNeeded`, `Revoked` are rejected;
  `SWHardeningNeeded` accepted only for allowlisted hardened MRENCLAVE values.

## 8. Detection and monitoring
- **Log sources:** relying-party attestation logs, DCAP verification results, host microcode inventory.
- **Signals:** attestation results with degraded TCB status (`OutOfDate`, `SWHardeningNeeded`,
  `ConfigurationNeeded`); microcode on SGX hosts falling behind the fleet baseline; unknown MRENCLAVE values.

```yaml
title: SGX attestation accepted or attempted with degraded TCB status
status: experimental
logsource:
  product: application
  service: attestation-relying-party   # custom log source, adapt
detection:
  selection:
    tcb_status:
      - OutOfDate
      - SWHardeningNeeded
      - ConfigurationNeeded
      - Revoked
  condition: selection
fields: [host, mrenclave, tcb_status, decision]
level: high
falsepositives:
  - Hosts awaiting a scheduled microcode update
```

- **Expected false positives:** hosts in the window between Intel TCB recovery publication and your
  patch rollout; staging environments.

## 9. Incident response playbook
1. **Triage:** identify hosts and enclaves with degraded TCB that were accepted, and what secrets were
   provisioned to them.
2. **Contain:** switch the relying party to reject degraded statuses; stop provisioning secrets to affected
   hosts.
3. **Eradicate:** update microcode/BIOS; deploy LVI-hardened enclaves; revoke old enclave versions by ISVSVN.
4. **Recover:** rotate secrets provisioned to unhardened enclaves on affected hosts; re-attest before
   re-provisioning.
5. **Lessons learned:** tie enclave release process to Intel TCB recovery events; automate allowlist updates.

## 10. Implementation checklist
- [ ] SGX hosts inventoried against Intel's LVI affected-processor list
- [ ] Microcode and BIOS updated on all SGX hosts
- [ ] Enclaves rebuilt with `MITIGATION-CVE-2020-0551=LOAD` or `=CF` (decision documented)
- [ ] Clang/binutils/MSVC LVI flags in enclave build pipelines
- [ ] Disassembly check for `lfence` insertion in CI
- [ ] Relying party rejects `OutOfDate`/`ConfigurationNeeded`/`Revoked`; `SWHardeningNeeded` only for hardened enclaves
- [ ] Attestation decisions logged and alerting in SIEM
- [ ] Microcode drift alert on SGX hosts
- [ ] Highest-value keys in HSM or non-affected platforms

## 11. References
- Intel Security Advisory INTEL-SA-00334 (Load Value Injection) and Intel "Load Value Injection" deep-dive guidance
- Intel SGX SDK for Linux documentation (LVI mitigation build options)
- Intel SGX DCAP Quote Verification Library documentation (TCB status values)
- LLVM/Clang documentation for `-mlvi-hardening` and `-mlvi-cfi`
- GNU Binutils (gas) x86 options documentation (`-mlfence-*`)
- Microsoft C++ documentation for `/Qspectre-load` and `/Qspectre-load-cf`
- MITRE CAPEC-663
