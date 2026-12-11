# Cache timing attacks (Flush+Reload, Prime+Probe)

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Branch prediction / port contention channels](../03-cpu-side-channels/04-branch-prediction-port-contention-channels.md), [TLBleed](../03-cpu-side-channels/06-tlbleed.md), [Power / EM side-channel analysis](../04-firmware-hardware/08-power-em-side-channel-analysis-spa-dpa.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md)
> **Standards:** CWE-208, CWE-385, CWE-1303

## 1. Summary
Cache timing attacks let a co-resident process infer which memory a victim touched by measuring how fast
shared CPU cache lines load. Flush+Reload uses shared memory pages; Prime+Probe needs no sharing at all.
At cache-line resolution this is enough to recover keys from cryptographic code with secret-dependent
lookups. The control that matters most is using constant-time cryptographic implementations that never
branch or index memory on secrets; isolation (no cross-tenant deduplication, separate cores, cache
partitioning) reduces the remaining exposure.

## 2. How the attack works
Shared CPU caches mean one process's memory access timing reveals whether another process recently
touched the same cache line. By flushing a line and timing how long it takes to reload, or by filling the
cache and seeing what gets evicted, an attacker infers a victim's access pattern, enough to recover
cryptographic keys.

- **Flush+Reload:** the attacker evicts a shared cache line (shared via a common library or deduplicated
  memory), waits, then times how long it takes to reload it. A fast reload means the victim touched it.
- **Prime+Probe:** needs no sharing. The attacker fills a cache set with its own data and later measures
  which lines were evicted, inferring which sets the victim used.

Both resolve memory access at cache-line granularity, which is enough to recover secret-dependent table
lookups in cryptographic code (for example AES T-tables, or square-and-multiply in RSA). The same primitive
is the "read-out" stage of transient-execution attacks such as Spectre.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker co-resident on same CPU or host"] --> A2["Shares pages via library or dedup, or targets cache sets"]
    A2 --> A3["Flush or prime cache lines"]
    A3 --> A4["Victim crypto does secret-dependent lookup"]
    A4 --> A5["Attacker times reload or probe"]
    A5 --> A6["Key bits recovered"]
    C1["Dedicated hosts, core scheduling, nosmt"] -.blocks.-> A1
    C2["KSM off, VMware TPS salting"] -.blocks.-> A2
    C3["Intel CAT via resctrl partitions LLC"] -.blocks.-> A3
    C4["Constant-time crypto, no table lookups on secrets"] -.blocks.-> A4
    D1["Detect: PMU LLC-miss anomalies near crypto services"] -.monitors.-> A5
```

## 4. Threat model
- **Preconditions:** attacker code runs on the same physical machine (same core for L1/L2, same socket for
  the shared LLC); a high-resolution timer is available; victim code has secret-dependent memory access or
  branching; for Flush+Reload, memory pages are shared (shared libraries, KSM/TPS deduplication).
- **Assets at risk / impact:** cryptographic private keys (AES, RSA, ECDSA nonces), password hashes,
  keystroke timing; impact is key compromise and data decryption.
- **Affected environments:** all modern CPUs with shared caches; multi-tenant clouds and hypervisors;
  shared CI runners; containers on shared nodes; browsers running untrusted JavaScript.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Constant-time crypto libraries; ban table-lookup AES and non-constant-time bignum | Prevent | P1 |
| Code | `CRYPTO_memcmp` / `sodium_memcmp` for secret comparisons | Prevent | P1 |
| Hypervisor/OS | Disable cross-tenant deduplication (KSM off, TPS salting) | Prevent | P1 |
| OS/scheduler | Core scheduling or `nosmt`; separate cores per trust domain | Prevent | P2 |
| Hardware | Intel RDT/CAT LLC partitioning via `resctrl` | Prevent | P3 |
| Architecture | Dedicated hosts or HSM/KMS for highest-value keys | Prevent | P2 |
| CI | Constant-time testing (dudect, ctgrind, timecop) | Detect | P2 |
| Monitoring | PMU-based cache-miss anomaly monitoring | Detect | P3 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory crypto libraries and versions in every service (SBOM); flag custom crypto, table-based AES,
  and old bignum code.
- Grep code for secret comparisons using `memcmp`, `==` on byte arrays, or `strcmp` on tokens/MACs.
- Check deduplication: `cat /sys/kernel/mm/ksm/run`; on ESXi check `Mem.ShareForceSalting`.
- Map which hosts co-locate untrusted tenants with key-handling services.

### Phase 2 — Implement
1. **Constant-time libraries.** Standardize on libsodium, BoringSSL, or current OpenSSL with AES-NI or
   ARMv8 Crypto Extensions. Ban table-lookup AES and non-constant-time bignum code in code review rules.
2. **Constant-time comparisons.**
   ```c
   /* Constant-time comparison: no early exit on mismatch */
   #include <sodium.h>
   if (sodium_memcmp(mac, expected_mac, MAC_LEN) != 0) {
       return AUTH_FAIL;
   }
   ```
   ```python
   import hmac
   def verify(mac: bytes, expected: bytes) -> bool:
       return hmac.compare_digest(mac, expected)  # constant-time
   ```
   ```go
   import "crypto/subtle"
   ok := subtle.ConstantTimeCompare(mac, expected) == 1
   ```
3. **Disable cross-tenant deduplication.** Linux: `echo 0 > /sys/kernel/mm/ksm/run` (persist via
   tmpfiles.d). VMware: keep inter-VM TPS disabled (`Mem.ShareForceSalting=2`, the default).
4. **Partition the last-level cache** with Intel RDT/CAT to give sensitive workloads dedicated ways:
   ```bash
   mount -t resctrl resctrl /sys/fs/resctrl
   mkdir /sys/fs/resctrl/crypto
   # Example: reserve LLC ways 0-3 on cache domain 0 (mask is platform-specific)
   echo "L3:0=f" > /sys/fs/resctrl/crypto/schemata
   echo "$CRYPTO_PID" > /sys/fs/resctrl/crypto/tasks
   ```
   Restrict other groups' schemata so they cannot use the reserved ways.
5. **Separate trust domains onto separate physical cores:** Linux core scheduling via
   `prctl(PR_SCHED_CORE, ...)`, or `nosmt`; see
   [Branch prediction / port contention channels](04-branch-prediction-port-contention-channels.md).
6. **Highest assurance:** move signing and decryption keys into an HSM or cloud KMS, or onto dedicated hosts.
7. **Browsers:** rely on reduced timer precision and cross-origin isolation (COOP/COEP) for pages handling secrets.

### Phase 3 — Roll out
- **Pilot:** swap crypto libraries in one service, run regression and performance tests (constant-time
  code is usually as fast with hardware AES).
- **Broad:** migrate services by risk tier; disable KSM fleet-wide on multi-tenant hosts (memory use rises,
  so capacity-plan first).
- **Enforce:** add lint rules / Semgrep patterns for non-constant-time comparisons; CI fails on banned
  crypto dependencies.
- **Rollback:** library swaps roll back via normal deploys; KSM and resctrl changes are runtime-reversible.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Crypto library standardization | Application security / crypto owners | M |
| Constant-time comparison remediation | Development teams | S |
| KSM/TPS policy | Virtualization / platform team | S |
| resctrl/CAT partitioning | Performance and platform engineering | M |
| Constant-time CI tests | AppSec + build engineering | M |

## 7. Verification and testing
- Test crypto code for secret-dependent timing in CI with `dudect`, `ctgrind`/Valgrind-based constant-time
  checks, or `timecop`.
- Unit test: comparison functions return correct results for equal/unequal inputs and are implemented via
  the constant-time API (enforced by lint).
- `cat /sys/kernel/mm/ksm/run` returns `0`; `cat /sys/fs/resctrl/crypto/schemata` shows the intended mask.
- Dependency scan confirms approved crypto library versions only.
- Authorized, in-scope red-team testing on lab hosts may measure residual leakage; never on production tenants.

## 8. Detection and monitoring
Cache attacks leave few logs, so detection is weak and secondary to prevention.

- **Log sources:** PMU counters (`perf`), EDR telemetry where it exposes hardware counters, configuration
  management for KSM/resctrl drift.
- **Signals:** unprivileged processes with anomalous sustained LLC-miss rates co-resident with crypto
  services; high `clflush` usage patterns; KSM re-enabled.

```bash
# Periodic sampling of per-process LLC misses (alert threshold tuned per baseline)
perf stat -e LLC-load-misses,LLC-loads -p "$PID" -- sleep 10 2>&1 \
  | awk '/LLC-load-misses/ {gsub(",","",$1); if ($1 > 50000000) print "ALERT pid='"$PID"' misses=" $1}'
```

- **Expected false positives:** databases, analytics, JITs and memory-bound HPC jobs naturally have high
  miss rates; scope alerts to hosts running key-handling services and to unknown/untrusted processes.

## 9. Incident response playbook
1. **Triage:** identify the anomalous process, its owner/tenant, and which crypto services share the host.
2. **Contain:** suspend or migrate the suspicious workload; move the key-handling service to a dedicated host.
3. **Eradicate:** remove the workload; close the enabling condition (KSM on, shared cores, vulnerable library).
4. **Recover:** rotate keys used on the host during the exposure window; re-issue certificates if private
   keys may be exposed.
5. **Lessons learned:** add the vulnerable library pattern to CI bans; review placement policy.

## 10. Implementation checklist
- [ ] Approved constant-time crypto library list published and enforced in CI
- [ ] No table-lookup AES or non-constant-time bignum code in production
- [ ] All secret comparisons use `CRYPTO_memcmp`, `sodium_memcmp`, `hmac.compare_digest` or equivalent
- [ ] KSM disabled on multi-tenant Linux hosts
- [ ] VMware `Mem.ShareForceSalting` left at `2`
- [ ] resctrl/CAT partitions configured for sensitive workloads where supported
- [ ] Trust domains separated onto distinct physical cores
- [ ] Highest-value keys in HSM/KMS
- [ ] dudect/ctgrind/timecop tests in CI for in-house crypto
- [ ] Drift alerts for KSM and resctrl configuration

## 11. References
- OWASP Cryptographic Storage Cheat Sheet
- libsodium documentation (helpers: `sodium_memcmp`)
- OpenSSL documentation for `CRYPTO_memcmp`
- Linux kernel documentation: "User Interface for Resource Control feature" (resctrl) and KSM
- Intel Resource Director Technology (RDT) documentation
- VMware KB on Transparent Page Sharing and `Mem.ShareForceSalting`
- MITRE CWE-208 and CWE-385
