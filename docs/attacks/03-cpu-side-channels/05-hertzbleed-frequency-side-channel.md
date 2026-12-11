# Hertzbleed (frequency side channel)

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Power / EM side-channel analysis](../04-firmware-hardware/08-power-em-side-channel-analysis-spa-dpa.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-1300 / CVE-2022-24436 (Intel), CVE-2022-23823 (AMD)

## 1. Summary
Hertzbleed turns a power side channel into a remote timing side channel: CPUs scale their frequency with
power draw, power draw depends on the data being processed, so execution time ends up depending on secret
data, even in code written to be constant-time. Researchers recovered keys remotely from certain
cryptographic implementations. The control that matters most is using patched, blinded/masked crypto
implementations so operands do not correlate with key bits; on the most sensitive hosts, disabling turbo
boost removes the frequency signal.

## 2. How the attack works
Modern CPUs raise and lower their frequency based on power draw, and power draw depends on the data being
processed. By measuring how long a computation takes (frequency shifts change timing), a remote attacker
turns a data-dependent power signal into an observable timing signal.

Hertzbleed showed that even code written to be constant-time can leak, because dynamic voltage and
frequency scaling (DVFS) makes execution time depend on the Hamming weight of operands. Researchers
recovered keys from certain cryptographic implementations (notably SIKE) remotely. The leak lives in the
CPU's power/frequency behavior, not in any branch or memory access in the code, so classic constant-time
review does not catch it. An attacker needs many repeated, carefully chosen requests to a crypto endpoint
and precise response-time measurements.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker sends chosen inputs to remote crypto endpoint"] --> A2["Secret-dependent operands change power draw"]
    A2 --> A3["DVFS shifts CPU frequency"]
    A3 --> A4["Response time varies with secret"]
    A4 --> A5["Many measurements recover key"]
    C1["Rate limiting per client on handshakes and signing"] -.blocks.-> A1
    C2["Blinding and masking randomize operands"] -.blocks.-> A2
    C3["Turbo/boost disabled on sensitive hosts"] -.blocks.-> A3
    C4["Patched libraries, retire SIKE/SIDH"] -.blocks.-> A2
    D1["Detect: high-volume crypto requests per source"] -.monitors.-> A1
    D2["Detect: boost re-enabled drift"] -.monitors.-> C3
```

## 4. Threat model
- **Preconditions:** victim runs a cryptographic implementation whose operand values correlate with the key
  and which is not blinded; CPU uses data-dependent DVFS (turbo boost enabled); attacker can trigger the
  operation many times and time responses (remote network access suffices).
- **Assets at risk / impact:** long-term private keys used in decapsulation or signing endpoints;
  compromise enables impersonation or decryption.
- **Affected environments:** Intel and AMD x86 CPUs with frequency scaling (per vendor advisories); servers
  exposing TLS, signing, or key-decapsulation APIs; post-quantum or experimental crypto deployments.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Crypto library | Patched implementations with Hertzbleed hardening; retire SIKE/SIDH | Prevent | P1 |
| Crypto library | Keep RSA blinding enabled; prefer blinded/masked implementations | Prevent | P1 |
| Firmware/OS | Disable turbo boost on most sensitive crypto hosts | Prevent | P2 |
| Application/edge | Per-client rate limits on handshakes and signing/decapsulation | Prevent | P2 |
| Architecture | Keys in HSM/KMS | Prevent | P2 |
| Monitoring | Request-volume anomalies; boost drift | Detect | P2 |
| Process | Track vendor advisories in SBOM | Respond | P3 |

## 6. Implementation plan
### Phase 1 — Assess
- From the SBOM, list crypto libraries and algorithms on internet-reachable endpoints (TLS terminators,
  signing services, KEM/decapsulation APIs); flag SIKE/SIDH and any unblinded implementation.
- Grep code for calls that disable blinding (for example OpenSSL `RSA_blinding_off`).
- Record turbo/boost state on hosts that hold long-term keys.

### Phase 2 — Implement
1. **Patch and retire.** Upgrade crypto libraries to versions with Hertzbleed hardening; remove SIKE/SIDH
   (the scheme itself is also broken by later classical cryptanalysis).
2. **Keep blinding on.** RSA blinding is default in OpenSSL; do not call `RSA_blinding_off`. Prefer
   implementations that randomize operands (blinding/masking) so power draw does not correlate with key bits.
3. **Disable boost on the most sensitive crypto hosts:**
   ```bash
   # Intel (intel_pstate driver)
   echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo
   # AMD / acpi-cpufreq
   echo 0 > /sys/devices/system/cpu/cpufreq/boost
   ```
   Or disable Turbo Boost / Core Performance Boost in BIOS. Persist via a systemd unit:
   ```ini
   # /etc/systemd/system/no-turbo.service
   [Unit]
   Description=Disable CPU turbo boost
   [Service]
   Type=oneshot
   ExecStart=/bin/sh -c 'echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo'
   [Install]
   WantedBy=multi-user.target
   ```
4. **Rate-limit expensive remotely triggerable crypto operations** per client:
   ```nginx
   limit_req_zone $binary_remote_addr zone=sign:10m rate=5r/s;
   server {
     location /api/sign { limit_req zone=sign burst=10 nodelay; proxy_pass http://signer; }
   }
   ```
   For TLS handshakes, apply connection-rate limits at the load balancer or firewall and prefer session
   resumption to reduce full handshakes.
5. **Move long-term keys** into an HSM or KMS where practical, so host DVFS is not in the key path.

### Phase 3 — Roll out
- **Pilot:** disable boost on one signer pool; measure latency and throughput (single-thread performance drops).
- **Broad:** apply to hosts holding long-term keys only; general fleets keep boost with patched libraries.
- **Enforce:** configuration management asserts `no_turbo=1` / `boost=0` on tagged hosts; CI bans
  `RSA_blinding_off` and SIKE dependencies.
- **Rollback:** re-enable boost via sysfs or BIOS; library rollbacks via normal deploy (only to other
  patched versions).

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Library upgrade and SIKE retirement | Crypto owners / AppSec | M |
| Boost policy on key hosts | Platform engineering | S |
| Rate limiting on crypto endpoints | API gateway / edge team | S |
| HSM/KMS migration | Security engineering | L |
| Monitoring rules | SecOps | S |

## 7. Verification and testing
- `cat /sys/devices/system/cpu/intel_pstate/no_turbo` returns `1` (or `cpufreq/boost` returns `0`), and
  `turbostat` shows no frequency above base under load.
- Library versions checked against vendor advisories in the SBOM; CI fails on SIKE/SIDH dependencies.
- Static check: no `RSA_blinding_off` in code (grep/Semgrep rule).
- Integration test: requests above the configured rate to signing endpoints receive HTTP 429/503.

## 8. Detection and monitoring
- **Log sources:** TLS terminator and API gateway logs, load balancer connection logs, configuration
  management facts for boost state.
- **Signals:** unusually high volumes of handshakes or signing/decapsulation requests from a single source
  (the shape of a remote timing-measurement campaign); configuration drift that re-enables boost.

```spl
index=gateway (uri_path="/api/sign" OR uri_path="/api/decap")
| bin _time span=1h
| stats count AS reqs dc(uri_path) AS paths by _time src_ip
| where reqs > 20000
| sort - reqs
```

- **Expected false positives:** legitimate batch signers, CI pipelines, health checks and NAT gateways
  aggregating many clients; maintain an allowlist of known high-volume clients.

## 9. Incident response playbook
1. **Triage:** identify the source, volume, duration and which key-bearing endpoint was targeted; check
   whether the library version was vulnerable.
2. **Contain:** block or throttle the source; tighten rate limits; disable boost on the targeted hosts.
3. **Eradicate:** upgrade or replace the vulnerable implementation; retire affected algorithms.
4. **Recover:** rotate the targeted key if the implementation was vulnerable and the volume was sufficient
   for an attack; reissue certificates.
5. **Lessons learned:** add physical/frequency side channels to crypto design review; review rate-limit defaults.

## 10. Implementation checklist
- [ ] Crypto libraries on exposed endpoints at patched versions
- [ ] SIKE/SIDH removed from all builds
- [ ] RSA blinding verified enabled (no `RSA_blinding_off`)
- [ ] Blinded/masked implementations preferred in design standards
- [ ] Turbo/boost disabled and persisted on hosts with long-term keys
- [ ] Per-client rate limits on signing, decapsulation and handshake paths
- [ ] Long-term keys moved to HSM/KMS where practical
- [ ] SIEM alert on high-volume crypto requests per source
- [ ] Drift alert when boost is re-enabled
- [ ] Key rotation procedure documented for suspected campaigns

## 11. References
- Intel security advisory for CVE-2022-24436 and Intel guidance on frequency-throttling side channels
- AMD product security bulletin for CVE-2022-23823
- Linux kernel documentation: "intel_pstate CPU Performance Scaling Driver" and cpufreq boost
- OpenSSL documentation on RSA blinding
- OWASP Cryptographic Storage Cheat Sheet
- NIST post-quantum cryptography standardization outputs (FIPS 203/204/205)
- MITRE CWE-1300
