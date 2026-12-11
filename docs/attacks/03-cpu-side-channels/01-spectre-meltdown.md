# Spectre / Meltdown

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Branch prediction / port contention channels](../03-cpu-side-channels/04-branch-prediction-port-contention-channels.md), [Load Value Injection (LVI)](../03-cpu-side-channels/07-load-value-injection-lvi.md), [Defeating ASLR with info leaks](../02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md), [Container escape](../14-cloud-container/05-container-escape.md)
> **Standards:** CWE-1303, CWE-1420 / CAPEC-663 / CVE-2017-5753 (Spectre v1), CVE-2017-5715 (Spectre v2), CVE-2017-5754 (Meltdown)

## 1. Summary
Spectre and Meltdown are transient-execution attacks: the CPU speculatively runs instructions it
should not, and although the results are rolled back, secret-dependent cache footprints remain and
can be read with a timing side channel. They break the isolation between processes, between user and
kernel, and between virtual machines on shared hardware. The single most important control is keeping
CPU microcode, firmware, OS kernels and hypervisors patched with mitigations enabled (never booting
with `mitigations=off`), backed by strict separation of untrusted code from secrets.

## 2. How the attack works
To stay fast, CPUs execute instructions speculatively before confirming they are allowed. Those
speculative instructions can access memory they should not, and although the results are discarded,
they leave traces in the cache. By timing cache access afterward, an attacker recovers the
speculatively-read secret. Meltdown crossed the user/kernel boundary; Spectre tricked a process into
leaking its own protected data via mis-trained branch prediction.

The leak is a transient-execution effect: the CPU runs ahead of a not-yet-resolved branch or
permission check, and although it rolls back the architectural result, the microarchitectural
footprint (a cache line pulled in based on secret data) survives. The attacker then uses a cache side
channel to read that footprint back.

- **Meltdown (variant 3)** bypassed the user/kernel permission check during speculation.
- **Spectre v1** abused bounds-check speculation (a branch predicted "in bounds" for an out-of-bounds index).
- **Spectre v2** poisoned the branch predictor to steer a victim into a chosen gadget.
- A long line of successors (Foreshadow/L1TF, MDS/RIDL, Retbleed, Downfall, and others) exploit
  related buffers and predictors, so mitigation is an ongoing patch stream, not a one-time fix.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker runs code on shared CPU"] --> A2["Mistrain predictor or trigger faulting load"]
    A2 --> A3["Victim speculatively reads secret"]
    A3 --> A4["Secret-dependent cache line loaded"]
    A4 --> A5["Attacker times cache to recover secret"]
    C1["Isolation: dedicated hosts, Site Isolation, no untrusted code near secrets"] -.blocks.-> A1
    C2["Microcode + IBRS/eIBRS/IBPB, retpoline"] -.blocks.-> A2
    C3["KPTI, array_index_nospec, lfence, /Qspectre"] -.blocks.-> A3
    C4["Coarse timers in browsers, COOP/COEP"] -.blocks.-> A5
    D1["Detect: vulnerabilities sysfs drift, microcode baseline"] -.monitors.-> C2
    D2["Detect: kernel cmdline with mitigations=off"] -.monitors.-> C3
```

## 4. Threat model
- **Preconditions:** attacker can execute code (native, JIT/JavaScript, eBPF, or a guest VM) on the same
  physical CPU as the victim; the CPU is affected and unpatched or mitigations are disabled; a usable
  gadget exists in victim code for Spectre-class variants.
- **Assets at risk / impact:** kernel memory, other processes' secrets, other tenants' VM memory,
  browser cross-site data, cryptographic keys, KASLR layout. Impact is confidentiality loss, often a
  stepping stone to privilege escalation.
- **Affected environments:** Intel, AMD and Arm application processors (variant-dependent); Linux,
  Windows, macOS; hypervisors (KVM, Hyper-V, Xen, VMware ESXi); multi-tenant clouds; browsers and JS
  runtimes; containers sharing a host kernel.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware/firmware | Current CPU microcode and BIOS/UEFI updates | Prevent | P1 |
| OS kernel | Default `mitigations=auto`; KPTI, retpoline/IBRS/eIBRS, per-issue mitigations | Prevent | P1 |
| Hypervisor | Patched hypervisor, Hyper-V core scheduler, `nosmt` for untrusted tenants | Prevent | P1 |
| Compiler | MSVC `/Qspectre`, Clang `-mretpoline` / `-mspeculative-load-hardening` | Prevent | P2 |
| Code | `array_index_nospec()`, index masking, `lfence` after bounds checks | Prevent | P2 |
| Browser/web | Site Isolation, COOP/COEP headers | Prevent | P2 |
| Architecture | Dedicated cores/hosts for sensitive workloads | Prevent | P3 |
| Monitoring | Drift alerts on cmdline, sysfs vulnerability status, microcode revision | Detect | P1 |
| Process | Patch SLA for new transient-execution advisories | Respond | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory CPU model, stepping and microcode revision per host (`lscpu`, `/proc/cpuinfo` `microcode` field,
  `dmesg | grep microcode`; Windows `Get-CimInstance Win32_Processor`).
- Collect `/sys/devices/system/cpu/vulnerabilities/*` from every Linux host; any line reading `Vulnerable`
  is a finding.
- Search boot configs (`/etc/default/grub`, `/proc/cmdline`, kernel args in cloud images) for
  `mitigations=off`, `nopti`, `nospectre_v1`, `nospectre_v2`, `spectre_v2=off`.
- On Windows, run `Get-SpeculationControlSettings` and check the Memory Management registry overrides.
- Identify where untrusted code shares a CPU with secrets: multi-tenant hypervisors, CI runners, shared
  Kubernetes nodes, browser-facing applications.

### Phase 2 — Implement
1. **Microcode and firmware.** Install `intel-microcode` / `amd64-microcode` (Debian/Ubuntu) or
   `microcode_ctl` / `linux-firmware` (RHEL family); apply OEM BIOS updates; on Windows use Windows Update
   and OEM firmware packages.
2. **Kernel mitigations.** Keep the default `mitigations=auto`. Never boot production with
   `mitigations=off`, `nopti` or `nospectre_v2`. For hosts running untrusted tenants where SMT-sensitive
   issues (L1TF, MDS) apply, use `mitigations=auto,nosmt`.
   ```bash
   # /etc/default/grub (then: update-grub or grub2-mkconfig -o /boot/grub2/grub.cfg)
   GRUB_CMDLINE_LINUX="... mitigations=auto,nosmt"
   # Ensure no disabling flags remain
   grep -Eo 'mitigations=off|nopti|nospectre_v[12]' /proc/cmdline && echo "FIX ME"
   ```
3. **Windows hosts.** Apply Microsoft guidance for CVE-2017-5715/CVE-2017-5754 and enable the Hyper-V core
   scheduler on hosts.
   ```powershell
   $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
   Set-ItemProperty -Path $k -Name FeatureSettingsOverride -Value 0 -Type DWord
   Set-ItemProperty -Path $k -Name FeatureSettingsOverrideMask -Value 3 -Type DWord
   # Hyper-V hosts: core scheduler (reboot required)
   bcdedit /set hypervisorschedulertype core
   ```
   Other variants (for example SSBD, MDS) use different `FeatureSettingsOverride` values; take them from the
   Microsoft advisory for each CVE rather than guessing.
4. **Compiler mitigations.** Build sensitive components with MSVC `/Qspectre`; Clang `-mretpoline` or
   `-mspeculative-load-hardening`. In kernel code, clamp indices with `array_index_nospec()`:
   ```c
   #include <linux/nospec.h>
   if (idx < ARRAY_SIZE(table)) {
       idx = array_index_nospec(idx, ARRAY_SIZE(table)); /* clamp under speculation */
       val = table[idx];
   }
   ```
5. **User-space index masking.** Where no helper exists, mask indices so out-of-bounds speculation reads
   nothing useful (table size a power of two), or insert a speculation barrier after the bounds check:
   ```c
   #include <immintrin.h>
   if (idx < TABLE_LEN) {      /* TABLE_LEN is a power of two */
       _mm_lfence();           /* speculation barrier after bounds check */
       val = table[idx & (TABLE_LEN - 1)];
   }
   ```
6. **Browsers and web apps.** Keep Site Isolation enabled; serve isolation headers on pages handling secrets:
   ```nginx
   add_header Cross-Origin-Opener-Policy "same-origin" always;
   add_header Cross-Origin-Embedder-Policy "require-corp" always;
   ```
7. **Workload placement.** Do not run untrusted code in the same privilege domain as secrets; move the
   most sensitive workloads to dedicated cores or hosts (see
   [Branch prediction / port contention channels](04-branch-prediction-port-contention-channels.md)).

### Phase 3 — Roll out
- **Pilot:** apply microcode and kernel updates to a canary ring; benchmark syscall-heavy and I/O-heavy
  workloads, because KPTI and IBRS can cost measurable throughput on older CPUs.
- **Broad:** roll through rings with automated health checks; for hypervisors, live-migrate guests off each
  host before patching.
- **Enforce:** add a CI/image check that rejects images whose kernel args disable mitigations, and a
  compliance policy that fails hosts reporting `Vulnerable`.
- **Rollback:** keep the previous kernel entry in the bootloader and the previous BIOS image available.
  Never roll back by adding `mitigations=off`; instead tune specific mitigations with a documented risk
  acceptance.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Microcode/BIOS fleet update | Infrastructure / platform engineering | M |
| Kernel args baseline and image checks | Linux platform team | S |
| Windows registry/GPO and Hyper-V scheduler | Windows server team | S |
| Compiler flags and code review for gadgets | Application security + dev leads | M |
| COOP/COEP rollout | Web platform team | M |
| Drift monitoring | SecOps / detection engineering | S |

## 7. Verification and testing
- `grep . /sys/devices/system/cpu/vulnerabilities/*` (or `lscpu`) reports `Mitigation: ...` or
  `Not affected` rather than `Vulnerable`.
- `spectre-meltdown-checker` (obtained from your vetted internal mirror) gives a full per-variant report.
- `cat /proc/cmdline` contains none of the disabling flags; `dmesg | grep microcode` shows the expected revision.
- Windows: `Get-SpeculationControlSettings` shows hardware support present and OS support enabled for each
  listed variant.
- Build pipeline: verify release builds carry `/Qspectre` or the chosen Clang flags (inspect compile
  command logs); add a unit test that out-of-range indices are rejected by the bounds-check path.
- Web: an integration test asserts COOP/COEP headers and `self.crossOriginIsolated === true` on protected pages.

## 8. Detection and monitoring
Runtime exploitation is hard to observe, so monitor configuration drift.

- **Log sources:** osquery/EDR inventory, `/proc/cmdline`, `/sys/devices/system/cpu/vulnerabilities/*`,
  dmesg microcode lines, Windows `Get-SpeculationControlSettings` output via configuration management.
- **Signals:** hosts with `mitigations=off`; any `Vulnerable` status; microcode revision behind the fleet
  baseline (dmesg `microcode: ... revision`).

```sql
-- osquery scheduled query: hosts booted with disabled mitigations
SELECT version, arguments FROM kernel_info
WHERE arguments LIKE '%mitigations=off%'
   OR arguments LIKE '%nopti%'
   OR arguments LIKE '%nospectre_v2%';
```

- **Expected false positives:** performance-test or HPC hosts with documented risk acceptance (tag and
  suppress them explicitly); newly released CPUs showing `Unknown` before kernel support lands.

## 9. Incident response playbook
1. **Triage:** confirm which hosts report `Vulnerable` or have mitigations disabled; establish whether
   untrusted code (tenants, CI jobs, browsers) ran on them and for how long.
2. **Contain:** stop scheduling untrusted workloads on affected hosts; live-migrate sensitive VMs to
   patched hosts; disable SMT where SMT-dependent variants apply.
3. **Eradicate:** apply microcode/BIOS and kernel updates, remove disabling kernel args, rebuild images.
4. **Recover:** rotate secrets that resided in memory on exposed hosts (TLS private keys, KMS data keys,
   session signing keys), re-verify sysfs status, return hosts to the pool.
5. **Lessons learned:** add the root cause (missing image check, stale microcode) to the baseline; review
   patch SLA for new transient-execution advisories.

## 10. Implementation checklist
- [ ] Microcode and BIOS current on all hosts, tracked against a fleet baseline
- [ ] No production host boots with `mitigations=off`, `nopti` or `nospectre_v2`
- [ ] `mitigations=auto,nosmt` on hosts running untrusted tenants where L1TF/MDS apply
- [ ] Windows `FeatureSettingsOverride`/`FeatureSettingsOverrideMask` set per Microsoft guidance
- [ ] Hyper-V hosts use the core scheduler
- [ ] Sensitive components built with `/Qspectre` or Clang retpoline/SLH
- [ ] Kernel and sensitive user code uses `array_index_nospec()` or masking after bounds checks
- [ ] COOP/COEP headers served on pages handling secrets; Site Isolation enabled
- [ ] Image CI check rejects disabling kernel args
- [ ] osquery drift query scheduled and alerting
- [ ] IR runbook includes secret rotation for exposed hosts

## 11. References
- Linux kernel documentation: "Hardware vulnerabilities" (admin-guide/hw-vuln) and `mitigations=` kernel parameter
- Microsoft: "Windows guidance to protect against speculative execution side-channel vulnerabilities" and the SpeculationControl PowerShell module
- Intel: "Affected Processors: Transient Execution Attacks" and software security guidance
- AMD Product Security bulletins for speculative execution
- Arm "Speculative Processor Vulnerability" whitepaper
- Chromium "Site Isolation" design documentation; W3C/WHATWG COOP and COEP specifications
- MITRE CWE-1420 and CAPEC-663
