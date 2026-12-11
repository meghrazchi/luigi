# Use-after-free (UAF)

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Double free](04-double-free.md), [Heap overflow](02-heap-overflow.md), [Type confusion](08-type-confusion.md), [Heap grooming / feng shui](../02-exploitation-techniques/06-heap-grooming-feng-shui.md)
> **Standards:** CWE-416 (Use After Free) · CWE-825 (Expired Pointer Dereference) · CAPEC-100 · MITRE ATT&CK T1203

## 1. Summary
A use-after-free happens when memory is freed but a stale pointer to it is later used; the allocator has since handed that slot to a different object, so the stale pointer reads or writes someone else's data. When the attacker reclaims the slot with controlled data — often a fake object with a function or vtable pointer — the dangling reference drives execution. UAF dominates browser and kernel exploitation; the strongest defenses are clear ownership (RAII/smart pointers or memory-safe languages) plus allocator quarantine and ASan fuzzing.

## 2. How the attack works
The program frees a chunk of memory but keeps a stale pointer to it. The allocator later hands that memory to a different object. When the program uses the stale pointer, it is now reading or writing someone else's object — and if the attacker arranged to place controlled data there, they influence what the program does with it (commonly a hijacked function pointer or virtual-table entry).

The danger peaks when the freed object held a function pointer or vtable pointer. The attacker triggers an allocation of the same size between the free and the use, so the allocator hands back the same slot now filled with a fake object, and the stale pointer is used to drive execution to their target. This "reclaim the slot" step is why UAF dominates browser and kernel exploitation, where complex object lifetimes make dangling references common and allocation sizes are easy to control.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Object freed; stale pointer kept"] --> B["Attacker triggers same-size allocation"]
  B --> C["Freed slot reclaimed with fake object"]
  C --> D["Stale pointer used: call via fake vtable"]
  D --> E["Code execution"]

  K1["Null pointer after free; RAII ownership"] -. blocks .-> A
  K2["Quarantine / delayed free"] -. blocks .-> C
  K3["Type-isolated caches, randomized reuse"] -. blocks .-> C
  K4["MiraclePtr / BackupRefPtr"] -. blocks .-> D
  DET["KASAN/KFENCE/GWP-ASan report"] -. detects .-> D
```

## 4. Threat model
- **Preconditions:** A pointer kept past the free of its target; an attacker-controllable allocation of the same size class between free and use; a reachable use that dereferences a function/vtable pointer.
- **Assets at risk / impact:** Code execution, arbitrary read/write, privilege escalation; in kernels, full system compromise.
- **Affected environments:** C/C++ applications, browsers, language runtimes, and OS kernels.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Null after free; single clear ownership | Prevent | P1 |
| Language | Smart pointers / RAII; memory-safe languages | Prevent | P1 |
| Runtime | Quarantine/delayed free; type-isolated caches | Prevent | P1 |
| Compiler | Lifetime diagnostics (`-Wuse-after-free`, `-Wdangling`) | Prevent | P2 |
| Kernel | Freelist hardening, KFENCE, `init_on_free=1` | Prevent/Detect | P1 |
| Production | GWP-ASan sampling; MiraclePtr/BackupRefPtr | Detect | P2 |
| CI | ASan builds + continuous fuzzing | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess
Find raw `new`/`delete` and manual `free` with retained pointers. Audit kernel config for freelist hardening and `init_on_free`. Confirm ASan builds and fuzzers run on every change. For large C++ codebases, assess feasibility of the MiraclePtr/BackupRefPtr pattern.

### Phase 2 — Implement
1. C++: express ownership with `std::unique_ptr`/`std::shared_ptr` (`std::weak_ptr` for back-references); enforce with clang-tidy checks `cppcoreguidelines-owning-memory` and `modernize-make-unique`. Raw `new`/`delete` should not pass review.
2. Turn on compiler lifetime diagnostics: GCC 12+ `-Wuse-after-free=3`, Clang `-Wdangling` and `-Wreturn-stack-address`, and GCC `-fanalyzer` (`-Wanalyzer-use-after-free`).
3. Linux kernel hardening: `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SLAB_FREELIST_RANDOM=y`, `CONFIG_RANDOM_KMALLOC_CACHES=y` (6.6+), `CONFIG_KFENCE=y`, and `init_on_free=1` on the kernel command line.
4. Production sampling detectors: GWP-ASan (built into Scudo, TCMalloc, Android, Chromium) catches a sample of real-world UAFs cheaply. Large C++ codebases can follow Chromium's MiraclePtr/BackupRefPtr pattern.
5. CI: ASan builds with `ASAN_OPTIONS=detect_stack_use_after_return=1`, plus continuous fuzzing (OSS-Fuzz/ClusterFuzzLite).

```text
# Kernel config fragment + boot params
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_RANDOM_KMALLOC_CACHES=y
CONFIG_KFENCE=y
# GRUB_CMDLINE_LINUX="init_on_free=1 slab_nomerge"
```

```cpp
// Ownership expresses lifetime; no stale raw pointer survives the scope
auto conn = std::make_unique<Connection>(fd);
registry.observe(conn.get());   // non-owning view
// conn destroyed at scope end; observers hold weak references
```

### Phase 3 — Roll out
Pilot kernel hardening on a canary fleet (freelist randomization and `init_on_free` cost a little CPU/memory). Convert hot modules to smart pointers incrementally behind clang-tidy gating. Enable GWP-ASan in production at a low sampling rate first. Rollback: lower GWP-ASan sampling or revert `init_on_free` while keeping ownership refactors.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Smart-pointer migration + clang-tidy gate | App developers | L |
| Kernel hardening config | Platform/kernel eng | M |
| GWP-ASan in production | SRE/Platform | S |
| ASan + fuzz CI | DevSecOps | M |

## 7. Verification and testing
`grep -E 'FREELIST|KFENCE|RANDOM_KMALLOC' /boot/config-$(uname -r)` and `cat /proc/cmdline`, or run `kernel-hardening-checker`. For applications, confirm the ASan CI job and fuzzers run on every change and that clang-tidy ownership checks gate merges. Authorized fuzzing under ASan with `detect_stack_use_after_return=1` demonstrates dangling references are caught before release.

## 8. Detection and monitoring
Watch dmesg/journald for `BUG: KFENCE: use-after-free` or `BUG: KASAN: use-after-free`, and for GWP-ASan reports in crash pipelines (Android tombstones, Crashpad). Treat any of these from production as a possible exploitation attempt and triage it.

```
# auditd/journald alert concept: kernel UAF report
index=linux (MESSAGE="*KASAN: use-after-free*" OR MESSAGE="*KFENCE: use-after-free*")
| stats count by host, MESSAGE
```
Expected false positives: low — these reports indicate a real bug; distinguish exploitation from a benign crash by frequency and source.

## 9. Incident response playbook
1. **Triage:** Capture the KASAN/KFENCE/GWP-ASan report, identify object type and call site.
2. **Contain:** Isolate the affected host or disable the vulnerable feature/module.
3. **Eradicate:** Reproduce under ASan, fix the lifetime bug (adopt ownership), rebuild.
4. **Recover:** Deploy the patch; re-enable the feature; verify with sanitizer run.
5. **Lessons learned:** Add the trigger to the fuzz corpus; audit related object lifetimes.

## 10. Implementation checklist
- [ ] Raw `new`/`delete` eliminated in favor of smart pointers
- [ ] clang-tidy ownership checks gating CI
- [ ] Compiler lifetime warnings enabled and clean
- [ ] Kernel freelist hardening + KFENCE + `init_on_free=1`
- [ ] GWP-ASan enabled in production (sampled)
- [ ] ASan + continuous fuzzing on every change
- [ ] MiraclePtr/BackupRefPtr evaluated for large C++ code
- [ ] KASAN/KFENCE/GWP-ASan reports forwarded to SIEM
- [ ] IR runbook references the sanitizer report signatures

## 11. References
- Chromium MiraclePtr / BackupRefPtr design docs
- Linux Kernel Self-Protection Project (KSPP) recommended settings
- LLVM AddressSanitizer and GWP-ASan documentation
- `kernel-hardening-checker` project
- OWASP Cheat Sheet: C-Based Toolchain Hardening
- NIST SP 800-53 SI-16
