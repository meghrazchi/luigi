# Uninitialized memory use

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Out-of-bounds read](09-out-of-bounds-read.md), [Use-after-free (UAF)](03-use-after-free-uaf.md), [Defeating ASLR with info leaks](../02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md)
> **Standards:** CWE-457 (Use of Uninitialized Variable) · CWE-908 (Use of Uninitialized Resource) · CWE-200 (Information Exposure) · CAPEC-540

## 1. Summary
Uninitialized memory use reads a variable or buffer before it is assigned, so it holds stale data left by a previous occupant; an attacker arranges for a useful pointer or secret to have been left there. In kernels an uninitialized structure copied back to userspace leaks pointers that defeat KASLR, and a stale function pointer later called becomes code execution. The bug is insidious because the code appears to work whenever the memory happened to be zero in testing. The key controls are compiler auto-initialization, zeroing structs before trust-boundary copies, and MemorySanitizer in CI.

## 2. How the attack works
A variable or buffer is used before being assigned, so it holds whatever stale data last occupied that memory. The attacker arranges for useful data — a pointer or a secret — to have been left in that spot.

In the kernel, an uninitialized stack or heap structure copied back to userspace leaks pointers that defeat KASLR (a classic "infoleak"); when the stale bytes happen to be a function pointer that is later called, it becomes code execution. The bug is insidious because the code appears to work whenever the memory happened to be zero during testing.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Variable/struct used before assignment"] --> B["Holds stale data from prior use"]
  B --> C["Stale pointer/secret copied across trust boundary"]
  C --> D["KASLR defeated; secret leaked"]
  B --> E["Stale function pointer later called"]
  E --> F["Code execution"]

  K1["Auto-init (-ftrivial-auto-var-init=zero)"] -. blocks .-> B
  K2["Zero struct before fill/copy (memset)"] -. blocks .-> C
  K3["init_on_alloc / INIT_STACK_ALL_ZERO (kernel)"] -. blocks .-> B
  K4["explicit_bzero secrets after use"] -. blocks .-> D
  DET["MSan use-of-uninitialized-value; KMSAN infoleak"] -. detects .-> B
```

## 4. Threat model
- **Preconditions:** A variable/buffer read before assignment, with stale data copied across a trust boundary or dereferenced as a pointer; attacker influence over prior memory contents.
- **Assets at risk / impact:** Pointer/secret disclosure (defeating KASLR/ASLR), and code execution when a stale function pointer is called.
- **Affected environments:** C/C++ native code and OS kernels, especially `copy_to_user`/network-send paths and padding bytes.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Compiler | `-ftrivial-auto-var-init=zero` + uninitialized warnings | Prevent | P1 |
| Code | Zero structs before fill/copy (`= {0}`/`memset`); `calloc` returned buffers | Prevent | P1 |
| Kernel | `INIT_STACK_ALL_ZERO`, `init_on_alloc`, `init_on_free`, `ZERO_CALL_USED_REGS` | Prevent | P1 |
| Code | `explicit_bzero`/`memset_s`/`SecureZeroMemory` for secrets | Prevent | P2 |
| CI | MemorySanitizer (userland) / KMSAN (kernel) | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for structs copied via `copy_to_user`/`send` without a preceding zero-init, and for locals read on some paths before assignment. Audit kernel config for init-on-alloc/stack settings. Confirm an MSan CI job exists.

### Phase 2 — Implement
1. Compiler auto-init: `-ftrivial-auto-var-init=zero` (GCC 12+, Clang 16+), with `-Wall -Wuninitialized -Wmaybe-uninitialized`. On MSVC, use `/sdl` and treat C4700/C4703 as errors.
2. Linux kernel: `CONFIG_INIT_STACK_ALL_ZERO=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` (or the boot param `init_on_alloc=1`), `init_on_free=1`, and `CONFIG_ZERO_CALL_USED_REGS=y`.
3. Code patterns: zero-initialize structs (`= {0}` or `memset`) before filling and copying them across a trust boundary (`copy_to_user`, network send), which also clears padding bytes. Use `calloc` for buffers that are returned to callers.
4. Clear secrets with `explicit_bzero`, `memset_s`, or Windows `SecureZeroMemory` so the compiler cannot optimize the wipe away.
5. Testing: MemorySanitizer (`-fsanitize=memory -fsanitize-memory-track-origins`) for userland and KMSAN for kernel builds.

```c
struct reply r;
memset(&r, 0, sizeof r);        /* clears padding too; = {0} may not */
r.status = st;
if (copy_to_user(ubuf, &r, sizeof r))
    return -EFAULT;
```

### Phase 3 — Roll out
Enable auto-init fleet-wide via the shared toolchain (cost is negligible). Enable kernel init-on-alloc on a canary fleet and watch for the small CPU cost. Stand up an MSan CI target (MSan requires an instrumented stdlib, so pilot it). Rollback: drop `init_on_free`/`init_on_alloc` boot params while keeping explicit zeroing in code.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Enable auto-init in toolchain | Build eng | S |
| Zero structs before trust-boundary copies | App developers | M |
| Kernel init-on-alloc/stack config | Platform/kernel eng | S |
| MSan CI target | DevSecOps | M |

## 7. Verification and testing
Confirm `-ftrivial-auto-var-init=zero` appears in `compile_commands.json`. For the kernel, run `grep -E 'INIT_STACK_ALL_ZERO|INIT_ON_ALLOC' /boot/config-$(uname -r)` and `cat /proc/cmdline`, and confirm the MSan CI job runs. Add tests that compare returned structures byte-for-byte against expected (catching leaked padding). Authorized MSan fuzzing surfaces uninitialized reads before release.

## 8. Detection and monitoring
This bug is found mostly before release: MSan prints `use-of-uninitialized-value` and KMSAN logs `BUG: KMSAN: kernel-infoleak`. In production there is little direct telemetry, so rely on the kernel/compiler controls above and on crash reports where a stale pointer was dereferenced.

```
# CI gate concept: fail build on MSan finding
msan_run && grep -q "use-of-uninitialized-value" msan.log && exit 1
```
Expected false positives: MSan can report on uninstrumented library code; instrument dependencies or suppress precisely.

## 9. Incident response playbook
1. **Triage:** Capture the MSan/KMSAN report; identify the structure and copy path.
2. **Contain:** If a kernel infoleak is exploited, isolate the host; rotate exposed secrets/keys.
3. **Eradicate:** Zero-initialize the structure; rebuild with auto-init; patch the kernel.
4. **Recover:** Deploy; re-key leaked credentials; re-run MSan.
5. **Lessons learned:** Add a byte-comparison test; audit sibling copy-to-user paths for padding leaks.

## 10. Implementation checklist
- [ ] `-ftrivial-auto-var-init=zero` in all native builds
- [ ] `-Wuninitialized -Wmaybe-uninitialized` clean (MSVC C4700/C4703 as errors)
- [ ] Structs zeroed before trust-boundary copies; padding cleared
- [ ] Returned buffers allocated with `calloc`
- [ ] Secrets cleared with `explicit_bzero`/`memset_s`/`SecureZeroMemory`
- [ ] Kernel `INIT_STACK_ALL_ZERO` + `init_on_alloc`/`init_on_free`
- [ ] MSan (userland) / KMSAN (kernel) CI target running
- [ ] Byte-comparison tests for returned structures

## 11. References
- CWE-457 / CERT C EXP33, DCL30 rules
- LLVM MemorySanitizer and KMSAN documentation
- Linux KSPP: `INIT_STACK_ALL_ZERO`, `init_on_alloc`, `init_on_free`
- GCC/Clang `-ftrivial-auto-var-init` documentation
- `explicit_bzero` / C11 `memset_s` references
- NIST SP 800-53 SC-28, SI-16
