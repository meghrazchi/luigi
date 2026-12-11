# Stack clash

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Stack buffer overflow](../01-memory-corruption/01-stack-buffer-overflow.md), [Heap overflow](../01-memory-corruption/02-heap-overflow.md), [Integer overflow/underflow](../01-memory-corruption/06-integer-overflow-underflow.md), [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Stack pivoting](../02-exploitation-techniques/07-stack-pivoting.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-119 / CWE-789 / MITRE ATT&CK T1068

## 1. Summary

Stack clash is a class of bugs where the stack grows so far, or jumps so far in one step, that it skips over the guard page and lands in another memory region such as the heap or a mapped library. Writes meant for the stack then corrupt that region, or the other region overwrites stack data, which can lead to code execution; historically it was used against setuid binaries for local privilege escalation. The control that matters most is compiling with stack-clash protection (`-fstack-clash-protection`) so every large stack allocation is probed page by page, together with a patched kernel that enforces a wide stack guard gap.

## 2. How the attack works

Operating systems place an unmapped guard page below the stack so that normal stack growth into it causes a fault. The protection assumes the stack pointer moves in small steps and therefore always touches the guard page before going past it.

In depth:
- **Large single-step allocations.** Variable-length arrays (VLAs), `alloca()` with attacker-influenced sizes, or very large local buffers can move the stack pointer by more than the guard size in one instruction, so the next access lands beyond the guard page.
- **Bringing regions together.** An attacker who controls input sizes, recursion depth or environment and argument sizes (for setuid programs) can consume stack space and push other mappings closer, until the stack and another region are adjacent.
- **Clash and jump.** Once the stack pointer "jumps" past the guard into the heap or another mapping, stack writes corrupt heap metadata or data, or heap writes corrupt return addresses and saved registers.
- **Real-world context.** In 2017 Qualys published "The Stack Clash", showing local privilege escalation against several Unix-like systems via setuid programs. Linux responded by widening the stack guard gap (CVE-2017-1000364, `stack_guard_gap` defaulting to 256 pages), and GCC 8 and Clang 11 added `-fstack-clash-protection`, which probes each page during large allocations.
- **Windows.** MSVC emits stack probes (`__chkstk`) for frames larger than a page by default, so the classic form mainly affects Unix-like toolchains that did not probe.

Why it matters: the bug does not require a classic overflow of a buffer. A program with perfectly bounded copies can still be vulnerable if it lets input decide how much stack to allocate.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls size or recursion depth"] --> B["Stack consumed or memory regions pushed together"]
    B --> C["Large VLA or alloca moves stack pointer past guard"]
    C --> D["Stack and heap or mapping overlap"]
    D --> E["Corruption of return data or heap"]
    E --> F["Code execution or privilege escalation"]
    V["Bound sizes and ban unbounded VLA and alloca"] -.blocks.-> A
    L["RLIMIT_STACK and input limits"] -.blocks.-> B
    P["fstack-clash-protection probes"] -.blocks.-> C
    G["Kernel stack_guard_gap"] -.blocks.-> D
    M["ASLR, NX, canaries, CFI"] -.blocks.-> F
    C --> D1["SIGSEGV in setuid or service process"]
    F --> D2["Unexpected privileged child process"]
```

## 4. Threat model

- **Preconditions:** code that allocates stack space based on attacker-influenced values (VLA, `alloca`, deep recursion), compiled without stack probing; a kernel with a narrow guard gap; ideally for the attacker, a setuid or network-facing target where they control argument, environment or input sizes.
- **Assets at risk / impact:** process integrity and control flow; on setuid binaries, root privileges; on services, remote code execution or DoS.
- **Affected environments:** Linux and BSD userlands built with older GCC/Clang or without probes, embedded Linux, programs heavy in VLAs/`alloca`, multithreaded programs whose thread stacks sit close to other mappings.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Build | `-fstack-clash-protection` on all C/C++ (and Rust's default probestack) | Prevent | P1 |
| Code | No VLAs or `alloca` with untrusted sizes; use heap with checked size | Prevent | P1 |
| Build | `-Wvla`, `-Walloca-larger-than=`, `-Wstack-usage=` warnings as errors | Prevent | P2 |
| OS | Patched kernel with default or larger `stack_guard_gap` | Prevent | P1 |
| OS | Minimize setuid binaries; sanitize env and argument sizes | Prevent | P2 |
| Runtime | ASLR, NX, stack canaries, CET/CFI as defence in depth | Prevent | P2 |
| Monitoring | Crash and segfault telemetry for setuid/services | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Check toolchain versions (GCC 8+, Clang 11+) and whether default build flags include `-fstack-clash-protection`. Many distributions (Fedora/RHEL, Ubuntu, Debian) enable it by default; verify rather than assume.
- Scan release binaries with `annocheck` (Red Hat annobin), which has a stack-clash test, and record failures.
- Grep source for `alloca(`, `__builtin_alloca`, VLA declarations (`char buf[n]` with non-constant `n`) and deep recursion on input-controlled data.
- Inventory setuid/setgid binaries: `find / -xdev -perm -4000 -o -perm -2000 -type f`.
- Confirm kernel version contains the 2017 guard-gap fix and check for any `stack_guard_gap=` boot override.

### Phase 2 — Implement

1. **Enable stack-clash protection** in every build.

```makefile
CFLAGS   += -fstack-clash-protection -fstack-protector-strong \
            -D_FORTIFY_SOURCE=3 -fPIE
CFLAGS   += -Wvla -Walloca-larger-than=4096 -Wstack-usage=65536
LDFLAGS  += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
```

2. **Replace unbounded stack allocation** with bounded heap allocation.

```c
/* Before: char buf[len];  (len from input) */
if (len == 0 || len > MAX_RECORD) {
    return -EINVAL;
}
char *buf = malloc(len);
if (buf == NULL) {
    return -ENOMEM;
}
/* ... use buf ... */
free(buf);
```

3. **Bound recursion** on untrusted data (explicit depth counters or iterative algorithms with heap-allocated stacks).
4. **CMake and distro packaging.** Put flags in toolchain files so they cannot be dropped per-target.

```cmake
add_compile_options(-fstack-clash-protection -Wvla)
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
  add_compile_options(-Walloca-larger-than=4096)
endif()
```

5. **Kernel.** Run a patched kernel and do not lower `stack_guard_gap`; the default is 256 pages (1 MiB with 4 KiB pages).
6. **Reduce setuid exposure.** Remove setuid bits that are not needed; replace with capabilities or a broker (see related SUID/sudo plan). For required ones, keep argument and environment limits sane via `RLIMIT_STACK` defaults.
7. **Rust and Go.** Rust emits stack probes by default on major targets; Go uses growable, checked goroutine stacks. Focus remediation on C/C++ dependencies linked into these programs.

### Phase 3 — Roll out

- **Pilot:** rebuild setuid binaries and network daemons first, then run the full test suite and benchmarks.
- **Broad:** apply flags in shared build templates and base images; rebuild vendored C libraries.
- **Enforce:** fail release pipelines when `annocheck` reports missing stack-clash protection.
- **Compatibility risks:** probing adds a small cost to functions with large frames; `-Wvla` can flag legitimate small VLAs that need refactoring. **Rollback:** flags are per-build and can be reverted per component while issues are fixed.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Toolchain and build-template flags | Build / DevOps | S |
| Refactor VLA and `alloca` usage | Application developers | M |
| Binary hardening checks in CI | AppSec | S |
| Kernel patch level and setuid review | Platform / Linux admins | M |

## 7. Verification and testing

- **Binary checks:** run `annocheck` on every release artifact.

```bash
annocheck --verbose ./build/mydaemon | grep -i 'stack.clash'
# Confirm probing loop exists in a function with a large frame
objdump -d ./build/mydaemon | grep -A3 '<large_frame_fn>:' | head
```

- **Compiler gate:** a test commit introducing `char buf[n]` with runtime `n` fails the build because of `-Werror=vla`.
- **Unit tests:** feed maximum and over-maximum sizes and recursion depths to input handlers and assert clean errors.
- **Kernel:** confirm kernel version contains the guard-gap fix and that `/proc/cmdline` has no reduced `stack_guard_gap`.

## 8. Detection and monitoring

**Log sources:** kernel log segfault messages, `systemd-coredump`, auditd `ANOM_ABEND` records, EDR process telemetry.

**Key signals:** crashes of setuid binaries, especially with unusually large argument or environment sizes; repeated `SIGSEGV` in the same daemon; a setuid process followed by an unexpected root shell or child.

```bash
# auditd: abnormal termination is logged as ANOM_ABEND by default
ausearch -m ANOM_ABEND -ts today -i | grep -E 'exe=.*(su|sudo|passwd|mount)'
# Record execution of setuid programs for correlation
# -a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -k setuid_exec
```

**Expected false positives:** genuine bugs, out-of-memory conditions, and authorized fuzzing.

## 9. Incident response playbook

1. **Triage:** gather core dumps and audit logs; check whether a setuid binary crashed repeatedly before a privilege change.
2. **Contain:** isolate the host if root compromise is suspected; remove the setuid bit from the affected binary as a stopgap.
3. **Scope:** look for new root-owned files, persistence (cron, systemd units, SSH keys) and lateral movement from the host.
4. **Eradicate:** rebuild the affected binary with stack-clash protection and bounded allocations; patch the kernel.
5. **Recover:** reimage compromised hosts, rotate credentials accessible from them.
6. **Lessons learned:** add the binary to hardening-check CI and reduce setuid inventory.

## 10. Implementation checklist

- [ ] All C/C++ builds use `-fstack-clash-protection`
- [ ] `-Wvla`, `-Walloca-larger-than=`, `-Wstack-usage=` enabled
- [ ] VLAs and `alloca` with untrusted sizes removed
- [ ] Recursion on untrusted input bounded
- [ ] `annocheck` stack-clash test in release pipeline
- [ ] Kernel patched for CVE-2017-1000364; guard gap not reduced
- [ ] Setuid inventory reviewed and minimized
- [ ] ASLR, NX, canaries and full RELRO confirmed
- [ ] Alerts on setuid binary crashes

## 11. References

- Qualys Security Advisory — "The Stack Clash" (2017)
- MITRE CWE-119 and CWE-789: Memory Allocation with Excessive Size Value
- GCC documentation — `-fstack-clash-protection` and warning options
- Red Hat — annobin / annocheck documentation
- SEI CERT C Coding Standard — ARR32-C Ensure size arguments for variable length arrays are in a valid range
- OpenSSF Compiler Options Hardening Guide for C and C++
