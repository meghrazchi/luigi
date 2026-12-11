# Stack buffer overflow

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Heap overflow](02-heap-overflow.md), [Off-by-one / null-byte overflow](07-off-by-one-null-byte-overflow.md), [Stack canary bypass](../02-exploitation-techniques/04-stack-canary-bypass.md), [ROP and JOP](../02-exploitation-techniques/01-return-oriented-programming-rop-and-jump-oriented-programmin.md)
> **Standards:** CWE-121 (Stack-based Buffer Overflow) · CWE-787 (Out-of-bounds Write) · CAPEC-100 · MITRE ATT&CK T1203 (Exploitation for Client Execution) · OWASP Top 10 for C/C++

## 1. Summary
A stack buffer overflow occurs when attacker-controlled input is copied into a fixed-size stack buffer without a length check, overwriting the adjacent saved return address and redirecting execution on return. It is one of the oldest and most severe memory-safety bugs, historically enabling remote code execution and self-propagating worms. The single most important control is building with modern compiler/linker hardening (stack canaries, non-executable stack, PIE/ASLR, FORTIFY_SOURCE) while eliminating unbounded copy APIs from the source.

## 2. How the attack works
A fixed-size buffer lives on the stack, next to saved data like the function's return address. If the program copies attacker-controlled input into that buffer without checking its length, the write runs past the buffer's end and overwrites the adjacent saved return address. When the function returns, the CPU jumps to wherever the attacker wrote, redirecting execution.

On a typical frame the buffer grows toward the saved frame pointer and return address, so a linear overwrite reaches them in order; attackers often also clobber adjacent locals (a loop bound, an authorization flag) to bend logic before the return even fires. The exact distance to the return address is found by sending a cyclic (De Bruijn) pattern and seeing which bytes land in the instruction pointer. Once the offset is known, the overwrite sets a new return target. This was the mechanism behind the classic stack-smashing worms of the late 1990s and 2000s.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Attacker sends oversized input"] --> B["Unbounded copy into stack buffer"]
  B --> C["Saved return address overwritten"]
  C --> D["Function returns to attacker target"]
  D --> E["Code execution"]

  K1["Bounds-checked APIs and length limits"] -. blocks .-> B
  K2["Stack canary checked before return"] -. blocks .-> C
  K3["NX/DEP non-executable stack"] -. blocks .-> E
  K4["ASLR/PIE randomizes addresses"] -. blocks .-> D
  K5["CET shadow stack / IBT"] -. blocks .-> D
  DET["stack smashing detected abort -> SIEM alert"] -. detects .-> C
```

## 4. Threat model
- **Preconditions:** A stack buffer filled from untrusted input via an unbounded or miscounted copy; a reachable code path that returns after the overwrite; weak or missing canary/NX/ASLR.
- **Assets at risk / impact:** Full control of the instruction pointer, leading to remote or local code execution, privilege escalation, and service compromise. Even without control-flow hijack, clobbered locals can bypass authorization logic.
- **Affected environments:** C/C++ and other unmanaged-memory native code on any OS; network daemons, parsers, setuid binaries, and embedded firmware are highest risk.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Bounds-checked APIs, length limits, ban unbounded copies | Prevent | P1 |
| Compiler | Stack canaries (`-fstack-protector-strong`) | Detect | P1 |
| Compiler | FORTIFY_SOURCE bounds checks | Prevent/Detect | P1 |
| OS/Loader | Non-executable stack (NX/DEP) | Prevent | P1 |
| OS/Loader | ASLR + PIE (high entropy) | Prevent | P1 |
| Hardware | Intel CET shadow stack / IBT, ARM PAC/BTI | Prevent | P2 |
| Language | Memory-safe languages for new code | Prevent | P2 |
| Monitoring | Alert on stack-smashing aborts | Detect/Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Inventory native binaries and their build pipelines. Run `checksec`/`hardening-check` (Linux) and BinSkim/`dumpbin /headers` (Windows) across shipped binaries to find missing canary, NX, PIE, or RELRO flags. Grep the codebase for banned APIs (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`). Confirm OS-level ASLR/DEP state on fleet hosts.

### Phase 2 — Implement
1. Compile with `-fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 -O2` (FORTIFY needs optimization; level 3 requires GCC 12+/glibc 2.34+, otherwise use 2), plus `-fcf-protection=full` on x86-64 for CET shadow-stack/IBT markings.
2. Link with `-fPIE -pie -Wl,-z,noexecstack -Wl,-z,relro,-z,now` so the binary is position-independent, has a non-executable stack, and gets full RELRO.
3. On MSVC: compile with `/GS /sdl /guard:cf` and link with `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT`.
4. Ensure OS mitigations are on: Linux `kernel.randomize_va_space = 2`; on Windows, check Exploit Protection system settings (DEP, mandatory/bottom-up ASLR) via Intune/GPO or `Set-ProcessMitigation -System`.
5. Ban unsafe APIs at the source: add a banned-function header or clang-tidy/semgrep rule for `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, and require `snprintf`/`strlcpy` (glibc 2.38+, BSDs) with explicit sizes.

```bash
CFLAGS="-O2 -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 \
        -fcf-protection=full -fPIE -Wall -Wextra -Wformat=2 -Werror=format-security"
LDFLAGS="-pie -Wl,-z,noexecstack -Wl,-z,relro,-z,now"
```

```c
/* Prefer bounded copies with explicit size and truncation handling */
int n = snprintf(dst, sizeof dst, "%s", src);
if (n < 0 || (size_t)n >= sizeof dst)
    return -E2BIG;
```

### Phase 3 — Roll out
Pilot the hardened flags on one service and run the full regression and fuzz suite; shadow-stack/CET can expose latent control-flow issues, so stage it. Broaden to all teams via shared CMake/Bazel toolchain files, then enforce by failing CI when `checksec` reports a missing flag. Rollback is limited to lowering `_FORTIFY_SOURCE` level or disabling CET per-process while fixing incompatibilities; never disable canaries or NX.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Standardize hardened toolchain flags | Build/Platform eng | M |
| Remove banned APIs | App developers | L |
| CI checksec gate | DevSecOps | S |
| Fleet ASLR/DEP policy | Endpoint/IT | S |

## 7. Verification and testing
Run `checksec --file=<binary>` (expect Canary found, NX enabled, PIE enabled, Full RELRO, Fortified functions) or Debian's `hardening-check <binary>`; on Windows run BinSkim or `dumpbin /headers` to confirm DYNAMICBASE/NX_COMPAT/GUARD_CF. Fail the CI job if any flag is missing. Add ASan + libFuzzer/AFL++ targets for every input parser and seed with boundary-length inputs. Authorized, in-scope fuzzing of network-facing parsers confirms no crash reaches a return.

## 8. Detection and monitoring
glibc aborts with `*** stack smashing detected ***: terminated` (SIGABRT), visible in systemd-coredump journal entries and auditd `ANOM_ABEND` records; on Windows, Application log Event ID 1000 with exception code `0xc0000409` (STATUS_STACK_BUFFER_OVERRUN) marks a /GS or fail-fast termination. Forward crash telemetry (WER, Crashpad, systemd-coredump) to the SIEM and alert on repeated crashes of a network-facing service.

```
# auditd: catch abnormal process ends on a service host
-a always,exit -F arch=b64 -S exit_group -F exe=/usr/sbin/myservice -k anom_abend
# Splunk: cluster of stack-smash aborts from one service
index=linux "stack smashing detected" | stats count by host, process | where count > 3
```
Expected false positives: legitimate crashes from memory pressure or unrelated bugs; correlate with input source and frequency.

## 9. Incident response playbook
1. **Triage:** Confirm the abort signature (0xc0000409 / stack smashing) and identify the affected binary and version.
2. **Contain:** Rate-limit or isolate the exposed service; block the offending source if identified.
3. **Eradicate:** Capture the crashing input, reproduce under ASan, patch the overflow, and rebuild with full hardening.
4. **Recover:** Deploy the fixed build, restore service, and verify with `checksec`.
5. **Lessons learned:** Add the crashing input to the fuzz corpus; audit sibling code paths for the same pattern.

## 10. Implementation checklist
- [ ] Hardened CFLAGS/LDFLAGS applied to all native builds
- [ ] MSVC `/GS /sdl /guard:cf` + `/DYNAMICBASE /NXCOMPAT /CETCOMPAT`
- [ ] Banned-API lint rule gating CI
- [ ] `checksec`/BinSkim gate fails on missing flags
- [ ] Fleet ASLR (`randomize_va_space=2`) and DEP enforced
- [ ] CET/shadow-stack enabled where supported
- [ ] Fuzz targets with boundary seeds for all parsers
- [ ] Crash aborts forwarded to SIEM with alerting
- [ ] IR runbook references the 0xc0000409 / stack-smash signature

## 11. References
- OWASP Cheat Sheet: C-Based Toolchain Hardening
- CERT C Coding Standard (STR, ARR rules)
- Debian Hardening wiki (`hardening-check`)
- Microsoft: Compiler and linker security features (`/GS`, `/guard:cf`, `/DYNAMICBASE`)
- Intel CET and ARMv8.3 Pointer Authentication documentation
- NIST SP 800-53 SI-16 (Memory Protection)
