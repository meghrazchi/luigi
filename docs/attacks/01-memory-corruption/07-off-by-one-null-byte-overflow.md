# Off-by-one / null-byte overflow

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Stack buffer overflow](01-stack-buffer-overflow.md), [Heap overflow](02-heap-overflow.md), [Integer overflow / underflow](06-integer-overflow-underflow.md)
> **Standards:** CWE-193 (Off-by-one Error) · CWE-787 (Out-of-bounds Write) · CWE-170 (Improper Null Termination) · CAPEC-100

## 1. Summary
An off-by-one bug writes a single element past a buffer because a loop or length calculation is wrong by one. Even one byte — often a terminating null — landing on adjacent metadata (a size field or the low byte of a pointer) can corrupt allocator state or shift a pointer into exploitable territory (the "poison null byte" technique). The strongest controls are length-carrying string types, the half-open loop idiom, and sanitizer + boundary fuzzing that exercises lengths exactly at and one past each limit.

## 2. How the attack works
A loop or length calculation is wrong by a single element, writing one byte past the buffer. Even one byte — often a terminating null — landing on adjacent metadata (a length field or the low byte of a pointer) can be enough to corrupt allocator state or shift a pointer into exploitable territory.

A single stray null byte past a heap chunk can clear the low byte of the next chunk's size field — the "poison null byte" technique — making the allocator misjudge boundaries and hand out overlapping allocations. On the stack, one byte can truncate the low byte of a saved pointer, shifting it into a region the attacker controls. These bugs survive casual testing because they only misbehave exactly at a boundary.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Loop or length off by one"] --> B["One byte written past buffer"]
  B --> C["Null byte clears next chunk size low byte"]
  B --> D["Saved pointer low byte truncated"]
  C --> E["Overlapping allocations -> corruption"]
  D --> F["Pointer shifted into attacker region"]

  K1["Length-carrying types (span, string_view)"] -. blocks .-> A
  K2["Half-open loop idiom; sizeof-1 terminators"] -. blocks .-> A
  K3["-Wstringop-overflow; -fsanitize=bounds"] -. blocks .-> B
  K4["ASan redzones catch single-byte overrun"] -. blocks .-> B
  DET["ASan '0 bytes to the right of' report"] -. detects .-> B
```

## 4. Threat model
- **Preconditions:** A loop bound or length arithmetic that miscounts by one, writing a single byte (often a NUL) onto adjacent metadata.
- **Assets at risk / impact:** Allocator metadata corruption, overlapping allocations, pointer redirection — escalating to arbitrary write and code execution.
- **Affected environments:** C/C++ native code, especially manual null-terminated string handling.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Length-carrying types; bounded copies with truncation check | Prevent | P1 |
| Code | Half-open loop idiom; explicit terminator sizing | Prevent | P1 |
| Compiler | `-Wstringop-overflow=4 -Wstringop-truncation -Warray-bounds=2` | Prevent | P1 |
| CI | `-fsanitize=bounds`, ASan with boundary seeds | Detect | P1 |
| CI | Lint banning `strcpy`/`strncpy`/`strcat` in new code | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for `strcpy`/`strncpy`/`strcat` and manual index loops using `<=` against a size. Review buffer-allocation sites for `len` vs `len+1` (terminator). Confirm fuzz corpora include boundary-length seeds.

### Phase 2 — Implement
1. Use length-carrying types: C++ `std::string`, `std::string_view`, `std::span`. In C, use `snprintf`/`strlcpy` and check the return value for truncation. Avoid `strncpy`, which does not guarantee NUL termination.
2. Stick to the half-open loop idiom `for (i = 0; i < n; i++)` and size terminators explicitly (`sizeof buf - 1`, `len + 1` for allocations).
3. Turn on GCC `-Wstringop-overflow=4 -Wstringop-truncation -Warray-bounds=2` and Clang `-fsanitize=bounds` in test builds.
4. Boundary fuzzing: give libFuzzer/AFL++ seed inputs exactly at, one below, and one above each length limit, and run them under ASan (whose redzones catch single-byte overruns).

```c
int n = snprintf(dst, sizeof dst, "%s", src);
if (n < 0 || (size_t)n >= sizeof dst)
    return ERR_TRUNCATED;          /* handle truncation, never write past dst */
```

### Phase 3 — Roll out
Enable the string-op warnings warn-only, remediate, then gate. Replace manual string handling with length-carrying types in high-risk parsers first. Add boundary seeds to each fuzz corpus. Rollback is relaxing the warning gate while fixes land; the type changes are behavior-preserving.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Replace manual string handling | App developers | M |
| Enable string-op warnings | Build eng | S |
| Boundary fuzz seeds | DevSecOps | S |
| Lint banning unsafe string APIs | DevSecOps | S |

## 7. Verification and testing
A semgrep/clang-tidy rule bans `strcpy`/`strncpy`/`strcat` in new code, and the fuzz and ASan CI jobs exist with boundary-length seeds in the corpus. Add explicit unit tests at `len-1`, `len`, and `len+1`. Authorized ASan fuzzing proves single-byte overruns are caught.

## 8. Detection and monitoring
ASan reports `heap-buffer-overflow ... 0 bytes to the right of` (a classic off-by-one). In production, glibc aborts such as `malloc(): invalid size`, `corrupted size vs. prev_size`, or `free(): invalid pointer` in journald/coredumps.

```
# SIEM: allocator aborts consistent with null-byte poisoning
index=linux ("corrupted size vs. prev_size" OR "malloc(): invalid size" OR "free(): invalid pointer")
| stats count by host, process | where count > 2
```
Expected false positives: generic heap corruption from other bugs; correlate with input length patterns.

## 9. Incident response playbook
1. **Triage:** Capture the ASan report or glibc abort; locate the miscounted loop/length.
2. **Contain:** Rate-limit the input path; isolate if corruption reached production.
3. **Eradicate:** Fix the bound arithmetic, switch to length-carrying types, rebuild.
4. **Recover:** Deploy; verify with boundary unit tests and ASan.
5. **Lessons learned:** Add the boundary case to the fuzz corpus; audit similar loops.

## 10. Implementation checklist
- [ ] Length-carrying types replace manual null-terminated handling
- [ ] Half-open loops and explicit terminator sizing used
- [ ] `snprintf`/`strlcpy` return values checked for truncation
- [ ] `-Wstringop-overflow=4 -Wstringop-truncation -Warray-bounds=2` enabled
- [ ] `-fsanitize=bounds` / ASan in test builds
- [ ] Fuzz corpora include at/below/above boundary seeds
- [ ] Lint bans `strcpy`/`strncpy`/`strcat` in new code
- [ ] Allocator aborts forwarded to SIEM

## 11. References
- CWE-193 / CERT C ARR30, STR31, STR32 rules
- OWASP Cheat Sheet: C-Based Toolchain Hardening
- GCC `-Wstringop-overflow` / `-Warray-bounds` documentation
- LLVM AddressSanitizer documentation
- BSD `strlcpy`/`strlcat` man pages
- NIST SP 800-53 SI-16
