# Double free

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Use-after-free (UAF)](03-use-after-free-uaf.md), [Heap overflow](02-heap-overflow.md), [Heap grooming / feng shui](../02-exploitation-techniques/06-heap-grooming-feng-shui.md)
> **Standards:** CWE-415 (Double Free) · CWE-416 (Use After Free) · CAPEC-100

## 1. Summary
A double free releases the same allocation twice, corrupting the allocator's free list so that a later allocation returns a pointer into memory the attacker controls. On list-based allocators like glibc's tcache it is a strong primitive that chains into an arbitrary write. The most effective control is single, clear ownership with a free-and-null wrapper (or `std::unique_ptr`), backed by static analysis, a hardened/modern allocator, and ASan in CI.

## 2. How the attack works
The same allocation is freed twice. The second free corrupts the allocator's free list, which an attacker can exploit to make a later allocation return a pointer into memory they control.

After the first free the chunk sits on a free list; freeing it again can place the same chunk on that list twice, so two later allocations return the same address. The attacker then holds two differently-typed views of one region and can desynchronize the allocator's idea of its size or type — a very strong primitive on list-based allocators like glibc's tcache, where it chains into an arbitrary write.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Allocation freed once"] --> B["Same allocation freed again"]
  B --> C["Chunk placed on free list twice"]
  C --> D["Two allocations return the same address"]
  D --> E["Two typed views -> arbitrary write"]

  K1["Free-and-null wrapper; single ownership"] -. blocks .-> B
  K2["unique_ptr: single owner by construction"] -. blocks .-> B
  K3["tcache double-free key check (glibc 2.29+)"] -. blocks .-> C
  K4["Hardened allocator aborts on double free"] -. blocks .-> C
  DET["glibc 'double free' abort -> SIEM"] -. detects .-> C
```

## 4. Threat model
- **Preconditions:** A code path (often an error/cleanup path) that frees the same pointer twice; an attacker able to control subsequent allocations' sizes and contents.
- **Assets at risk / impact:** Arbitrary write primitive, code execution, data corruption.
- **Affected environments:** C/C++ native code and kernels using list-based allocators.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Free-and-null wrapper; single ownership | Prevent | P1 |
| Language | `std::unique_ptr` (single owner) | Prevent | P1 |
| Runtime | glibc 2.29+ tcache key check; hardened allocator | Prevent | P1 |
| CI | Static analysis (`-fanalyzer`, scan-build, CodeQL) | Detect | P1 |
| CI | ASan double-free detection | Detect | P1 |
| Monitoring | Alert on double-free aborts | Detect/Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for bare `free(` calls outside a wrapper and for pointers freed on multiple paths. Confirm glibc version on deployment images (`ldd --version`). Verify that scan-build/CodeQL and ASan jobs exist in CI.

### Phase 2 — Implement
1. Route every free through a macro or helper that nulls the pointer, so a second free becomes `free(NULL)` (a no-op). In C++, use `std::unique_ptr` so ownership is single by construction.
2. Static analysis in CI: GCC `-fanalyzer` (`-Wanalyzer-double-free`), Clang Static Analyzer (`scan-build`, `unix.Malloc` checker), and the CodeQL `cpp/double-free` query, with new findings blocking merge.
3. Run on glibc 2.29+ (tcache double-free key check), or use a hardened allocator (Scudo, hardened_malloc) that aborts on double free.
4. Run ASan in CI. It reports `attempting double-free` with both free stack traces.

```c
#define FREE_AND_NULL(p) do { free(p); (p) = NULL; } while (0)

FREE_AND_NULL(ctx->buf);   /* safe if reached twice on an error path */
```

### Phase 3 — Roll out
Introduce the `FREE_AND_NULL` wrapper and a semgrep rule banning bare `free(` in new code; migrate existing call sites module by module. Turn on the static-analysis gate in warn-only mode first, then enforce. Rollback is limited to relaxing the lint gate while fixes land; the wrapper itself is behavior-preserving.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Introduce free-and-null wrapper + lint | App developers | M |
| Static-analysis CI gate | DevSecOps | S |
| Confirm glibc ≥ 2.29 / hardened allocator | Platform eng | S |
| ASan CI | DevSecOps | S |

## 7. Verification and testing
Check `ldd --version` (glibc ≥ 2.29) on the deployment image, and confirm the `scan-build`/CodeQL job exists and fails on double-free findings. A semgrep rule can flag bare `free(` calls outside the wrapper. Add unit tests exercising error/cleanup paths twice. Authorized ASan runs confirm no double-free survives.

## 8. Detection and monitoring
glibc aborts with `free(): double free detected in tcache 2` or `double free or corruption (fasttop|out|!prev)`, recorded in journald/coredumps and auditd `ANOM_ABEND`. On Windows, look for Event ID 1000 with `0xc0000374`. Alert on repeats from internet-facing services.

```
# Splunk: double-free aborts clustering on one service
index=linux ("double free detected in tcache" OR "double free or corruption")
| stats count by host, process | where count > 2
```
Expected false positives: unrelated heap corruption surfacing the same abort; triage by stack trace.

## 9. Incident response playbook
1. **Triage:** Confirm the glibc double-free message (or 0xc0000374) and the affected binary/version.
2. **Contain:** Isolate or rate-limit the exposed service; capture the triggering input.
3. **Eradicate:** Reproduce under ASan, fix the duplicate free (adopt the wrapper or `unique_ptr`), rebuild.
4. **Recover:** Deploy the fix and restore service.
5. **Lessons learned:** Add a regression test for the cleanup path; audit sibling error paths.

## 10. Implementation checklist
- [ ] `FREE_AND_NULL` wrapper (or `unique_ptr`) used everywhere
- [ ] semgrep rule banning bare `free(` in new code
- [ ] `-fanalyzer`/scan-build/CodeQL double-free gate in CI
- [ ] glibc ≥ 2.29 or hardened allocator on deployment images
- [ ] ASan CI detecting double free
- [ ] Error/cleanup paths covered by tests
- [ ] Double-free aborts forwarded to SIEM with alerting
- [ ] IR runbook references glibc and 0xc0000374 signatures

## 11. References
- CWE-415 and CERT C MEM30/MEM31 rules
- CodeQL `cpp/double-free` query documentation
- Clang Static Analyzer `unix.Malloc` checker
- glibc tcache double-free protection (release notes 2.29)
- LLVM Scudo / GrapheneOS hardened_malloc
- NIST SP 800-53 SI-16
