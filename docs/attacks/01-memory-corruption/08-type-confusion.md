# Type confusion

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Use-after-free (UAF)](03-use-after-free-uaf.md), [Heap overflow](02-heap-overflow.md), [ROP and JOP](../02-exploitation-techniques/01-return-oriented-programming-rop-and-jump-oriented-programmin.md)
> **Standards:** CWE-843 (Type Confusion / Access of Resource Using Incompatible Type) · CWE-704 (Incorrect Type Conversion) · CAPEC-100 · MITRE ATT&CK T1203

## 1. Summary
Type confusion treats a region of memory as one type when it is actually another, usually after an unchecked cast or a misused union; a field that is an integer in one layout is a pointer in the other, so an attacker-supplied object of the wrong type turns a controlled value into a pointer. Because no memory is written out of bounds, stack canaries and NX do nothing — the bug is purely semantic. The leading controls are strongly-typed interfaces (no unchecked downcasts or union punning), sanitizer/CFI cast checking, and patched, sandboxed runtimes.

## 2. How the attack works
The program treats a region of memory as one type when it is actually another — usually after an unchecked cast or a misused union. The two types have different layouts, so a field that is a plain integer in one is a pointer in the other, and the attacker supplies an object of the wrong type so that a value they control is used as a pointer.

Type confusion is pervasive in language runtimes and browser engines, where objects carry implicit types: confusing, say, an ordinary array with a typed array lets attacker data be reinterpreted as object metadata or a vtable pointer, handing over read and write primitives. Crucially, no memory is overwritten out of bounds — the bug is purely semantic — so stack canaries and NX do nothing to stop it.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Attacker supplies object of wrong type"] --> B["Unchecked cast or union pun"]
  B --> C["Field reinterpreted: integer read as pointer"]
  C --> D["Attacker value used as metadata or vtable"]
  D --> E["Read/write primitive -> code execution"]

  K1["Strongly-typed interfaces; dynamic_cast/variant"] -. blocks .-> B
  K2["Tag checked in single accessor"] -. blocks .-> B
  K3["Clang CFI cast checking"] -. blocks .-> C
  K4["UBSan vptr checks (test)"] -. blocks .-> C
  K5["Sandbox + Site Isolation; disable JIT"] -. blocks .-> E
  DET["CFI SIGILL trap; UBSan downcast report"] -. detects .-> C
```

## 4. Threat model
- **Preconditions:** An unchecked downcast, `reinterpret_cast`, union punning, or a tagged union read without checking its tag; attacker control over which type of object reaches the cast.
- **Assets at risk / impact:** Read/write primitives, code execution, sandbox escape in browsers.
- **Affected environments:** C++ applications, language runtimes, JavaScript/browser engines.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | `dynamic_cast`/`std::variant` instead of static downcast/union pun | Prevent | P1 |
| Code | Check the tag in a single accessor before field access | Prevent | P1 |
| Compiler | Clang CFI (`-fsanitize=cfi`) on shipped binaries | Prevent | P1 |
| CI | UBSan vptr checks in test builds | Detect | P2 |
| Endpoint | Enforce browser/runtime auto-update + Site Isolation | Prevent | P1 |
| Endpoint | Disable JIT / Lockdown Mode for high-risk users | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for `static_cast` downcasts, `reinterpret_cast`, and union member access. Audit tagged-union reads for tag checks. For endpoints, inventory browser/runtime versions in MDM and confirm auto-update and Site Isolation policies.

### Phase 2 — Implement
1. C++: use `dynamic_cast` (with RTTI) or `std::variant` + `std::visit` in place of `static_cast` downcasts and union punning. Enforce with clang-tidy `cppcoreguidelines-pro-type-static-cast-downcast`, `cppcoreguidelines-pro-type-union-access`, and `cppcoreguidelines-pro-type-reinterpret-cast`.
2. C tagged unions: check the tag in a single accessor function before any field access. Never read a member that does not match the tag.
3. Clang CFI for shipped binaries: `-flto -fvisibility=hidden -fsanitize=cfi` (covers `cfi-vcall`, `cfi-derived-cast`, `cfi-unrelated-cast`); in test builds add `-fsanitize=vptr`.
4. Browsers and runtimes: keep auto-update enforced (Chrome/Edge update policies) and keep Site Isolation on. For high-risk users, disable the JIT (Chrome policy `DefaultJavaScriptJitSetting` = 2, Edge Enhanced Security Mode, Apple Lockdown Mode).

```bash
CXXFLAGS="-O2 -flto -fvisibility=hidden -fsanitize=cfi -fno-sanitize-recover=cfi"
# test-only: -fsanitize=vptr,undefined
```

### Phase 3 — Roll out
CFI needs LTO and can expose linkage/visibility issues, so pilot on one binary and run the full suite before broadening. Introduce clang-tidy cast checks warn-only, then gate. For endpoints, pilot JIT-disable / Lockdown Mode with high-risk users (expect some site breakage) before wider rollout. Rollback: `-fsanitize-recover=cfi` or remove CFI per-binary while fixing; re-enable JIT per policy.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Replace unsafe casts/union puns | App developers | L |
| Enable Clang CFI on shipped binaries | Build eng | M |
| clang-tidy cast gate | DevSecOps | S |
| Browser auto-update + Site Isolation policy | Endpoint/IT | S |

## 7. Verification and testing
Check the build flags in `compile_commands.json` and confirm the clang-tidy job is gating. For browsers, check `chrome://policy` / `edge://policy` and the fleet version inventory in Intune or another MDM. Add UBSan vptr test runs and unit tests exercising each cast with a mismatched type. Authorized fuzzing of parsers/runtimes under UBSan surfaces bad casts.

## 8. Detection and monitoring
CFI violations end in an illegal-instruction trap (SIGILL/`ud2`) seen in crash telemetry, and UBSan prints `downcast of address ... which does not point to an object of type`. On endpoints, alert when a browser or runtime process spawns an unusual child (Sysmon Event ID 1 / Security 4688 with parent `chrome.exe`, `msedge.exe`, or a script host).

```
# Sysmon (concept): browser spawning unexpected child
<RuleGroup><ProcessCreate onmatch="include">
  <ParentImage condition="end with">chrome.exe</ParentImage>
  <Image condition="end with">cmd.exe</Image>
</ProcessCreate></RuleGroup>
```
Expected false positives: legitimate browser helper processes and updaters; baseline normal child processes.

## 9. Incident response playbook
1. **Triage:** Correlate the CFI SIGILL / UBSan downcast report (or anomalous browser child) with the process and version.
2. **Contain:** Isolate the endpoint; block the triggering content; disable the affected feature.
3. **Eradicate:** Patch the runtime/binary; fix the unsafe cast; rebuild with CFI.
4. **Recover:** Deploy; confirm `chrome://policy` and binary CFI flags.
5. **Lessons learned:** Add cast test cases; audit sibling casts/unions.

## 10. Implementation checklist
- [ ] Unsafe downcasts / `reinterpret_cast` / union puns removed
- [ ] Tagged unions gated by a single tag-checking accessor
- [ ] Clang CFI (`-fsanitize=cfi`) on shipped binaries
- [ ] UBSan vptr checks in test builds
- [ ] clang-tidy cast checks gating CI
- [ ] Browser/runtime auto-update + Site Isolation enforced
- [ ] JIT-disable / Lockdown Mode for high-risk users
- [ ] CFI/UBSan crashes and anomalous browser children alerted

## 11. References
- CWE-843 and C++ Core Guidelines (type safety profile)
- Clang Control Flow Integrity documentation
- LLVM UBSan vptr check
- Chromium Site Isolation and V8 JIT policy documentation
- Apple Lockdown Mode; Microsoft Edge Enhanced Security Mode
- NIST SP 800-53 SI-16
