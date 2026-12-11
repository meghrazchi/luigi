# Integer overflow / underflow

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Heap overflow](02-heap-overflow.md), [Off-by-one / null-byte overflow](07-off-by-one-null-byte-overflow.md), [Out-of-bounds read](09-out-of-bounds-read.md)
> **Standards:** CWE-190 (Integer Overflow or Wraparound) · CWE-191 (Integer Underflow) · CWE-680 (Integer Overflow to Buffer Overflow) · CAPEC-92

## 1. Summary
An integer overflow occurs when an arithmetic result exceeds its type's range and wraps around. A size or length that wraps to a small — or negative-turned-huge — value produces an undersized allocation followed by a large copy (a heap overflow) or bypasses a length check entirely. The key control is checked/saturating arithmetic for every size computation, with UBSan in testing and `calloc`/`reallocarray`-style allocators that reject overflowing products.

## 2. How the attack works
An arithmetic result exceeds the range of its integer type and wraps around. A size or length computation that wraps to a small (or negative-turned-huge) value leads to an undersized allocation followed by a large copy — producing a heap overflow — or bypasses a length check entirely.

A common pattern is a size computed as `a + b` or `count * size` that wraps to a small value, so the following allocation is tiny while the copy still uses the intended large length. Signed overflow is undefined behavior in C and may be optimized away unexpectedly, and narrowing a `size_t` into an `int` silently drops the high bits. A related trap is sign confusion, where a negative length is reinterpreted as a huge unsigned size that sails past a signed bounds check.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Attacker supplies large count or length"] --> B["Size math wraps to small value"]
  B --> C["Undersized allocation"]
  C --> D["Full-length copy overflows buffer"]
  D --> E["Heap corruption -> code execution"]
  A --> F["Negative length as huge unsigned"]
  F --> G["Signed bounds check bypassed"]

  K1["Checked arithmetic (ckd_mul, builtins)"] -. blocks .-> B
  K2["calloc/reallocarray reject overflow"] -. blocks .-> C
  K3["-Wconversion fixes narrowing"] -. blocks .-> B
  K4["Range validation before use"] -. blocks .-> G
  DET["UBSan 'signed integer overflow' report"] -. detects .-> B
```

## 4. Threat model
- **Preconditions:** A size/length/index computed from attacker input with unchecked arithmetic or implicit narrowing/sign conversion, feeding an allocation, copy, or bounds check.
- **Assets at risk / impact:** Heap overflow, out-of-bounds access, logic bypass, code execution.
- **Affected environments:** C/C++ and other native code; kernel subsystems handling attacker-supplied counts.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Checked/saturating arithmetic for size math | Prevent | P1 |
| Code | `calloc`/`reallocarray` for array allocation | Prevent | P1 |
| Code | Range-validate before allocation/indexing | Prevent | P1 |
| Compiler | `-Wconversion -Wsign-conversion -Wshorten-64-to-32` | Prevent | P2 |
| CI/Prod | UBSan (`-fsanitize=integer`), trap mode in prod | Detect | P1 |
| Kernel | `size_mul`/`array_size`/`struct_size` helpers | Prevent | P1 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for `malloc(` arguments containing a raw `*` or `+`, and for casts narrowing `size_t` to `int`. Audit parsers that read counts/lengths from input. Confirm UBSan CI exists.

### Phase 2 — Implement
1. Use checked arithmetic for every size computation: C23 `<stdckdint.h>` (`ckd_add`, `ckd_mul`), GCC/Clang `__builtin_*_overflow`, Microsoft `SafeInt`, Rust `checked_mul`/`checked_add`. In the Linux kernel, use `size_mul()`, `array_size()`, and `struct_size()` from `<linux/overflow.h>`.
2. Allocate arrays with `calloc` or `reallocarray`, which reject overflowing products, not `malloc(n * size)`.
3. Turn on `-Wconversion -Wsign-conversion -Wshorten-64-to-32` (Clang) and fix the narrowing they report in size/length paths.
4. Testing: `-fsanitize=integer` (Clang; includes unsigned overflow) or `-fsanitize=signed-integer-overflow,shift`. In production, `-fsanitize=signed-integer-overflow -fsanitize-trap=signed-integer-overflow` traps on overflow instead of continuing.

```c
#include <stdckdint.h>
size_t total;
if (ckd_mul(&total, n_items, item_size) || ckd_add(&total, total, HDR_LEN))
    return ERR_TOO_LARGE;
void *p = malloc(total);
```

### Phase 3 — Roll out
Enable `-Wconversion` warn-only, fix size/length narrowings, then gate. Introduce checked arithmetic in high-risk parsers first. Consider trap-on-overflow in production for security-critical services after measuring the abort behavior in staging. Rollback: drop trap mode (keep detection) while fixing a newly surfaced overflow.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Convert size math to checked helpers | App developers | M |
| Fix `-Wconversion` narrowings | App developers | M |
| UBSan CI target | DevSecOps | S |
| Trap-on-overflow for critical services | Platform eng | S |

## 7. Verification and testing
Confirm a UBSan CI job runs the test suite and fuzzers, and that the build is clean under `-Wconversion`. Reviewers or a semgrep rule should flag `malloc(` arguments that contain a raw `*`. Add unit tests at `SIZE_MAX`, `INT_MAX`, and negative-length boundaries. Authorized fuzzing under UBSan surfaces wraparound before release.

## 8. Detection and monitoring
UBSan reports such as `runtime error: signed integer overflow` (or SIGILL from trap mode) in test and production crash logs. Downstream, the heap-corruption aborts listed under [Heap overflow](02-heap-overflow.md) are the usual signal that an overflow fed a bad allocation.

```
# SIEM: UBSan trap or overflow report from production
index=app ("signed integer overflow" OR "SIGILL")
| stats count by host, service | where count > 1
```
Expected false positives: intentional wraparound in non-size arithmetic — isolate such code with `__attribute__((no_sanitize("integer")))` rather than disabling globally.

## 9. Incident response playbook
1. **Triage:** Correlate the UBSan/SIGILL report (or downstream heap abort) with the input and sink.
2. **Contain:** Rate-limit or block the oversized input; isolate the service if corruption occurred.
3. **Eradicate:** Add checked arithmetic and range validation; rebuild.
4. **Recover:** Deploy and verify under UBSan.
5. **Lessons learned:** Add boundary-value tests; audit sibling size computations.

## 10. Implementation checklist
- [ ] All input-derived size math uses checked arithmetic
- [ ] Arrays allocated with `calloc`/`reallocarray`
- [ ] Kernel code uses `size_mul`/`array_size`/`struct_size`
- [ ] `-Wconversion -Wsign-conversion` clean in size paths
- [ ] UBSan CI target running tests + fuzzers
- [ ] Trap-on-overflow considered for critical services
- [ ] semgrep flags `malloc(` with raw `*`
- [ ] Boundary-value unit tests added
- [ ] UBSan reports forwarded to SIEM

## 11. References
- CWE-190 / CERT C INT30–INT32 rules
- C23 `<stdckdint.h>` checked integer operations
- Linux `<linux/overflow.h>` helpers (`array_size`, `struct_size`)
- LLVM UndefinedBehaviorSanitizer documentation
- Microsoft SafeInt library
- NIST SP 800-53 SI-10
