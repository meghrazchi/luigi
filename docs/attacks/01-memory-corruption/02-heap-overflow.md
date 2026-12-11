# Heap overflow

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Stack buffer overflow](01-stack-buffer-overflow.md), [Integer overflow / underflow](06-integer-overflow-underflow.md), [Use-after-free (UAF)](03-use-after-free-uaf.md), [Heap grooming / feng shui](../02-exploitation-techniques/06-heap-grooming-feng-shui.md)
> **Standards:** CWE-122 (Heap-based Buffer Overflow) · CWE-787 (Out-of-bounds Write) · CAPEC-100 · MITRE ATT&CK T1203

## 1. Summary
A heap overflow writes past the end of a heap-allocated buffer, corrupting adjacent application objects or the allocator's own bookkeeping (chunk headers, free-list pointers). By shaping what sits next to the buffer, an attacker turns the overflow into a controlled write — classically a hijacked C++ vtable pointer or a poisoned allocator free list. The controls that matter most are overflow-checked size arithmetic plus a hardened allocator, backed by continuous ASan fuzzing.

## 2. How the attack works
The attacker overflows a buffer allocated on the heap, corrupting either adjacent application objects or the allocator's internal bookkeeping (chunk headers, free-list pointers). By shaping what sits next to the buffer, the attacker can turn the overflow into a controlled write elsewhere in memory.

The heap has no return address nearby, so exploitation targets either application objects — classically overwriting a C++ object's vtable pointer so a later virtual call jumps to attacker-chosen code — or the allocator's own metadata. Historic "unlink" attacks corrupted the forward/back pointers of a free chunk to gain a write; modern allocators (glibc's tcache, Windows' Low-Fragmentation Heap) have their own structures targeted by techniques such as tcache poisoning. Because success depends on what sits adjacent to the buffer, heap overflows are almost always paired with heap grooming.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Attacker-controlled size or length"] --> B["Undersized allocation"]
  A2["Oversized copy into heap buffer"] --> C["Adjacent object or allocator metadata corrupted"]
  B --> C
  C --> D["Controlled write: vtable or free-list pointer"]
  D --> E["Code execution or arbitrary write"]

  K1["Overflow-checked size math"] -. blocks .-> B
  K2["Hardened allocator: guard pages, safe-linking"] -. blocks .-> C
  K3["Type isolation of sensitive objects"] -. blocks .-> C
  K4["Allocator integrity checks"] -. blocks .-> D
  K5["CFI on virtual calls"] -. blocks .-> E
  DET["Allocator abort -> crash pipeline -> SIEM"] -. detects .-> C
```

## 4. Threat model
- **Preconditions:** A heap buffer whose length is attacker-influenced or miscomputed; an adjacent, exploitable object or allocator structure; a reachable use of the corrupted data (a virtual call, a later allocation).
- **Assets at risk / impact:** Arbitrary write primitive, code execution, data corruption, and privilege escalation.
- **Affected environments:** C/C++ native code, language runtimes, browsers, and kernels on all platforms.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Overflow-checked size arithmetic; cap input lengths | Prevent | P1 |
| Runtime | Hardened allocator (Scudo, hardened_malloc, mimalloc secure) | Prevent | P1 |
| Compiler | libstdc++/libc++ hardening assertions | Detect | P1 |
| OS | Windows Segment Heap + Validate heap integrity | Prevent/Detect | P2 |
| Code | Isolate sensitive objects from attacker buffers | Prevent | P2 |
| CI | ASan + libFuzzer/AFL++ on every parser | Detect | P1 |
| Monitoring | Alert on allocator integrity aborts | Detect/Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Inventory heap-filling parsers and copy paths. Audit which allocator each high-risk process uses (`ldd`, `/proc/<pid>/maps`). Grep for `malloc(` calls whose argument contains raw `*` (unchecked multiplication). Confirm whether ASan/fuzz CI exists for each parser.

### Phase 2 — Implement
1. Do size arithmetic with overflow-checked helpers (`__builtin_mul_overflow`, `reallocarray`, `calloc`) and cap input-derived lengths before allocating or copying.
2. Use a hardened allocator for high-risk processes: Scudo (LLVM; Android's default), GrapheneOS `hardened_malloc`, or mimalloc built in secure mode (`MI_SECURE=ON`). Keep glibc at 2.32+ so safe-linking of tcache/fastbin pointers is on.
3. C++: enable library bounds checks — `-D_GLIBCXX_ASSERTIONS` (libstdc++) or `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` (libc++) — and use `std::vector`/`std::span` in place of raw arrays.
4. Windows: opt into the Segment Heap with `<heapType>SegmentHeap</heapType>` in the app manifest, and enforce the Exploit Protection "Validate heap integrity" setting (terminate on heap corruption) through Intune/GPO.
5. Keep an ASan + libFuzzer/AFL++ CI target (`-fsanitize=address,fuzzer -fno-omit-frame-pointer`) for every parser that fills heap buffers.

```c
size_t bytes;
if (__builtin_mul_overflow(count, sizeof(struct rec), &bytes) || bytes > MAX_RECS_BYTES)
    return -EINVAL;
struct rec *r = malloc(bytes);   /* or: reallocarray(NULL, count, sizeof *r) */
```

### Phase 3 — Roll out
Pilot the hardened allocator on one memory-intensive service and watch latency/footprint; hardened allocators add modest overhead. Broaden via a shared runtime base image, then enforce the ASan/fuzz gate in CI. Rollback is switching `LD_PRELOAD`/manifest back to the system allocator while keeping size-math fixes, which carry no compatibility risk.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Convert size math to checked helpers | App developers | M |
| Deploy hardened allocator | Platform eng | M |
| ASan/fuzz CI targets | DevSecOps | M |
| Windows heap-integrity policy | Endpoint/IT | S |

## 7. Verification and testing
Confirm the allocator in use (`ldd`/`LD_PRELOAD` config, or `/proc/<pid>/maps` showing the allocator library); check `Get-ProcessMitigation -Name app.exe` on Windows for heap integrity; ensure the ASan/fuzz CI job runs and blocks merges. Add unit tests that feed lengths at and one past each buffer boundary. Authorized, in-scope fuzzing of each parser under ASan proves no out-of-bounds write survives.

## 8. Detection and monitoring
glibc integrity-check aborts such as `malloc(): corrupted top size`, `free(): invalid next size`, or `corrupted size vs. prev_size` appear in journald/coredump logs; on Windows, Event ID 1000 with exception `0xc0000374` (STATUS_HEAP_CORRUPTION). Send crash reports from production (WER, Crashpad, systemd-coredump) to the SIEM and alert on clusters of crashes.

```
# Sigma (concept): heap-corruption aborts clustering on one service
title: Heap corruption abort cluster
logsource: { product: linux, service: journald }
detection:
  sel: { MESSAGE|contains: ["corrupted top size","invalid next size","corrupted size vs. prev_size"] }
  timeframe: 10m
  condition: sel | count() by process > 3
```
Expected false positives: unrelated memory bugs or faulty hardware; triage by input source.

## 9. Incident response playbook
1. **Triage:** Identify the aborting binary/version and the allocator message (0xc0000374 or glibc text).
2. **Contain:** Isolate or rate-limit the exposed service; capture the triggering input.
3. **Eradicate:** Reproduce under ASan, fix the size/copy bug, rebuild with hardened allocator and assertions.
4. **Recover:** Deploy the fix, restore service, re-verify allocator and mitigations.
5. **Lessons learned:** Add input to fuzz corpus; review sibling allocations for the same arithmetic pattern.

## 10. Implementation checklist
- [ ] All input-derived size math uses checked helpers
- [ ] Arrays allocated with `calloc`/`reallocarray`
- [ ] Hardened allocator deployed for high-risk processes
- [ ] glibc ≥ 2.32 (safe-linking) on deployment images
- [ ] libstdc++/libc++ hardening assertions enabled
- [ ] Windows Segment Heap + Validate heap integrity enforced
- [ ] ASan + fuzz CI target per parser, gating merges
- [ ] Allocator aborts forwarded to SIEM with clustering alert
- [ ] IR runbook references 0xc0000374 and glibc abort strings

## 11. References
- OWASP Cheat Sheet: C-Based Toolchain Hardening
- LLVM Scudo Hardened Allocator documentation
- GrapheneOS hardened_malloc design notes
- Microsoft: Segment Heap and Exploit Protection (heap integrity)
- CERT C Coding Standard (MEM, INT rules)
- NIST SP 800-53 SI-16
