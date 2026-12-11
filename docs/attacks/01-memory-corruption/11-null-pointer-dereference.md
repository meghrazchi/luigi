# Null pointer dereference

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Use-after-free (UAF)](../01-memory-corruption/03-use-after-free-uaf.md), [Uninitialized memory use](../01-memory-corruption/10-uninitialized-memory-use.md), [Kernel buffer overflows and use-after-free](../05-os-kernel/01-kernel-buffer-overflows-and-use-after-free.md), [Driver vulnerabilities](../05-os-kernel/04-driver-vulnerabilities.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-476 / MITRE ATT&CK T1068, T1499

## 1. Summary

A null pointer dereference happens when code reads, writes or calls through a pointer that is null, usually because an allocation, lookup or parse failed and the error path was not handled. In user space the usual result is a crash, so the main impact is denial of service; in kernel code on systems that let a process map page zero, it has historically been turned into privilege escalation. The control that matters most is making null states impossible or explicitly handled in code (checked returns, non-null types, static analysis gates), backed by the OS rule that unprivileged processes cannot map low virtual addresses.

## 2. How the attack works

A pointer is expected to reference a valid object, but on some path it holds null (address 0, or a small offset from it). When the program dereferences it, the CPU faults because the low page is unmapped, and the process or kernel crashes.

In depth:
- **Unchecked failure returns.** `malloc`, `fopen`, map lookups, `dynamic_cast`, and parser functions return null on failure. Code that assumes success crashes when an attacker forces the failure path, for example with malformed input, a missing field, or memory pressure.
- **Struct-member offsets.** Accessing `p->field` with `p == NULL` touches address `0 + offset`. Large structures put that access well above zero, which matters for how low the protected region must be.
- **Kernel exploitation (historical).** If a local process could map memory at address 0, a kernel null dereference would read attacker-controlled data or jump to attacker-controlled code there. Linux added `vm.mmap_min_addr`, and Windows 8 and later block user-mode allocation of the null page, which turned most of these bugs back into crashes. SMEP/SMAP and PAN further stop the kernel from executing or reading user pages.
- **Compiler interaction.** Because dereferencing null is undefined behaviour in C/C++, an optimizer may delete a null check that appears after a dereference. The Linux kernel builds with `-fno-delete-null-pointer-checks` for this reason.
- **Managed languages.** Java, C# and Go turn null dereferences into exceptions or panics. These are not memory corruption, but an uncaught one can still take down a service or leak a stack trace.

Why it matters: a single crafted request that crashes a network daemon, a parser in a security product, or a kernel driver is an easy and repeatable denial of service, and kernel-level instances remain a privilege-escalation concern on legacy or misconfigured systems.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends malformed or edge-case input"] --> B["Lookup, alloc or parse returns null"]
    B --> C["Code dereferences pointer without check"]
    C --> D["Fault at low address"]
    D --> E["Process or kernel crash - DoS"]
    D --> F["Legacy: attacker-mapped page zero used by kernel"]
    F --> G["Privilege escalation"]
    T["Non-null types and checked returns"] -.blocks.-> C
    S["Static analysis and UBSan in CI"] -.blocks.-> C
    M["mmap_min_addr and null page block"] -.blocks.-> F
    P["SMEP SMAP PAN"] -.blocks.-> G
    R["Supervisor restart and rate limits"] -.blocks.-> E
    E --> D1["Crash dumps and segfault logs"]
    D --> D2["Kernel oops alerts"]
```

## 4. Threat model

- **Preconditions:** a code path where a pointer can be null and is dereferenced without a check; an attacker able to steer execution onto that path (input, timing, resource pressure). For kernel escalation: the ability to map low memory, which modern defaults prevent.
- **Assets at risk / impact:** availability of services, parsers and hosts (kernel panic if `panic_on_oops` is set); in legacy kernel cases, full host compromise.
- **Affected environments:** C/C++ services and libraries, kernel drivers and modules, embedded firmware without an MMU guard page, managed runtimes (uncaught `NullPointerException`, `NullReferenceException`, Go nil panics).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Check every fallible return; use non-null types (references, `Option`, nullable annotations) | Prevent | P1 |
| Code | `nonnull` / `returns_nonnull` attributes and nullable reference types | Prevent | P2 |
| Build | `-Wnull-dereference`, static analyzer null checkers as CI gates | Prevent | P1 |
| Test | Fuzzing with ASan/UBSan on parsers and protocol handlers | Detect | P1 |
| OS | `vm.mmap_min_addr` at 65536; Windows null-page allocation blocked | Prevent | P1 |
| CPU/OS | SMEP, SMAP (x86) or PXN/PAN (Arm) enabled | Prevent | P2 |
| Runtime | Service supervisor restart policy, request rate limiting | Respond | P2 |
| Monitoring | Crash and kernel oops collection and alerting | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run static analysis across C/C++ code: Clang Static Analyzer (`core.NullDereference`), GCC `-fanalyzer` (`-Wanalyzer-null-dereference`), CodeQL C/C++ security queries.
- Grep for unchecked fallible calls: `malloc(`, `calloc(`, `realloc(`, `fopen(`, `strdup(`, `getenv(` whose results are used without a test.
- In C#, check whether `<Nullable>enable</Nullable>` is set; in Java/Kotlin, check for null-safety annotations and analyzers (NullAway, Error Prone).
- Pull crash telemetry (core dumps, Windows Error Reporting, `dmesg` segfault lines) to find services already crashing on null.
- Audit kernel settings: `sysctl vm.mmap_min_addr`, `kernel.panic_on_oops`, and CPU flags `smep` and `smap` in `/proc/cpuinfo`.

### Phase 2 — Implement

1. **Handle every failure path explicitly** and fail closed.

```c
struct config *cfg = config_load(path);
if (cfg == NULL) {
    log_error("config_load failed: %s", path);
    return -EINVAL;            /* fail closed, never continue */
}
const char *name = cfg->name ? cfg->name : "default";
```

2. **Annotate contracts** so the compiler warns on misuse.

```c
__attribute__((nonnull(1), returns_nonnull))
const char *safe_label(const struct item *it);

/* Build flags */
/* -Wall -Wextra -Wnull-dereference -fanalyzer -Werror=nonnull */
```

3. **Use non-null types in managed and modern languages.**

```csharp
// .csproj: <Nullable>enable</Nullable>
//          <WarningsAsErrors>nullable</WarningsAsErrors>
public string DisplayName(User? user) =>
    user?.Name ?? throw new ArgumentNullException(nameof(user));
```

```rust
fn lookup(map: &HashMap<u32, User>, id: u32) -> Result<&User, AppError> {
    map.get(&id).ok_or(AppError::NotFound(id)) // no null to dereference
}
```

4. **Fuzz with sanitizers.** Build parsers with `-fsanitize=address,undefined` (UBSan includes `-fsanitize=null`) and run libFuzzer or AFL++ harnesses in CI.
5. **Keep the kernel null-page guard.** Set `vm.mmap_min_addr` to at least 65536 and do not lower it for legacy software.

```ini
# /etc/sysctl.d/60-null-page.conf
vm.mmap_min_addr = 65536
```

6. **Keep the optimizer from removing checks** in kernel or firmware code where address 0 may be mapped: build with `-fno-delete-null-pointer-checks`.
7. **Contain crashes.** Configure service supervisors (systemd `Restart=on-failure` with `StartLimitBurst`) and front-end rate limiting so a repeatable crash does not become a full outage.

### Phase 3 — Roll out

- **Pilot:** enable the warnings and analyzer on one high-exposure component (network parser, file importer) in warn mode and fix findings.
- **Broad:** turn on nullable reference types per project; add fuzzing harnesses for all input parsers.
- **Enforce:** make null warnings errors for new code; keep a baseline file for legacy findings with a burn-down target.
- **Compatibility risks:** some legacy emulators (for example older DOS/16-bit emulation) require a low `mmap_min_addr`; isolate them instead of lowering the global setting. Nullable annotations can create large warning volumes; roll out per project. **Rollback:** warning-to-error flags are a one-line build change.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Fix unchecked returns and add annotations | Application developers | M |
| Analyzer and warning gates in CI | AppSec / DevOps | S |
| Fuzzing harnesses with sanitizers | Security engineering | M |
| Kernel sysctl baseline | Platform / Linux admins | S |
| Crash telemetry and alerting | SRE / SOC | S |

## 7. Verification and testing

- **Static analysis:** CI shows zero new null-dereference findings; a test branch with an unchecked `malloc` result fails the build.
- **Kernel guard:** confirm the setting and CPU protections.

```bash
sysctl vm.mmap_min_addr            # expect 65536 or higher
grep -o -w -E 'smep|smap' /proc/cpuinfo | sort -u
dmesg | grep -i -E 'smep|smap'     # enabled at boot
```

- **Unit tests:** force each fallible dependency to return null or an error (mocks, fault injection) and assert graceful failure instead of a crash.
- **Fuzzing:** sanitizer-instrumented fuzz runs complete their time budget with no `SEGV on unknown address 0x000000000000` reports.

## 8. Detection and monitoring

**Log sources:** kernel log (`dmesg`, journald), core dump handler (`systemd-coredump`), Windows Error Reporting and Application event log Event ID 1000 (application error), crash reporters, application exception logs.

**Key signals:** repeated segfaults at low addresses from one service, kernel oops lines mentioning a NULL pointer dereference, crash loops correlated with specific client IPs or inputs.

```spl
index=linux sourcetype=syslog ("segfault at 0 " OR "NULL pointer dereference")
| rex "(?<proc>\S+)\[\d+\]: segfault"
| stats count values(host) AS hosts BY proc
| where count > 5
```

**Expected false positives:** ordinary bugs triggered by legitimate edge cases, crashes during deployments, and authorized fuzzing hosts.

## 9. Incident response playbook

1. **Triage:** collect the core dump or crash report and identify the faulting function and input; determine whether it is user space (DoS) or kernel (possible escalation).
2. **Contain:** rate-limit or block the triggering source, disable the affected feature, or route traffic to unaffected versions.
3. **Scope:** for kernel cases, check for unexpected privileged processes, new accounts or modules loaded after the oops; confirm `mmap_min_addr` was not lowered.
4. **Eradicate:** fix the missing check, add a regression test with the triggering input, and search for the same pattern elsewhere.
5. **Recover:** redeploy, restore service, and monitor crash rate back to baseline.
6. **Lessons learned:** add the input to the fuzz corpus and tighten analyzer rules.

## 10. Implementation checklist

- [ ] Fallible calls audited; every result checked before use
- [ ] `nonnull` / `returns_nonnull` annotations on core APIs
- [ ] `-Wnull-dereference` and `-fanalyzer` or Clang analyzer in CI
- [ ] C# nullable reference types enabled, warnings as errors for new code
- [ ] Parser fuzzing with ASan and UBSan in CI
- [ ] `vm.mmap_min_addr` set to 65536 or higher on all Linux hosts
- [ ] SMEP/SMAP or PAN confirmed enabled
- [ ] Service restart limits and rate limiting configured
- [ ] Crash and kernel oops alerting in place
- [ ] Crash-triage runbook distinguishes DoS from kernel escalation

## 11. References

- MITRE CWE-476: NULL Pointer Dereference
- SEI CERT C Coding Standard — EXP34-C Do not dereference null pointers
- Linux kernel documentation — `vm.mmap_min_addr` (Documentation/admin-guide/sysctl/vm.rst)
- Clang Static Analyzer checker reference and GCC `-fanalyzer` documentation
- Microsoft documentation — Nullable reference types (C#)
- LLVM UndefinedBehaviorSanitizer documentation
