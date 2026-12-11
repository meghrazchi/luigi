# Format string

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Stack buffer overflow](01-stack-buffer-overflow.md), [Out-of-bounds read](09-out-of-bounds-read.md), [GOT / PLT overwrite](../02-exploitation-techniques/05-got-plt-overwrite.md), [Defeating ASLR with info leaks](../02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md)
> **Standards:** CWE-134 (Use of Externally-Controlled Format String) · CAPEC-135 · OWASP format-string guidance

## 1. Summary
A format-string bug passes untrusted input as the format argument to a `printf`-family function. Read specifiers (`%x`, `%s`) leak stack memory and the write specifier (`%n`) writes to an attacker-chosen address, yielding both an information leak (defeating ASLR) and an arbitrary write (against a GOT entry or return address). The decisive control is trivial: never pass untrusted data as a format string — always use a fixed format like `printf("%s", input)` — enforced by `-Werror=format-security` and static analysis.

## 2. How the attack works
User input is passed directly as the format argument to a function like `printf`. Format specifiers in the input are then interpreted: specifiers that read arguments leak stack memory, and the write specifier (`%n`) writes a value to an address taken from the stack, giving the attacker an arbitrary read and write primitive.

Each specifier with no matching argument pulls the next value from where arguments are expected: `%x` walks and leaks memory word by word, `%s` dereferences a leaked address, and `%n` writes the number of bytes printed so far to an address taken from that argument slot. By padding the output with width fields, the attacker controls the exact number `%n` writes, turning it into a precise write used against a GOT entry or return address. The read side is equally valuable as an information leak to defeat ASLR.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Untrusted input used as format string"] --> B["Specifiers interpreted against stack"]
  B --> C["%x/%s leak memory -> defeat ASLR"]
  B --> D["%n writes to attacker-chosen address"]
  D --> E["GOT entry or return address overwritten"]
  E --> F["Code execution"]

  K1["Fixed format: printf(%s, input)"] -. blocks .-> A
  K2["-Werror=format-security"] -. blocks .-> A
  K3["FORTIFY_SOURCE: abort on %n in writable mem"] -. blocks .-> D
  K4["format attribute on log wrappers"] -. blocks .-> A
  DET["WAF/log alert on %x %p %n in fields"] -. detects .-> A
```

## 4. Threat model
- **Preconditions:** A `printf`-family call (including `syslog`, custom logging wrappers) whose format argument is attacker-influenced.
- **Assets at risk / impact:** Information disclosure (pointers, secrets), arbitrary write, code execution.
- **Affected environments:** C/C++ native code using variadic format functions; any logging path that interpolates user input.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Always use a fixed/literal format string | Prevent | P1 |
| Compiler | `-Wformat=2 -Werror=format-security -Werror=format-nonliteral` | Prevent | P1 |
| Code | `format` attribute on printf-style wrappers | Prevent | P1 |
| Runtime | FORTIFY_SOURCE aborts on `%n` in writable format | Detect | P2 |
| CI | CodeQL/semgrep non-constant-format query | Detect | P1 |
| Monitoring | Alert on format specifiers in input fields | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Grep for `printf`/`fprintf`/`sprintf`/`syslog`/`err`/custom log calls whose format argument is not a string literal. Catalog custom printf-style wrappers lacking the `format` attribute. Confirm build uses `-Werror=format-security`.

### Phase 2 — Implement
1. Build with `-Wformat=2 -Werror=format-security -Werror=format-nonliteral`; on MSVC use `/W4 /sdl` and treat format warnings as errors.
2. Put `__attribute__((format(printf, N, M)))` on every custom logging or printf-style wrapper so the compiler checks its call sites too.
3. `-D_FORTIFY_SOURCE=2` or higher makes glibc abort when `%n` appears in a format string held in writable memory. MSVC CRT disables `%n` by default (do not call `_set_printf_count_output(1)`).
4. Run CodeQL `cpp/tainted-format-string` / `cpp/non-constant-format`, or an equivalent semgrep rule, in CI.

```c
__attribute__((format(printf, 2, 3)))
void log_msg(int level, const char *fmt, ...);

log_msg(LOG_INFO, "%s", user_input);   /* never: log_msg(LOG_INFO, user_input) */
syslog(LOG_WARNING, "%s", user_input);
```

### Phase 3 — Roll out
Enable the format warnings in warn-only mode, fix the findings, then flip to `-Werror`. Add the `format` attribute to wrappers so their call sites are checked fleet-wide. Rollback is relaxing `-Werror` to a warning while remediating; FORTIFY has negligible compatibility risk.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Fix non-literal format call sites | App developers | M |
| Annotate log wrappers with `format` | App developers | S |
| `-Werror=format-security` + FORTIFY in build | Build eng | S |
| CodeQL/semgrep gate | DevSecOps | S |

## 7. Verification and testing
Grep `compile_commands.json` or build logs for `-Werror=format-security`, and confirm the CodeQL/semgrep job reports zero non-constant-format findings. `checksec` should show the binary as Fortified. Add a unit test that logs a string containing `%n%x%p` and asserts it is printed literally, not interpreted.

## 8. Detection and monitoring
glibc's `*** %n in writable segments detected ***` abort appears in crash logs. In application, WAF, or reverse-proxy logs, alert when request fields that should never contain them carry repeated format specifiers (many `%x`, `%p`, or any `%n`).

```
# WAF/SIEM rule concept: format specifiers in user fields
index=web uri_query="*%n*" OR uri_query="*%x%x%x*"
| stats count by src_ip, uri | where count > 1
```
Expected false positives: legitimate inputs containing a stray `%` (e.g., URL encoding); tune to the `%n` / repeated-`%x` pattern.

## 9. Incident response playbook
1. **Triage:** Confirm the FORTIFY abort or anomalous format specifiers in logs; identify the vulnerable sink.
2. **Contain:** Block the offending input at the WAF; isolate the service if an abort occurred.
3. **Eradicate:** Fix the call to use a literal format; rebuild with FORTIFY and `-Werror=format-security`.
4. **Recover:** Deploy; verify with `checksec` and the literal-format unit test.
5. **Lessons learned:** Add a CodeQL/semgrep rule if absent; audit all logging sinks for the same pattern.

## 10. Implementation checklist
- [ ] No `printf`-family call uses a non-literal, untrusted format
- [ ] `-Wformat=2 -Werror=format-security -Werror=format-nonliteral` in builds
- [ ] `format` attribute on all printf-style wrappers
- [ ] `-D_FORTIFY_SOURCE=2`+ enabled; MSVC `%n` left disabled
- [ ] CodeQL/semgrep non-constant-format gate (zero findings)
- [ ] `checksec` reports Fortified
- [ ] WAF/log rule alerting on `%n`/repeated `%x` in input
- [ ] IR runbook references the `%n in writable segments` abort

## 11. References
- OWASP: Format String attack reference
- CWE-134 and CERT C FIO30/FIO47 rules
- CodeQL `cpp/tainted-format-string` query documentation
- glibc FORTIFY_SOURCE `%n` protection
- GCC `format` function attribute documentation
- NIST SP 800-53 SI-10 (Information Input Validation)
