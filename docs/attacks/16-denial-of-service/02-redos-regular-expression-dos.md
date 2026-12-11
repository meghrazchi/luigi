# ReDoS (regular-expression DoS)

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [Slowloris (slow DoS)](../16-denial-of-service/01-slowloris-slow-dos.md), [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)
> **Standards:** CWE-1333 / CWE-400 / CAPEC-492 / MITRE ATT&CK T1499.003

## 1. Summary

ReDoS (regular-expression denial of service) uses an input that triggers catastrophic backtracking in a vulnerable regex, pinning a CPU core for seconds to hours on a single request. In single-threaded runtimes such as Node.js, one request can freeze the whole process. The most important control is to run untrusted input through linear-time regex engines (RE2, Go, Rust, .NET `NonBacktracking`), backed by input-length caps, match timeouts, and CI linting.

## 2. How the attack works

A crafted input causes catastrophic backtracking in a vulnerable regex, pinning CPU. Patterns with nested quantifiers on overlapping alternations blow up exponentially (or polynomially) on certain inputs because a backtracking engine tries every way of splitting the input across the ambiguous sub-patterns before failing.

The pattern is often reachable via user input validated by a bad regex — email, URL, or header validators, routing rules, log parsers, WAF rules — and frequently lives inside third-party dependencies rather than first-party code. One request can freeze a worker; a handful can take down a service.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker finds input reaching a regex"] --> A2["Supplies long input that matches ambiguously then fails"]
    A2 --> A3["Backtracking engine explores exponential paths"]
    A3 --> A4["Worker CPU pinned"]
    A4 --> A5["Service unavailable"]
    C1["Input length caps before matching"] -.blocks.-> A2
    C2["Linear-time engine: RE2, Go, Rust, .NET NonBacktracking"] -.blocks.-> A3
    C3["Match timeout or bounded executor"] -.blocks.-> A4
    C4["CI ReDoS linting and dependency updates"] -.blocks.-> A1
    D1["Detect: regex timeout exceptions and CPU-bound slow traces"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** A backtracking regex with ambiguous nested quantifiers; untrusted input reaching it without length limits or timeouts.
- **Assets at risk / impact:** Availability of the affected service and co-located workloads; autoscaling cost; in shared WAF/proxy regex engines, availability of everything behind them.
- **Affected environments:** JavaScript/Node.js, Python `re`, Java `java.util.regex`, PCRE, Ruby (pre-3.2 without regex timeout), .NET default engine; validators in web frameworks and libraries.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Linear-time engine for untrusted input | Prevent | P1 |
| Code | Cap input length before matching | Prevent | P1 |
| Code | Match timeout (.NET `matchTimeout`) or bounded executor | Prevent | P1 |
| CI | CodeQL `js/redos`, `py/redos`, `java/redos`; `eslint-plugin-regexp`; Semgrep | Prevent | P1 |
| Code | Avoid nested quantifiers on overlapping alternatives; prefer parsers | Prevent | P2 |
| Supply chain | Dependency scanning and patching for ReDoS advisories | Prevent | P2 |
| Runtime | Request timeouts and worker isolation | Prevent | P2 |
| Monitoring | Regex timeout exceptions, CPU-bound trace alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Run CodeQL or Semgrep ReDoS queries across all repositories to find vulnerable patterns.
- Review dependency advisories (npm audit, `pip-audit`, Dependabot, OSV) for ReDoS CVEs.
- List every regex applied to untrusted input (validators, routers, parsers, WAF custom rules).

### Phase 2 — Implement

1. **Linear-time engines.** Use RE2 (C++, `re2`/`google-re2` bindings for Python, `re2` for Node), Go `regexp`, Rust `regex`, or .NET `RegexOptions.NonBacktracking` (.NET 7+).

```csharp
var rx = new Regex(@"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$",
                   RegexOptions.IgnoreCase | RegexOptions.NonBacktracking,
                   TimeSpan.FromMilliseconds(100));
if (input.Length > 254) return false;
```

```javascript
const RE2 = require('re2');
const EMAIL = new RE2('^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$', 'i');
function isEmail(s) {
  if (typeof s !== 'string' || s.length > 254) return false;
  return EMAIL.test(s);
}
```

2. **Timeouts and length caps.** Where backtracking engines remain, set timeouts (.NET `matchTimeout`, Java: run matching under a bounded executor) and cap input length before matching.

```java
ExecutorService pool = Executors.newFixedThreadPool(4);
boolean safeMatch(Pattern p, String s) throws Exception {
    if (s.length() > 1024) return false;
    Future<Boolean> f = pool.submit(() -> p.matcher(s).matches());
    try { return f.get(100, TimeUnit.MILLISECONDS); }
    catch (TimeoutException e) { f.cancel(true); return false; }
}
// Note: Java regex does not check interrupts; wrap input in a CharSequence
// whose charAt() checks Thread.interrupted() so cancellation stops the match.
```

3. **Lint in CI.** CodeQL `js/redos` / `py/redos` / `java/redos`, `eslint-plugin-regexp`, `safe-regex`, Semgrep ReDoS rules.

```yaml
# .github/workflows/codeql.yml (excerpt)
- uses: github/codeql-action/init@v3
  with:
    languages: javascript, python, java
    queries: security-extended
- uses: github/codeql-action/analyze@v3
```

4. **Pattern hygiene.** Avoid nested quantifiers on overlapping alternatives (e.g. `(a+)+`, `(a|a)*`); use possessive quantifiers or atomic groups where supported; prefer simple parsers (URL, email, date libraries) for complex formats.
5. **Runtime guardrails.** Enforce request timeouts; in Node.js, run heavy validation in worker threads so the event loop stays responsive; Python 3.11+ users of `re` can rely on length caps plus process-level timeouts.

### Phase 3 — Roll out

- **Pilot:** Enable CI linting in warn mode; fix high-confidence findings in internet-facing services first.
- **Broad:** Swap validators to linear engines via shared validation library.
- **Enforce:** CI blocks new ReDoS findings; dependency SLA for ReDoS advisories.
- **Compatibility risks:** RE2 and `NonBacktracking` do not support backreferences or lookaround — rewrite those patterns or keep them behind timeouts; subtle semantic differences in Unicode/case handling (add unit tests).
- **Rollback:** Revert to previous validator behind a feature flag while keeping length caps.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CI ReDoS linting | AppSec / DevOps | S |
| Validator migration to linear engines | Application engineering | M |
| Timeouts and length caps | Application engineering | S |
| Dependency patching | Service owners | S |
| Monitoring | SRE | S |

## 7. Verification and testing

- CodeQL/Semgrep ReDoS queries pass in CI.
- Unit tests assert regex-backed validators return within a time budget on long inputs (a long run of allowed characters ending in a disallowed one).

```python
import time
def test_validator_time_budget():
    s = "a" * 50_000 + "!"
    start = time.perf_counter()
    assert is_valid_username(s) is False
    assert time.perf_counter() - start < 0.05
```

- Confirm length caps return 400 for oversized fields at the API layer.

## 8. Detection and monitoring

**Log sources:** application logs, APM traces/profilers, container CPU metrics, WAF performance metrics.

**Key signals:** `RegexMatchTimeoutException` (or equivalent) in application logs; APM traces where single requests show long CPU-bound latency in regex functions; Node.js event-loop lag spikes; pods at CPU limit with low request throughput.

```kusto
AppExceptions
| where TimeGenerated > ago(1h)
| where ExceptionType == "System.Text.RegularExpressions.RegexMatchTimeoutException"
| summarize Count = count(), Ops = make_set(OperationName) by bin(TimeGenerated, 5m), ClientIP
| where Count > 5
```

**Expected false positives:** legitimately large inputs to validators that are too strict on timeout; GC pauses misattributed to regex frames.

## 9. Incident response playbook

1. **Triage:** Use APM/profiler to identify the regex and endpoint consuming CPU; capture a sanitized sample of offending input length/shape.
2. **Contain:** Apply an input-length cap or WAF size rule on the endpoint; rate-limit or block the source; scale out temporarily.
3. **Eradicate:** Replace the pattern with a linear-time engine or rewrite it; patch the vulnerable dependency.
4. **Recover:** Remove emergency blocks after the fix is deployed; confirm CPU and latency baselines.
5. **Lessons learned:** Add a regression time-budget test; extend CI linting to the repo/dependency that missed it.

## 10. Implementation checklist

- [ ] Inventory of regexes applied to untrusted input
- [ ] Linear-time engine used for untrusted input
- [ ] Input length caps before every regex match
- [ ] Match timeouts where backtracking engines remain
- [ ] CodeQL / Semgrep / eslint-plugin-regexp in CI, blocking new findings
- [ ] Nested ambiguous quantifiers eliminated
- [ ] Dependency ReDoS advisories tracked and patched
- [ ] Time-budget unit tests for validators
- [ ] Request timeouts and worker isolation configured
- [ ] Alerts on regex timeout exceptions and CPU-bound traces

## 11. References

- OWASP Regular expression Denial of Service (ReDoS) community page
- CWE-1333 Inefficient Regular Expression Complexity
- Microsoft Learn: Regular expression options — NonBacktracking; Best practices for regular expressions in .NET
- RE2 project documentation (syntax and guarantees)
- GitHub CodeQL query help: Inefficient regular expression
- OWASP Denial of Service Cheat Sheet
