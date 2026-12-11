# Memory leak and resource leak

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Use-after-free (UAF)](../01-memory-corruption/03-use-after-free-uaf.md), [Double free](../01-memory-corruption/04-double-free.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [Slowloris / slow DoS](../16-denial-of-service/01-slowloris-slow-dos.md), [Out-of-bounds read](../01-memory-corruption/09-out-of-bounds-read.md)
> **Standards:** CWE-401 / CWE-772 / CWE-775 / CWE-400 / MITRE ATT&CK T1499

## 1. Summary

A memory or resource leak happens when a program acquires memory, file descriptors, sockets, handles, threads or database connections and fails to release them when they are no longer needed. An attacker who can repeatedly trigger the leaking path, often an error path, can exhaust the resource and crash or freeze the service, and some leaks also expose stale data. The control that matters most is deterministic ownership (RAII, `with`/`using`/try-with-resources, `defer`) verified by leak detection in CI, backed by hard per-process resource limits so a leak degrades one instance rather than the whole host.

## 2. How the attack works

Each request or event acquires a resource; on some path, frequently an early return or exception, the release never happens. Usage grows until a limit is hit: the allocator fails, the OOM killer terminates the process, `accept()` fails with `EMFILE`, or a connection pool blocks forever.

In depth:
- **Heap memory leaks.** Allocations that lose their last reference without `free`/`delete`. In garbage-collected languages, leaks are objects that stay reachable: unbounded caches, static collections, listeners never removed, per-session maps keyed by attacker input.
- **Descriptor and handle leaks.** Files, sockets, pipes and Windows handles not closed on error paths. Leaked descriptors may also be inherited by child processes (missing `O_CLOEXEC`), giving them access they should not have.
- **Pool and thread leaks.** Database connections, locks or threads not returned to their pool, causing stalls without high memory use.
- **Attacker amplification.** If a malformed request triggers a leaking error path, an attacker can send it in a loop to drive a targeted, low-bandwidth denial of service.
- **Information exposure.** Some leaks keep sensitive data in memory longer, or leak descriptors to less-trusted children; these overlap with information-disclosure bugs.

Why it matters: leaks are often invisible in testing and appear only after hours of production traffic, so they surface as "random" outages. When an attacker finds the leaking path, they become a reliable DoS primitive against services, embedded devices and kernels.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker repeats request hitting leaky path"] --> B["Resource acquired per request"]
    B --> C["Error path skips release"]
    C --> D["Usage grows: memory, FDs, connections"]
    D --> E["Limit reached"]
    E --> F["Crash, OOM kill or hang - DoS"]
    R["RAII, using, with, defer"] -.blocks.-> C
    S["LeakSanitizer and Valgrind in CI"] -.blocks.-> C
    Q["Rate limits and request quotas"] -.blocks.-> A
    L["Per-process limits and cgroups"] -.blocks.-> F
    D --> D1["Memory and FD growth alerts"]
    F --> D2["OOM kill and restart alerts"]
```

## 4. Threat model

- **Preconditions:** a code path that acquires a resource without guaranteed release; an attacker or normal traffic able to execute it repeatedly; no effective per-process limit or restart policy.
- **Assets at risk / impact:** availability of the service and co-located workloads (host-wide OOM if unconstrained); sometimes confidentiality via inherited descriptors or long-lived secrets in memory.
- **Affected environments:** long-running services in C/C++, Java, .NET, Go, Node.js, Python; embedded devices with small memory; kernel drivers; connection-pooled backends.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Scoped ownership: RAII, smart pointers, try-with-resources, `using`, `with`, `defer` | Prevent | P1 |
| Code | Bounded caches and collections (size limit plus TTL eviction) | Prevent | P1 |
| Code | `O_CLOEXEC` / non-inheritable handles by default | Prevent | P2 |
| Test | LeakSanitizer or Valgrind in CI; soak tests under load | Detect | P1 |
| Runtime | cgroup memory and task limits, `LimitNOFILE`, container limits | Prevent | P1 |
| Runtime | Pool timeouts and leak detection (for example HikariCP `leakDetectionThreshold`) | Detect | P2 |
| Edge | Per-client rate limits on expensive or error-prone endpoints | Prevent | P2 |
| Monitoring | Memory, FD, handle and pool-usage trend alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Review production metrics for monotonic growth: RSS, heap after GC, open FDs (`/proc/<pid>/fd` count), Windows handle count, pool active connections.
- Run existing test suites with LeakSanitizer (`-fsanitize=address` enables it on Linux) or Valgrind memcheck to get a baseline.
- Grep for risky patterns: `fopen`/`open`/`socket` without matching close on all paths, Java streams not in try-with-resources, Python `open()` outside `with`, Go `resp.Body` not closed.
- Identify unbounded in-memory structures keyed by request data (session maps, caches, dedup sets).
- List services running without memory or FD limits.

### Phase 2 — Implement

1. **Use scoped ownership** so release happens on every path.

```cpp
auto file = std::unique_ptr<FILE, decltype(&fclose)>(
    fopen(path.c_str(), "rb"), &fclose);
if (!file) return Status::IoError(path);
auto buf = std::make_unique<uint8_t[]>(size);   // freed automatically
```

```java
try (Connection c = pool.getConnection();
     PreparedStatement ps = c.prepareStatement(SQL)) {
    ps.setLong(1, id);
    try (ResultSet rs = ps.executeQuery()) { return map(rs); }
}   // all three closed even on exception
```

```go
resp, err := client.Do(req)
if err != nil {
    return err
}
defer resp.Body.Close()
```

2. **Bound caches.** Use size-limited caches with eviction (for example Caffeine `maximumSize`, Python `functools.lru_cache(maxsize=...)`) and never key unbounded maps on raw client input.
3. **Non-inheritable descriptors.** Open with `O_CLOEXEC` / `SOCK_CLOEXEC` in C; Python 3.4+ makes descriptors non-inheritable by default.
4. **Leak detection in CI.**

```bash
export ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
ctest --output-on-failure
valgrind --leak-check=full --errors-for-leak-kinds=definite \
         --error-exitcode=1 ./build/unit_tests
```

5. **Hard limits** so one leaking process cannot take down the host.

```ini
# /etc/systemd/system/api.service.d/limits.conf
[Service]
MemoryMax=1G
TasksMax=512
LimitNOFILE=8192
Restart=on-failure
```

```yaml
resources:
  requests: { memory: "512Mi", cpu: "250m" }
  limits:   { memory: "1Gi" }
```

6. **Pool hygiene.** Set acquisition timeouts and leak detection on connection pools (HikariCP `leakDetectionThreshold`, .NET `Max Pool Size` plus timeouts).
7. **Soak tests.** Run 12–24 hour load tests including error-heavy traffic and compare resource usage at start and end.

### Phase 3 — Roll out

- **Pilot:** add LSan/Valgrind and limits to one service with known growth; set thresholds based on observed peak plus headroom.
- **Broad:** apply limit templates (systemd drop-ins, Helm defaults) to all services; enable leak checks in CI for all native code.
- **Enforce:** block deployments without memory limits (admission policy) and fail CI on definite leaks.
- **Compatibility risks:** limits set too low cause OOM kills under legitimate peaks; LSan can report leaks in third-party libraries (use suppression files, not global disable). **Rollback:** raise limits via config without code change.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Fix leaking paths and adopt scoped ownership | Application developers | M |
| Leak detection and soak tests in CI | QA / DevOps | M |
| Resource limit templates and admission policy | Platform / SRE | S |
| Resource growth dashboards and alerts | SRE | S |

## 7. Verification and testing

- **CI:** a test that deliberately leaks one allocation fails the LSan/Valgrind job.
- **Unit tests:** for each error path, assert resources are released (mock close counters, `ResourceWarning` as error in Python with `-W error::ResourceWarning`).
- **Soak:** resource metrics flat (within tolerance) after a long run including malformed requests.
- **Limits:** confirm configuration is in effect.

```bash
systemctl show api.service -p MemoryMax -p TasksMax -p LimitNOFILE
cat /proc/$(pidof api)/limits | grep -E 'open files|processes'
ls /proc/$(pidof api)/fd | wc -l
```

## 8. Detection and monitoring

**Log sources:** metrics (Prometheus, cloud monitoring), kernel OOM killer messages, Kubernetes events (`OOMKilled`), application pool logs, Windows performance counters (Process Handle Count, Private Bytes).

**Key signals:** steady growth of memory or descriptors not explained by traffic, `EMFILE`/"Too many open files" errors, pool exhaustion timeouts, restart loops.

```promql
# Prometheus alert expression: FD usage above 80% of limit
process_open_fds / process_max_fds > 0.8
# Memory trend: predicted to hit the limit within 4 hours
predict_linear(container_memory_working_set_bytes[1h], 4*3600)
  > on(pod) group_left kube_pod_container_resource_limits{resource="memory"}
```

**Expected false positives:** legitimate cache warm-up, traffic growth, GC tuning changes, and batch jobs with expected high peaks.

## 9. Incident response playbook

1. **Triage:** confirm the resource type growing and correlate with request patterns, endpoints or client IPs.
2. **Contain:** rate-limit or block the triggering clients or endpoint; scale out and enable rolling restarts to buy time.
3. **Diagnose:** capture heap dumps (`-XX:+HeapDumpOnOutOfMemoryError`, `dotnet-gcdump`, Go `pprof` heap) or FD listings before restart.
4. **Eradicate:** fix the leaking path, add a regression test that exercises it in a loop.
5. **Recover:** deploy the fix, remove temporary rate limits, confirm metrics return to baseline.
6. **Lessons learned:** add alerts for the specific resource, tighten limits, and add the path to soak tests.

## 10. Implementation checklist

- [ ] Resource-acquiring code uses RAII, `using`, `with`, try-with-resources or `defer`
- [ ] Caches and request-keyed maps are bounded with eviction
- [ ] Descriptors opened close-on-exec by default
- [ ] LeakSanitizer or Valgrind runs in CI and fails on definite leaks
- [ ] Soak tests with error-heavy traffic before major releases
- [ ] systemd or container memory, task and FD limits on every service
- [ ] Connection pools have timeouts and leak detection
- [ ] Rate limits on expensive or error-prone endpoints
- [ ] Alerts on FD usage, memory trend and OOM kills
- [ ] Heap-dump capture configured for incident diagnosis

## 11. References

- MITRE CWE-401, CWE-772, CWE-775 and CWE-400
- SEI CERT C Coding Standard — MEM31-C Free dynamically allocated memory when no longer needed
- SEI CERT Oracle Coding Standard for Java — FIO04-J Release resources when they are no longer needed
- LLVM LeakSanitizer and AddressSanitizer documentation
- Valgrind Memcheck manual
- systemd.resource-control and systemd.exec documentation
- Kubernetes documentation — Resource Management for Pods and Containers
