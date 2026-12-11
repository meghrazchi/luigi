# Resource exhaustion

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** High · **Related:** [ReDoS (regular-expression DoS)](../16-denial-of-service/02-redos-regular-expression-dos.md), [Slowloris (slow DoS)](../16-denial-of-service/01-slowloris-slow-dos.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [Path traversal](../08-web-application/10-path-traversal.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-400 / CWE-770 / CWE-409 / CWE-776 / CAPEC-130 / MITRE ATT&CK T1499.003 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption

## 1. Summary

Resource exhaustion is asymmetric denial of service: cheap inputs trigger expensive work — huge uploads, decompression bombs, unbounded queries, deeply nested or entity-expanding documents — that consumes CPU, memory, disk, or connections. Without explicit limits, a single request can crash a process or fill a disk. The most important control is hard, layered limits on size, depth, count, and time at the edge, in the application, and in the platform (container and database limits).

## 2. How the attack works

Expensive operations — huge uploads, zip bombs, unbounded queries, memory amplification — consume CPU, memory, or disk:

- A tiny "zip bomb" (or gzip/compressed HTTP body) expands to gigabytes or terabytes when extracted.
- An unbounded query (no pagination or page-size cap), expensive search, or GraphQL query with deep nesting exhausts database and memory.
- Recursive parsing — deeply nested JSON, XML entity expansion ("billion laughs"), YAML aliases — exhausts memory or stack.
- Image/PDF processing of crafted dimensions, or report generation endpoints, burn CPU.

Without limits, cheap input causes expensive work (asymmetric DoS), and autoscaling can turn availability loss into runaway cost.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker submits small but expensive input"] --> A2["Edge forwards oversized or compressed body"]
    A2 --> A3["App parses, decompresses or queries without bounds"]
    A3 --> A4["CPU, memory, disk or DB saturated"]
    A4 --> A5["Crash, OOM kill or cascading failure"]
    C1["Edge body-size limits and WAF size rules"] -.blocks.-> A2
    C2["Framework body limits, depth and complexity limits, safe parsers"] -.blocks.-> A3
    C3["Streaming extraction with size, count and ratio caps"] -.blocks.-> A3
    C4["statement_timeout, pagination caps, container limits"] -.blocks.-> A4
    C5["Circuit breakers and backpressure"] -.blocks.-> A5
    D1["Detect: OOMKilled, 413 spikes, statement timeouts, disk pressure"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** Endpoints that accept files, archives, compressed bodies, structured documents, or query parameters controlling work, without enforced limits.
- **Assets at risk / impact:** Availability of the service and shared infrastructure (nodes, databases, queues); cloud cost; data loss when disks fill.
- **Affected environments:** Web APIs, GraphQL servers, file-processing pipelines, CI systems, message consumers, Kubernetes workloads, databases.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Request body size caps (`client_max_body_size`, `LimitRequestBody`, WAF size rules) | Prevent | P1 |
| Application | Framework body limits (Express `limit`, Django `DATA_UPLOAD_MAX_MEMORY_SIZE`) | Prevent | P1 |
| Application | Archive extraction caps: total size, file count, ratio, no nested archives | Prevent | P1 |
| Application | Safe parsers (`defusedxml`), DTDs disabled, JSON/GraphQL depth and complexity limits | Prevent | P1 |
| Data | `statement_timeout`, max page size | Prevent | P1 |
| Platform | Kubernetes `resources.limits`, ResourceQuota, LimitRange | Prevent | P1 |
| Application | Circuit breakers (Resilience4j, Envoy outlier detection), backpressure, timeouts | Prevent | P2 |
| Edge | Per-client quotas and rate limits on expensive endpoints | Prevent | P2 |
| Monitoring | OOM, disk, 413, and timeout alerts | Detect | P1 |
| Cloud | Budget alarms and autoscaling max bounds | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory endpoints that accept uploads, archives, compressed bodies, XML/YAML/JSON, GraphQL, search, export or report generation.
- Record current limits at each layer (edge, framework, parser, database, container); note any "unlimited".
- Audit workloads without resource limits: `kubectl get pods -A -o json` filtered for missing `resources.limits`.

### Phase 2 — Implement

1. **Edge and framework size caps.** `client_max_body_size` in nginx, `LimitRequestBody` in Apache, AWS WAF body-size rules; framework caps such as Express `body-parser` `limit` and Django `DATA_UPLOAD_MAX_MEMORY_SIZE`.

```nginx
http {
  client_max_body_size 10m;
  location /upload { client_max_body_size 50m; }
}
```

```javascript
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb', parameterLimit: 100 }));
```

2. **Archive extraction.** Enforce maximum total uncompressed size, file count, and compression ratio while streaming; reject path components and nested archives.

```python
MAX_TOTAL, MAX_FILES, MAX_RATIO = 500 * 2**20, 10_000, 100
infos = zf.infolist()
total = sum(i.file_size for i in infos)
if len(infos) > MAX_FILES or total > MAX_TOTAL or \
   any(i.compress_size and i.file_size / i.compress_size > MAX_RATIO for i in infos):
    raise ValueError("archive rejected")
```

   Because headers can lie, also count bytes actually written during extraction and abort when the running total exceeds `MAX_TOTAL`.

3. **Parsers.** Use `defusedxml`, disable DTDs/entity expansion, and enforce JSON/GraphQL depth and complexity limits (e.g. `graphql-depth-limit`, query cost analysis, persisted queries); use `yaml.safe_load` and cap document size.
4. **Backend bounds.** PostgreSQL `statement_timeout`, pagination with max page size, Kubernetes `resources.limits` for CPU/memory, and circuit breakers (Resilience4j, Envoy outlier detection).

```sql
ALTER ROLE app_user SET statement_timeout = '5s';
ALTER ROLE app_user SET idle_in_transaction_session_timeout = '30s';
```

```yaml
apiVersion: v1
kind: LimitRange
metadata: { name: defaults, namespace: app }
spec:
  limits:
  - type: Container
    default:        { cpu: "500m", memory: "512Mi" }
    defaultRequest: { cpu: "100m", memory: "128Mi" }
    max:            { cpu: "2",    memory: "2Gi" }
```

5. **Async and quotas.** Move expensive jobs to queues with bounded concurrency; apply per-tenant/API-key quotas; set autoscaling maximums and cloud budget alarms.
6. **Disk.** Write uploads to size-limited volumes (`emptyDir.sizeLimit`, separate partitions) and clean up temp files.

### Phase 3 — Roll out

- **Pilot:** Set limits in log/observe mode where frameworks allow (or set generous limits first), measure real request size and query cost distributions.
- **Broad:** Tighten to p99.9 plus margin; apply LimitRange/ResourceQuota per namespace.
- **Enforce:** Admission policy (Kyverno/Gatekeeper/Pod Security) rejecting pods without limits; CI tests for oversized inputs.
- **Compatibility risks:** Legitimate large uploads and exports (route to dedicated endpoints with higher limits and async processing); CPU limits causing throttling latency; statement timeouts breaking batch jobs (separate role).
- **Rollback:** Raise limits via config; per-route overrides.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Edge and framework size caps | Platform / application engineering | S |
| Safe archive and parser handling | Application engineering | M |
| DB timeouts and pagination | Application + DBA | M |
| Kubernetes limits and admission policy | Platform engineering | M |
| Monitoring and budget alarms | SRE / FinOps | S |

## 7. Verification and testing

- Unit tests submit oversized, over-nested, and high-ratio inputs (generated synthetically in the test) and assert fast rejection (413/400).
- `kubectl get pods -o yaml` audits (or a policy report) confirm limits on every container.
- `SHOW statement_timeout;` as the application role returns the configured value.
- GraphQL test: a query exceeding depth/complexity is rejected before execution.
- Load test (authorized, in staging) confirms the service sheds load with 429/503 rather than crashing.

```python
def test_rejects_oversized_json(client):
    body = b'{"a":"' + b"x" * (200 * 1024) + b'"}'
    r = client.post("/api/items", data=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 413
```

## 8. Detection and monitoring

**Log sources:** Kubernetes events and metrics (kube-state-metrics), node exporter, application logs, web server logs, database logs, cloud billing.

**Key signals:** OOMKilled pod events and restarts; disk-usage and memory-pressure alarms; rising 413 counts; database logs of statements cancelled by `statement_timeout`; queue depth growth; abnormal per-client resource usage.

```text
Prometheus alert:
  increase(kube_pod_container_status_restarts_total[15m]) > 3
  and on (pod) kube_pod_container_status_last_terminated_reason{reason="OOMKilled"} == 1
```

**Expected false positives:** memory leaks or under-sized limits after a release, legitimate batch exports, traffic peaks.

## 9. Incident response playbook

1. **Triage:** Identify the saturated resource and the endpoint/client driving it (APM, access logs, DB `pg_stat_activity`).
2. **Contain:** Rate-limit or block the client; lower size limits on the endpoint; cancel runaway queries (`pg_cancel_backend`); scale within budget.
3. **Eradicate:** Add the missing limit (size, depth, ratio, timeout) and deploy; patch vulnerable parsers.
4. **Recover:** Clean up filled disks and stuck jobs; restore normal limits and scaling.
5. **Lessons learned:** Add a regression test for the input class; extend limits to similar endpoints.

## 10. Implementation checklist

- [ ] Inventory of expensive endpoints and current limits
- [ ] Edge body-size caps configured
- [ ] Framework body and parameter limits configured
- [ ] Archive extraction caps on size, count, ratio and actual bytes written
- [ ] Safe XML/YAML parsing; DTDs disabled
- [ ] JSON and GraphQL depth/complexity limits
- [ ] `statement_timeout` and pagination max page size
- [ ] Kubernetes limits, LimitRange and ResourceQuota on every namespace
- [ ] Admission policy rejecting pods without limits
- [ ] Circuit breakers and timeouts on downstream calls
- [ ] Autoscaling maximums and budget alarms
- [ ] Unit tests for oversized and over-nested inputs
- [ ] Alerts on OOMKilled, disk pressure, 413 and statement timeouts

## 11. References

- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption
- OWASP Denial of Service Cheat Sheet
- OWASP XML External Entity Prevention Cheat Sheet
- OWASP GraphQL Cheat Sheet
- Kubernetes documentation: Resource Management for Pods and Containers; Limit Ranges; Resource Quotas
- PostgreSQL documentation: Client Connection Defaults (`statement_timeout`)
- nginx `ngx_http_core_module` documentation (`client_max_body_size`)
