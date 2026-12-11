# Hash-collision DoS

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [ReDoS (regular-expression DoS)](../16-denial-of-service/02-redos-regular-expression-dos.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md), [XML bomb (billion laughs)](../16-denial-of-service/07-xml-bomb-billion-laughs.md), [Hash collision attacks (MD5, SHA-1)](../15-cryptography-data/14-hash-collision-attacks-md5-sha-1.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md)
> **Standards:** CWE-407 / CWE-400 / MITRE ATT&CK T1499 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption

## 1. Summary

Hash-collision DoS (also called hash flooding) abuses hash tables that use a predictable, non-keyed hash function: an attacker submits many keys that all land in the same bucket, so each insert degrades from constant time to linear time and parsing one request takes quadratic CPU. A single request of a few hundred kilobytes of form fields or JSON keys can pin a CPU core for seconds or minutes. The control that matters most is running on a runtime whose hash tables use a randomized, keyed hash (such as SipHash) or collision-resistant buckets, backed by hard caps on the number of parameters and keys a parser will accept.

## 2. How the attack works

Hash tables map a key to a bucket using a hash function. With a fixed, public hash function (for example the classic "times 33" string hashes), an adversary can precompute large sets of distinct strings that produce the same hash value. When those strings are inserted into one table, every insert must walk the growing collision chain, so `n` inserts cost on the order of `n²` comparisons.

In depth:
- **Where the table comes from.** Web frameworks automatically parse untrusted input into hash maps before application code runs: query strings, `application/x-www-form-urlencoded` bodies, multipart field names, cookies, headers, and JSON objects. The attacker does not need any application bug — only the parser.
- **Asymmetry.** A request body of modest size can contain tens of thousands of colliding keys. The server spends far more CPU parsing it than the client spent sending it, so a handful of clients can saturate a cluster.
- **2011 disclosure.** A coordinated disclosure at the end of 2011 (oCERT advisory oCERT-2011-003) showed the issue affected PHP, Java/Tomcat, ASP.NET, Python, Ruby and V8-based runtimes at once. Fixes included PHP `max_input_vars` (CVE-2011-4885, PHP 5.3.9) and the ASP.NET security update MS11-100, which capped form keys.
- **Seed recovery and weak randomization.** Later research showed some early randomized hash functions (for example MurmurHash2/3-based schemes) leaked or allowed derivation of the seed, leading runtimes to adopt keyed PRFs such as SipHash (Python 3.4 via PEP 456, Rust's default `HashMap`, Ruby).
- **Structural mitigation.** Java 8 `HashMap` converts long collision chains into balanced trees for `Comparable` keys, bounding worst-case lookup to logarithmic time.

The bug class persists wherever custom hash tables, non-default hash functions, or older runtimes appear: embedded web servers, C/C++ services, custom caches, and language runtimes with randomization disabled.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker precomputes colliding keys"] --> B["Request with many form fields or JSON keys"]
    B --> C["Framework parses input into hash map"]
    C --> D["All keys land in one bucket"]
    D --> E["Quadratic insert cost pins CPU"]
    E --> F["Worker pool exhausted, service unavailable"]
    R["Keyed randomized hash such as SipHash"] -.blocks.-> A
    T["Tree bins or balanced buckets"] -.blocks.-> D
    L["Caps on parameter count and body size"] -.blocks.-> C
    W["WAF body size and argument count limits"] -.blocks.-> B
    Q["Request CPU and time budget"] -.blocks.-> F
    E --> M1["Detect: long-running requests with large bodies"]
    B --> M2["Detect: requests with very high argument counts"]
```

## 4. Threat model

- **Preconditions:** a hash table populated from attacker-controlled keys; a deterministic or recoverable hash function; no cap on the number of keys; requests that can run long enough to consume a worker.
- **Assets at risk / impact:** availability of web and API tiers, CPU cost (autoscaling bills), shared-host neighbours, and downstream queues that time out.
- **Affected environments:** legacy PHP (< 5.3.9), older Java app servers, ASP.NET before MS11-100, Python 2 or 3 with `PYTHONHASHSEED=0`, custom C/C++ hash tables, embedded HTTP servers, JSON/YAML/MessagePack parsers that build maps, in-memory caches keyed by user input.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Runtime | Supported runtime with randomized keyed hashing (SipHash-class) enabled | Prevent | P1 |
| Runtime | Never set `PYTHONHASHSEED=0` or equivalent in production | Prevent | P1 |
| Framework | Cap parameter count (`max_input_vars`, `maxParameterCount`, `MaxHttpCollectionKeys`) | Prevent | P1 |
| Framework | Cap request body size and JSON key count per object | Prevent | P1 |
| Code | Custom hash tables use a keyed hash with a per-process random secret | Prevent | P2 |
| Edge | WAF limits on argument count and body size | Prevent | P2 |
| Platform | Per-request timeouts and CPU budgets, worker isolation | Prevent | P2 |
| Monitoring | Alerts on long request durations with high argument counts | Detect | P2 |
| Response | Patch-and-cap playbook, block offending clients | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory runtime versions per service (PHP, JVM, .NET, Python, Ruby, Node, Go) and flag end-of-life versions.
- Search deployment manifests and container images for `PYTHONHASHSEED`; any fixed value disables randomization.
- Record current values of parameter-count and body-size limits for every web server and framework.
- Grep native code for hand-written hash tables (`djb2`, `hash * 33`, FNV without a key) that store request-derived keys.
- Identify endpoints that accept large JSON objects, bulk imports, or arbitrary key-value maps.

### Phase 2 — Implement

1. **Upgrade runtimes** to supported versions with randomized hashing on by default (Python 3.4+ SipHash, Ruby, Rust std, Go maps, modern V8). Treat a pinned hash seed as a defect.
2. **Cap PHP input variables.** `max_input_vars` limits how many input variables are accepted per superglobal; keep the default 1000 or lower it.

```ini
; php.ini
max_input_vars = 1000
post_max_size = 8M
max_input_time = 30
max_execution_time = 30
```

3. **Cap Java servlet parameters.** Tomcat's connector attribute `maxParameterCount` limits parameters per request; `maxPostSize` limits form body size. Jetty exposes a similar form-keys limit.

```xml
<!-- Tomcat server.xml -->
<Connector port="8080" protocol="HTTP/1.1"
           maxParameterCount="1000"
           maxPostSize="2097152"
           connectionTimeout="20000" />
```

4. **Cap ASP.NET form keys.** The `aspnet:MaxHttpCollectionKeys` app setting (introduced by MS11-100, default 1000) limits form, query and file collection keys.

```xml
<appSettings>
  <add key="aspnet:MaxHttpCollectionKeys" value="1000" />
</appSettings>
<system.web>
  <httpRuntime maxRequestLength="4096" executionTimeout="30" />
</system.web>
```

5. **Bound JSON objects.** Reject bodies above a size limit before parsing and enforce a maximum key count per object in a custom decoder hook.

```python
import json

MAX_KEYS = 1000

def _bounded_object(pairs):
    if len(pairs) > MAX_KEYS:
        raise ValueError("too many keys in JSON object")
    return dict(pairs)

def parse_body(raw: bytes, limit: int = 1_000_000):
    if len(raw) > limit:
        raise ValueError("body too large")
    return json.loads(raw, object_pairs_hook=_bounded_object)
```

6. **Keyed hashing in native code.** Where you own a hash table storing attacker-controlled keys, use SipHash (or another keyed PRF) with a secret generated from the OS CSPRNG at startup, and never expose the key or iteration order in responses.
7. **Request budgets.** Set request timeouts at the proxy and app server, and isolate request parsing in a bounded worker pool so one slow request cannot starve others.

```nginx
client_max_body_size 2m;
client_body_timeout 10s;
proxy_read_timeout 30s;
```

### Phase 3 — Roll out

- **Pilot:** apply caps on one service, logging rejections only where the framework allows, and compare against real traffic (some admin forms legitimately post thousands of fields).
- **Broad:** roll caps to all services through shared base images and config templates; schedule runtime upgrades.
- **Enforce:** add CI policy that fails builds setting `PYTHONHASHSEED` to a fixed value or raising parameter caps above an agreed maximum without an exception.
- **Compatibility risks:** large forms (bulk editors, matrix inputs) silently truncated by `max_input_vars` — PHP emits a warning, so monitor logs. **Rollback:** raise the cap for the specific vhost or endpoint, not globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Runtime upgrades | Platform / application teams | M |
| Parameter and body caps in server config | Platform / SRE | S |
| JSON key-count limits in code | Application developers | S |
| Native hash table review | Application developers (C/C++) | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Config checks:** `php -i | grep max_input_vars`; inspect Tomcat `server.xml` and ASP.NET `web.config` in CI with a config-lint step.
- **Seed check:** confirm `PYTHONHASHSEED` is absent from the running environment and that `hash("abc")` differs between two process starts in staging.
- **Unit tests:** submit a body with `MAX_KEYS + 1` distinct keys and assert a 400/413 response, and that a normal body still parses.

```python
def test_rejects_excessive_keys(client):
    body = "&".join(f"k{i}=v" for i in range(5000))
    r = client.post("/form", data=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code in (400, 413)
```

- **Load test:** in an authorized, in-scope staging test, send many-parameter requests (non-colliding is sufficient to validate caps) and confirm p99 latency of other requests is unaffected.

## 8. Detection and monitoring

**Log sources:** reverse proxy access logs with request duration and body size, WAF logs (argument-count rules), application warnings (PHP "Input variables exceeded"), APM traces showing time spent in request parsing.

**Key signals:** requests with unusually high argument counts or very large URL-encoded bodies; single requests consuming seconds of CPU before reaching application code; CPU saturation without a matching rise in request rate.

```spl
index=web sourcetype=nginx:access method=POST
| where request_time > 5 AND bytes_in > 200000
| stats count avg(request_time) AS avg_rt values(uri) AS uris BY clientip
| where count > 3
| sort - avg_rt
```

**Expected false positives:** bulk import endpoints, large admin forms, file uploads, and slow clients on poor networks.

## 9. Incident response playbook

1. **Triage:** confirm CPU saturation correlates with large-body or high-argument requests rather than raw request volume; check APM for time in parsing.
2. **Contain:** lower body-size and argument limits at the edge, rate-limit or block the source clients, and scale out temporarily.
3. **Eradicate:** apply the framework caps above, upgrade the runtime, remove fixed hash seeds, and patch custom hash tables.
4. **Recover:** restore normal limits once fixes are deployed; verify latency and error rates.
5. **Lessons learned:** add runtime version and cap checks to the baseline config standard and to dependency scanning.

## 10. Implementation checklist

- [ ] All services on supported runtimes with randomized keyed hashing
- [ ] No fixed `PYTHONHASHSEED` (or equivalent) in any environment
- [ ] PHP `max_input_vars` at 1000 or lower
- [ ] Tomcat `maxParameterCount` and `maxPostSize` set
- [ ] ASP.NET `aspnet:MaxHttpCollectionKeys` set
- [ ] Body-size limits at proxy (`client_max_body_size`) and app
- [ ] JSON key-count limit in decoders for public endpoints
- [ ] Custom native hash tables use a keyed hash with random secret
- [ ] Request timeouts and bounded worker pools configured
- [ ] Unit test rejecting excessive keys in CI
- [ ] Alert on long-running large-body requests

## 11. References

- oCERT advisory oCERT-2011-003 (multiple implementations denial-of-service via hash algorithm collision)
- PHP manual — `max_input_vars` runtime configuration
- Apache Tomcat HTTP Connector configuration reference (`maxParameterCount`, `maxPostSize`)
- Microsoft Security Bulletin MS11-100
- Python PEP 456 — Secure and interchangeable hash algorithm
- MITRE CWE-407: Inefficient Algorithmic Complexity
- OWASP Denial of Service Cheat Sheet
