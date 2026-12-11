# HTTP/2 rapid reset

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** High · **Related:** [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md), [Slowloris (slow DoS)](../16-denial-of-service/01-slowloris-slow-dos.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md)
> **Standards:** CVE-2023-44487 / CWE-400 / MITRE ATT&CK T1499.002

## 1. Summary

HTTP/2 rapid reset (CVE-2023-44487) abuses the protocol's stream cancellation: a client opens a request stream and immediately cancels it with an `RST_STREAM` frame, over and over, on a small number of connections. Because cancelled streams no longer count against the server's concurrent-stream limit, the client can force the server (or proxy) to start far more request work than the limit was meant to allow, producing record-breaking request rates in 2023. The control that matters most is running patched HTTP/2 implementations in every proxy, load balancer and server that terminates HTTP/2, with limits that close connections showing abusive reset patterns, and fronting public services with a provider that has mitigated the issue at the edge.

## 2. How the attack works

HTTP/2 multiplexes many request streams over one TCP connection. Servers advertise `SETTINGS_MAX_CONCURRENT_STREAMS` (commonly 100) to bound how many streams a client may have open at once. A client may cancel any stream at any time by sending `RST_STREAM`, and a cancelled stream immediately stops counting as open.

In depth:
- **The mechanism.** The client sends a `HEADERS` frame opening a request and immediately follows it with `RST_STREAM`. The server has already parsed headers, allocated state and often dispatched the request to a backend or worker. The stream slot is freed instantly, so the client opens another — the concurrency limit never triggers.
- **Asymmetry.** Each cycle costs the client a few bytes and no round trip, while the server does header decoding (HPACK), routing, logging and sometimes backend work. A modest botnet (reported publicly at around 20,000 machines) produced attacks of hundreds of millions of requests per second.
- **Disclosure.** Coordinated disclosure on 10 October 2023 by Google, Cloudflare and AWS described attacks peaking at 398 million (Google), 201 million (Cloudflare) and 155 million (AWS) requests per second, observed from August 2023.
- **Scope.** Almost every HTTP/2 implementation was affected to some degree: nginx, Apache httpd `mod_http2`, Envoy, HAProxy, Go `net/http` and `golang.org/x/net/http2`, Node.js, Netty, Jetty, Tomcat, IIS/HTTP.sys, .NET Kestrel, and many load balancers and CDNs. Vendors shipped fixes that track the ratio of resets to completed requests and close abusive connections with `GOAWAY`.
- **Related variants.** Earlier HTTP/2 DoS issues (2019, for example "Reset Flood" CVE-2019-9514 and others in the same advisory series) and later ones such as the 2024 HTTP/2 CONTINUATION frame flood show the same lesson: protocol features that cost the server more than the client need explicit per-connection budgets.

Why it matters: the attack bypasses classic per-connection and per-IP limits because it needs few connections, and internal services exposing HTTP/2 or gRPC directly are just as affected as public websites.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Botnet opens few HTTP/2 connections"] --> B["Opens stream with HEADERS"]
    B --> C["Cancels stream at once with RST_STREAM"]
    C --> D["Slot freed, concurrency limit never reached"]
    D --> E["Server keeps doing per-request work"]
    E --> F["CPU and backend exhaustion"]
    P["Patched HTTP/2 stack with reset-ratio limits"] -.blocks.-> D
    G["GOAWAY and close abusive connections"] -.blocks.-> E
    S["Lower max concurrent streams"] -.blocks.-> B
    X["Edge provider absorbs and mitigates"] -.blocks.-> A
    H["Disable HTTP/2 on unpatched components"] -.blocks.-> B
    C --> D1["High RST_STREAM ratio per connection"]
    F --> D2["Proxy CPU spike with low connection count"]
```

## 4. Threat model

- **Preconditions:** a component that terminates HTTP/2 (CDN, load balancer, reverse proxy, application server, gRPC service) is reachable by the attacker and runs a version without rapid-reset mitigations, or its limits are set too loosely.
- **Assets at risk / impact:** availability of websites, APIs and gRPC services; proxy and backend CPU; cost of autoscaled capacity; shared infrastructure (an ingress controller serving many tenants).
- **Affected environments:** nginx, Apache httpd, HAProxy, Envoy and Istio, Kubernetes ingress controllers, Go, Java (Netty, Jetty, Tomcat), Node.js, .NET Kestrel and Windows HTTP.sys/IIS, cloud load balancers, plus appliances and embedded web servers that enable HTTP/2.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | Upgrade every HTTP/2-terminating component to a release fixing CVE-2023-44487 | Prevent | P1 |
| Edge | Front public HTTP/2 with a CDN or cloud LB that has mitigated rapid reset | Prevent | P1 |
| Config | Conservative `max_concurrent_streams` and per-connection request caps | Prevent | P2 |
| Config | Disable HTTP/2 on components that cannot be patched | Prevent | P1 |
| Network | Per-IP connection limits and origin lockdown to edge ranges | Prevent | P2 |
| Monitoring | Alert on high CPU with low connection counts and on reset/GOAWAY metrics | Detect | P2 |
| SDLC | Track HTTP/2 library versions in SBOM and dependency scanning | Detect | P2 |
| Response | Runbook to disable HTTP/2 or tighten limits quickly | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every listener that negotiates HTTP/2 (ALPN `h2` or cleartext `h2c`), including internal gRPC services, ingress controllers and appliances. A TLS scan reporting negotiated ALPN protocols is a quick way to find them.
- Record versions of nginx, httpd, HAProxy, Envoy, Go toolchains, Netty, Jetty, Tomcat, Node.js and .NET, and Windows patch levels for HTTP.sys.
- Map vendor advisories for CVE-2023-44487 to each version; check appliance vendors separately.
- Determine which services are behind a CDN or cloud LB that terminates HTTP/2 itself (the origin then may receive HTTP/1.1).

### Phase 2 — Implement

1. **Patch first.** Upgrade to vendor-fixed releases. Examples: nginx 1.25.3 or later added additional mitigation; Go fixed releases 1.20.10 and 1.21.3; Node.js, Netty, Jetty, Tomcat, Envoy, HAProxy and Microsoft (October 2023 security updates) all shipped fixes. Confirm exact fixed versions in each vendor's advisory.
2. **Rebuild Go services** with a fixed toolchain and update `golang.org/x/net` so the server-side mitigation is included:

```bash
go get golang.org/x/net@latest
go mod tidy
go version            # confirm a fixed toolchain before building
govulncheck ./...     # reports reachable known vulnerabilities, incl. this CVE
```

3. **Tune nginx limits** (in addition to patching):

```nginx
http {
    http2_max_concurrent_streams 128;   # default 128; do not raise
    keepalive_requests 1000;            # caps requests per connection
    limit_conn_zone $binary_remote_addr zone=h2conn:10m;
    server {
        listen 443 ssl;
        http2 on;                       # nginx >= 1.25.1 syntax
        limit_conn h2conn 20;
    }
}
```

4. **Envoy / Istio:** use a patched Envoy and set HTTP/2 protocol options conservatively, for example `max_concurrent_streams` on `http2_protocol_options` and overload manager actions that reset or close connections under memory or CPU pressure. Envoy's fix introduced a runtime-controlled limit on premature resets; keep it at the default unless advised otherwise.
5. **Disable HTTP/2 where you cannot patch.** In Apache httpd, set `Protocols http/1.1` on the affected virtual host; in IIS, HTTP/2 can be disabled per binding (the "Disable HTTP/2" option in site bindings) until updates are applied.

```apache
<VirtualHost *:443>
    # Temporary: serve HTTP/1.1 only until mod_http2 is upgraded
    Protocols http/1.1
</VirtualHost>
```

6. **Front public services with a mitigated edge** (CDN or cloud load balancer) and restrict the origin to the edge's IP ranges so attackers cannot reach the HTTP/2 origin directly.
7. **Add the dependency to SCA scanning** so HTTP/2 libraries (for example `io.netty:netty-codec-http2`, `golang.org/x/net`) are flagged when vulnerable versions reappear.

### Phase 3 — Roll out

- **Pilot:** patch one ingress or proxy tier, watch latency, error rate and connection metrics for a week.
- **Broad:** roll out across all tiers in order of exposure: public edge, public origins, then internal gRPC and service mesh.
- **Enforce:** add a CI policy that rejects container images with vulnerable HTTP/2 library versions; include HTTP/2 settings in configuration baselines.
- **Compatibility risks:** lowering stream limits can slow clients that multiplex heavily (gRPC streaming, browsers on long-lived connections); disabling HTTP/2 falls back to HTTP/1.1 with more connections. **Rollback:** revert configuration via IaC; keep the previous image tagged, but do not roll back below the fixed version.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| HTTP/2 listener and version inventory | Platform / SRE | S |
| Patch proxies, servers and appliances | Platform / infrastructure | M |
| Rebuild services with fixed libraries | Application developers | M |
| Edge fronting and origin lockdown | Network team | M |
| SCA policy for HTTP/2 libraries | AppSec / DevOps | S |
| Monitoring and runbook | SRE / SOC | S |

## 7. Verification and testing

- **Version checks:** `nginx -v`, `httpd -v`, `haproxy -v`, `envoy --version`, `go version -m <binary>` (shows embedded module versions such as `golang.org/x/net`), and Windows update compliance reports for the October 2023 updates.
- **Dependency scans:** `govulncheck`, OWASP Dependency-Check, Trivy or Grype on images report no CVE-2023-44487 findings.

```bash
trivy image --severity HIGH,CRITICAL registry.example.com/app:prod | grep -i 2023-44487 \
  && echo "VULNERABLE" || echo "no finding"
```

- **Protocol negotiation:** confirm which listeners still offer `h2` (for example `curl -sI --http2 https://host/ -o /dev/null -w '%{http_version}\n'`) and that hosts where HTTP/2 was disabled return `1.1`.
- **Behavioral test:** in an isolated lab, an authorized HTTP/2 conformance or load tool (for example `h2load` for load, `h2spec` for protocol conformance) can confirm the server remains stable under heavy stream churn; do not run stress tests against production or third-party services.

## 8. Detection and monitoring

**Log sources:** proxy and load balancer metrics (Envoy stats, nginx stub/status or Plus API, HAProxy stats), CDN analytics, host CPU metrics, access logs with HTTP version and status, cloud LB logs.

**Key signals:**
- CPU on proxies rising sharply while active connection count stays low.
- High ratio of client-cancelled requests: Envoy downstream stream reset counters, nginx access log status 499 (client closed request) on HTTP/2 connections, HAProxy stream termination flags indicating client aborts.
- Many requests per connection followed by server `GOAWAY`.

```spl
index=web sourcetype=nginx:access http_version="HTTP/2.0"
| bin _time span=1m
| stats count AS reqs count(eval(status=499)) AS cancelled dc(clientip) AS clients BY _time host
| eval cancel_ratio = round(cancelled / reqs, 2)
| where reqs > 50000 AND cancel_ratio > 0.5 AND clients < 2000
```

**Expected false positives:** browsers cancelling requests during fast navigation, gRPC clients with aggressive deadlines, and mobile clients on unstable networks; these produce cancellations but at far lower ratios and rates.

## 9. Incident response playbook

1. **Triage:** confirm the pattern (high request rate from few connections, high cancel ratio, CPU saturation) and identify which tier terminates HTTP/2.
2. **Contain:** enable provider DDoS mitigation; block or rate-limit the top source IPs and ASNs; lower `max_concurrent_streams`; as a last resort disable HTTP/2 on the affected listener.
3. **Eradicate:** upgrade the affected component to a fixed version; verify no other tier (internal gRPC, sidecars) remains vulnerable.
4. **Recover:** restore normal limits and HTTP/2 once patched; scale back emergency capacity.
5. **Lessons learned:** add HTTP/2 library tracking to the SBOM, shorten patch SLAs for protocol-level DoS advisories, and add the reset-ratio alert to standard dashboards.

## 10. Implementation checklist

- [ ] Inventory of every component negotiating HTTP/2 or h2c, including gRPC
- [ ] All proxies and servers upgraded to releases fixing CVE-2023-44487
- [ ] Go services rebuilt with fixed toolchain and `golang.org/x/net`
- [ ] Java/Node/.NET HTTP/2 libraries updated and verified by SCA
- [ ] HTTP/2 disabled on components that cannot be patched
- [ ] `max_concurrent_streams` kept at conservative defaults
- [ ] Public services fronted by a mitigated edge, origin locked down
- [ ] Alert on high CPU with low connection count and high cancel ratio
- [ ] Container image policy blocks vulnerable HTTP/2 library versions
- [ ] Runbook documents how to disable HTTP/2 per listener quickly

## 11. References

- NVD entry for CVE-2023-44487 (HTTP/2 Rapid Reset)
- CISA alert on the HTTP/2 Rapid Reset vulnerability (October 2023)
- Google Cloud, Cloudflare and AWS security blog posts on HTTP/2 Rapid Reset (October 2023)
- RFC 9113 — HTTP/2 (stream states, RST_STREAM and SETTINGS_MAX_CONCURRENT_STREAMS)
- nginx blog / security advisory on HTTP/2 Rapid Reset
- Go security announcement for net/http and golang.org/x/net/http2 (CVE-2023-39325)
- Microsoft Security Response Center guidance for CVE-2023-44487
- MITRE ATT&CK T1499.002 Service Exhaustion Flood
- NIST SP 800-53 Rev. 5 — SC-5 Denial-of-Service Protection, SI-2 Flaw Remediation
