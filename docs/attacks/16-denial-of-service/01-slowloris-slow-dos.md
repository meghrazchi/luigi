# Slowloris (slow DoS)

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [SYN flood](../10-network/08-syn-flood.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md)
> **Standards:** CWE-400 / CWE-770 / MITRE ATT&CK T1499 / CAPEC-469

## 1. Summary

Slowloris and related slow-HTTP attacks hold many server connections open by sending requests very slowly and never completing them, exhausting the connection or worker pool with almost no bandwidth. Thread- or process-per-connection servers are most affected; a single host can take a site offline. The most important control is a buffering reverse proxy or event-driven front end with short header/body timeouts and per-IP connection limits.

## 2. How the attack works

Many slow, incomplete HTTP requests hold server connections open with minimal bandwidth. By trickling headers (or a request body, or reading responses very slowly) and never finishing requests, a single host ties up all available connection slots on a thread-per-connection server, denying service cheaply.

Because each connection looks like a legitimate, if slow, client and total traffic volume is tiny, volumetric DDoS protections and simple request-rate limits often do not trigger. The tell-tale signal is many connections in the reading state while the completed-request rate stays flat.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker opens many connections"] --> A2["Sends partial headers or body very slowly"]
    A2 --> A3["Server worker waits per connection"]
    A3 --> A4["Connection or worker pool exhausted"]
    A4 --> A5["Legitimate users refused"]
    C1["Per-IP connection limit"] -.blocks.-> A1
    C2["Short header and body timeouts, minimum data rate"] -.blocks.-> A2
    C3["Buffering reverse proxy or CDN forwards only complete requests"] -.blocks.-> A3
    C4["Event-driven server or MPM"] -.blocks.-> A4
    D1["Detect: Reading connections rise while request rate flat, 408 spikes"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** HTTP server with a bounded pool of per-connection workers, long default timeouts, no per-IP connection caps, and no buffering proxy in front.
- **Assets at risk / impact:** Availability of the web application and anything behind the exhausted server; potential cascading failures in dependent services.
- **Affected environments:** Apache httpd with prefork/worker MPM, older Java servlet containers with blocking connectors, embedded web servers in appliances and IoT, origins exposed directly without CDN/LB.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Buffering reverse proxy/CDN/managed LB in front of origins | Prevent | P1 |
| Web server | Short `client_header_timeout`, `client_body_timeout`, `send_timeout`, `keepalive_timeout` | Prevent | P1 |
| Web server | `mod_reqtimeout` with MinRate (Apache) | Prevent | P1 |
| Web server | Per-IP connection limit (`limit_conn`, `mod_qos`) | Prevent | P1 |
| Web server | Event-driven server or Apache `event` MPM | Prevent | P2 |
| Edge | Per-IP rate limiting (`limit_req`, AWS WAF rate-based rules) | Prevent | P2 |
| Network | Origin only accepts traffic from CDN/LB ranges | Prevent | P2 |
| Monitoring | Connection-state and 408 alerting | Detect | P1 |
| Process | DDoS runbook with provider escalation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory HTTP endpoints and whether each sits behind a CDN/LB or is directly exposed.
- Record server type, MPM/connector model, worker/connection limits, and current timeouts (`nginx -T`, `apachectl -V`, `apachectl -M`).
- Check whether origins accept traffic from arbitrary sources.

### Phase 2 — Implement

1. **nginx.** Set short `client_header_timeout`, `client_body_timeout`, `send_timeout`, `keepalive_timeout`, and cap concurrent connections per IP with `limit_conn_zone` / `limit_conn`.

```nginx
limit_conn_zone $binary_remote_addr zone=perip:10m;
server {
  client_header_timeout 10s;
  client_body_timeout   10s;
  keepalive_timeout     15s;
  send_timeout          10s;
  limit_conn perip 20;
}
```

2. **Apache.** Enable `mod_reqtimeout`, use the `event` MPM, and consider `mod_qos` per-IP limits.

```apache
LoadModule reqtimeout_module modules/mod_reqtimeout.so
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
# Use event MPM (Debian/Ubuntu: a2dismod mpm_prefork && a2enmod mpm_event)
KeepAliveTimeout 5
```

3. **Buffering front end.** Front origins with a buffering reverse proxy/CDN or managed LB (CloudFront, Cloudflare, AWS ALB, Azure Front Door) that only forwards complete requests; restrict origin security groups/firewalls to the provider's ranges.
4. **Rate limiting.** Add per-IP rate limiting (`limit_req`, AWS WAF rate-based rules).

```nginx
limit_req_zone $binary_remote_addr zone=req_perip:10m rate=20r/s;
server {
  location / {
    limit_req zone=req_perip burst=40 nodelay;
    limit_req_status 429;
  }
}
```

5. **Capacity headroom.** Size `worker_connections` / `MaxRequestWorkers` with headroom and raise OS file-descriptor limits (`LimitNOFILE` in systemd units) so limits, not crashes, govern behaviour.

### Phase 3 — Roll out

- **Pilot:** Apply timeouts and connection limits to staging and one production node; watch 408 counts and client errors.
- **Broad:** Roll via config management; put remaining directly-exposed origins behind CDN/LB.
- **Enforce:** CI config-audit check fails builds missing required directives.
- **Compatibility risks:** Slow mobile clients or large uploads hitting body timeouts (tune per location); corporate NATs hitting per-IP connection limits (use `$http_x_forwarded_for` carefully only from trusted proxies); long-polling/WebSocket endpoints needing separate timeouts.
- **Rollback:** Raise limits via config reload (`nginx -s reload`, `apachectl graceful`).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Timeout and connection-limit config | Web platform team | S |
| CDN/LB fronting and origin lock-down | Infrastructure / edge | M |
| MPM / server migration | Web platform team | M |
| CI config audit | DevOps | S |
| Monitoring and alerts | SRE / SOC | S |

## 7. Verification and testing

- `nginx -T | grep -E 'timeout|limit_conn'` or `apachectl -M | grep reqtimeout` shows the directives active; a config-audit check in CI enforces them.
- `apachectl -V | grep -i mpm` reports `event`.
- In an isolated test environment, an authorized, in-scope slow-HTTP test confirms connections are closed at the configured timeout and the service remains available.
- Confirm origin rejects direct connections not from CDN/LB ranges.

## 8. Detection and monitoring

**Log sources:** nginx `stub_status` / Apache `server-status`, access and error logs, LB/CDN metrics, host connection metrics (`ss -s`).

**Key signals:** nginx "Reading" connections or Apache `server-status` "R" slots climbing while request rate stays flat; spikes in 408 responses; `limiting connections by zone` error-log entries; many connections per source IP.

```text
Alert condition (Prometheus, nginx exporter):
  nginx_connections_reading > 0.5 * nginx_connections_active
  AND rate(nginx_http_requests_total[5m]) has not increased by more than 10 percent
  for 5m
```

**Expected false positives:** large legitimate uploads over slow links, mobile clients on poor networks, misbehaving health checkers.

## 9. Incident response playbook

1. **Triage:** Confirm connection-state pattern and identify top source IPs/ASNs holding connections.
2. **Contain:** Lower timeouts and per-IP connection limits; block top sources at edge/firewall; enable CDN "under attack" or challenge mode.
3. **Eradicate:** Put the targeted origin behind a buffering proxy permanently; lock origin to provider ranges.
4. **Recover:** Gradually relax emergency limits; verify user-facing latency and error rates.
5. **Lessons learned:** Add missing directives to the baseline config; update capacity alerts.

## 10. Implementation checklist

- [ ] Inventory of HTTP origins and their front-end protection
- [ ] Header/body/send/keepalive timeouts configured
- [ ] Apache `mod_reqtimeout` with MinRate enabled
- [ ] Per-IP connection limits configured
- [ ] Event-driven server or `event` MPM
- [ ] Per-IP request rate limits returning 429
- [ ] Origins behind buffering CDN/LB and locked to its ranges
- [ ] File-descriptor and worker limits sized with headroom
- [ ] CI config-audit check for required directives
- [ ] Alerts on reading-state connections and 408 spikes
- [ ] DoS runbook with provider escalation contacts

## 11. References

- nginx documentation: `ngx_http_core_module`, `ngx_http_limit_conn_module`, `ngx_http_limit_req_module`
- Apache HTTP Server documentation: `mod_reqtimeout`, event MPM
- CIS Apache HTTP Server Benchmark and CIS NGINX Benchmark
- AWS Best Practices for DDoS Resiliency whitepaper
- OWASP Denial of Service Cheat Sheet
- CAPEC-469 HTTP DoS
