# HTTP request smuggling

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Stored XSS](../08-web-application/04-stored-xss.md), [CORS misconfiguration](../08-web-application/20-cors-misconfiguration.md)
> **Standards:** CWE-444 (Inconsistent Interpretation of HTTP Requests) / CAPEC-33 (HTTP Request Smuggling) / MITRE ATT&CK T1190 (Exploit Public-Facing Application)

## 1. Summary

HTTP request smuggling exploits disagreement between front-end and back-end servers about where one request ends — typically `Content-Length` versus `Transfer-Encoding` — so an attacker can hide a request inside another. Because the hidden prefix is prepended to the next user's request on a shared back-end connection, it can poison responses, capture other users' data, or bypass front-end security controls. The control that matters most: reject (do not silently normalize) ambiguous or duplicate length headers at the edge, and keep every hop on consistent, current HTTP parsing — ideally HTTP/2 end-to-end.

## 2. How the attack works

Front-end and back-end servers disagree on where one request ends (Content-Length vs Transfer-Encoding), letting the attacker smuggle a hidden request.

The desync means a hidden request prefix is prepended to the next user's request, poisoning their response, capturing their data, or bypassing front-end security controls — a powerful multi-user attack.

Conceptually, the variants differ only in which hop honors which header:

- **CL.TE / TE.CL:** one hop uses `Content-Length`, the other uses `Transfer-Encoding: chunked`, so they compute different body boundaries.
- **TE.TE:** both support chunked encoding, but one is tricked into ignoring an obfuscated or malformed `Transfer-Encoding` header.
- **HTTP/2 downgrade (H2.CL / H2.TE):** a front end accepts HTTP/2 and rewrites to HTTP/1.1 for the back end, carrying over length headers the back end interprets differently.

The root cause is always parser inconsistency across hops combined with back-end connection reuse.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker sends request with ambiguous length headers"] --> A2["Front end parses one body boundary"]
    A2 --> A3["Back end parses a different boundary on a reused connection"]
    A3 --> A4["Leftover bytes become prefix of next user request"]
    A4 --> A5["Response poisoning, data capture, or front-end control bypass"]
    C1["Edge rejects CL plus TE, duplicate or invalid CL, malformed TE"] -.blocks.-> A1
    C2["ALB desync mitigation strictest and drop invalid header fields"] -.blocks.-> A2
    C3["HTTP/2 end-to-end and identical parsers on all hops"] -.blocks.-> A3
    C4["Disable back-end connection reuse for untrusted traffic"] -.blocks.-> A4
    C5["Back end enforces authz, not only the front end"] -.blocks.-> A5
    D1["Detect: ALB classification Ambiguous or Severe"] -.monitors.-> A1
    D2["Detect: WAF CRS 921xxx and 400 spikes"] -.monitors.-> A2
    D3["Detect: cross-user response mismatches"] -.monitors.-> A5
```

```mermaid
flowchart LR
    S1["Attacker request with conflicting length headers"] --> S2["Front-end proxy forwards as one request"]
    S2 --> S3["Back end keeps leftover bytes on shared connection"]
    V1["Next user sends normal request"] --> S4["Front end reuses same back-end connection"]
    S3 --> S4
    S4 --> S5["Victim receives response to smuggled prefix"]
```

## 4. Threat model

- **Preconditions:** a chain of at least two HTTP processors (CDN, load balancer, reverse proxy, WAF, app server) that parse framing differently; back-end connection reuse across users; HTTP/1.1 somewhere in the chain.
- **Assets at risk / impact:** other users' sessions and request data (cookies, credentials captured into stored content), cache integrity (poisoned responses served to many users), front-end access controls and WAF bypass, internal-only endpoints.
- **Affected environments:** CDNs, AWS ALB/ELB, nginx, HAProxy, Envoy, Apache httpd, Traefik, and application servers behind them; HTTP/2-to-HTTP/1.1 downgrading front ends; mixed-vendor proxy chains.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Reject requests with both CL and TE, duplicate/invalid CL, malformed TE | Prevent | P1 |
| AWS ALB | `routing.http.desync_mitigation_mode` = `strictest` (or `defensive`) | Prevent | P1 |
| AWS ALB | `routing.http.drop_invalid_header_fields.enabled` = `true` | Prevent | P1 |
| Apache httpd | `HttpProtocolOptions Strict` | Prevent | P1 |
| Platform | Keep nginx, HAProxy, Envoy, CDN versions current | Prevent | P1 |
| Architecture | HTTP/2 end-to-end, avoid downgrade, same proxy product/config on all hops | Prevent | P2 |
| Back end | Disable back-end connection reuse for untrusted traffic where feasible | Prevent | P3 |
| App | Enforce authorization on the back end, not only the front end | Prevent | P2 |
| Monitoring | ALB `classification`, WAF CRS 921xxx, 400 spikes | Detect | P2 |
| Operations | Purge caches and invalidate sessions playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every request path from client to application: CDN, WAF, load balancer, ingress controller, sidecar, app server, including protocol version at each hop.
- Record product and version of every hop; check vendor advisories for request-smuggling CVEs.
- Pull current ALB attributes with `aws elbv2 describe-load-balancer-attributes` and note any in `monitor` mode.
- Identify where back-end keep-alive and connection pooling are used, and where HTTP/2 is downgraded to HTTP/1.1.

### Phase 2 — Implement

1. At the edge, reject requests with both `Content-Length` and `Transfer-Encoding`, duplicate/invalid CL, or malformed TE (e.g., obfuscated values) rather than normalizing silently.
2. AWS ALB: set desync mitigation and drop invalid headers.

```bash
aws elbv2 modify-load-balancer-attributes --load-balancer-arn "$ALB_ARN" --attributes \
  Key=routing.http.desync_mitigation_mode,Value=strictest \
  Key=routing.http.drop_invalid_header_fields.enabled,Value=true
```

3. The same in Terraform for reproducibility.

```hcl
resource "aws_lb" "app" {
  name                       = "app-alb"
  load_balancer_type         = "application"
  desync_mitigation_mode     = "strictest"
  drop_invalid_header_fields = true
  subnets                    = var.public_subnets
  security_groups            = [aws_security_group.alb.id]
}
```

4. Apache: enable strict protocol parsing.

```apache
# httpd.conf - reject non-compliant request lines and headers
HttpProtocolOptions Strict
```

5. Keep nginx, HAProxy, Envoy, and CDN versions current since parsers were hardened after CVEs; subscribe to vendor security advisories.
6. Use HTTP/2 (or consistent HTTP/1.1) end-to-end and avoid HTTP/2-to-HTTP/1.1 downgrade where possible; ensure all hops use the same proxy product/config.
7. Where feasible disable back-end connection reuse for untrusted traffic (e.g., nginx without `keepalive` to the upstream), accepting the performance cost.

```nginx
upstream app_backend {
    server 10.0.1.10:8080;
    # no "keepalive" directive: one upstream connection per request
}
server {
    location / {
        proxy_pass http://app_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "close";
    }
}
```

8. Do not rely solely on the front end for access control: internal or admin paths must also be authorized by the back end.

### Phase 3 — Roll out

- **Pilot:** on ALB, start with `defensive` mode on one load balancer, review `classification` in access logs, then move to `strictest`.
- **Broad:** apply strict parsing on all edges via IaC; upgrade proxies on a fixed patch cadence.
- **Enforce:** add a policy check (for example AWS Config custom rule or Terraform policy) that fails if `desync_mitigation_mode` is not `strictest` or `defensive`.
- **Compatibility risks:** `strictest` and `HttpProtocolOptions Strict` can reject legacy or non-compliant clients and IoT devices; disabling keep-alive increases latency and back-end connection load. **Rollback:** revert the attribute to `defensive` (not `monitor`) and allowlist the specific client while it is fixed.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Map proxy chain and versions | Platform / SRE | S |
| ALB attributes via IaC | Cloud engineering | S |
| Apache/nginx/HAProxy/Envoy hardening and upgrades | Platform / SRE | M |
| HTTP/2 end-to-end migration | Platform + application teams | L |
| Back-end authorization review | Application developers | M |
| Detection rules and dashboards | Detection engineering | S |

## 7. Verification and testing

- `aws elbv2 describe-load-balancer-attributes` shows the settings.

```bash
aws elbv2 describe-load-balancer-attributes --load-balancer-arn "$ALB_ARN" \
  --query "Attributes[?Key=='routing.http.desync_mitigation_mode' || \
  Key=='routing.http.drop_invalid_header_fields.enabled']"
```

- Run an authorized request-smuggling check against staging with a DAST tool to confirm ambiguous requests are rejected (expect HTTP 400 at the edge).
- Confirm `apachectl -t -D DUMP_RUN_CFG` or config review shows `HttpProtocolOptions Strict`; confirm proxy versions against the patched baseline.
- Integration test in staging: send a request containing both CL and TE headers from a test harness and assert a 400 response and no back-end log entry.
- Re-test after every proxy upgrade or topology change.

## 8. Detection and monitoring

**Log sources:** ALB access logs (`classification`, `classification_reason` fields), WAF logs (OWASP CRS 921xxx HTTP protocol attack rules), CDN and proxy logs, application logs.

**Key signals:** ALB access-log `classification` values `Ambiguous`/`Severe` (with `classification_reason`); WAF CRS 921xxx hits; spikes of 400s at the edge; unexpected response mismatches between users (users reporting someone else's content, cache entries with mismatched content).

```sql
-- Amazon Athena over ALB access logs
SELECT client_ip, classification, classification_reason,
       count(*) AS hits, min(time) AS first_seen, max(time) AS last_seen
FROM alb_logs
WHERE classification IN ('Ambiguous', 'Severe')
  AND from_iso8601_timestamp(time) > current_timestamp - interval '1' hour
GROUP BY client_ip, classification, classification_reason
ORDER BY hits DESC;
```

**Expected false positives:** non-compliant legacy clients, health checkers, and authorized security scanners produce `Ambiguous` classifications and 921xxx hits; baseline these sources.

## 9. Incident response playbook

1. **Triage:** confirm desync indicators — `Severe` classifications, CRS 921xxx hits, and user reports of wrong responses; identify affected hops and time window.
2. **Contain:** set strict parsing at the edge immediately, block offending source IPs, and temporarily disable back-end connection reuse.
3. **Eradicate:** patch or reconfigure the inconsistent hop; align protocol versions; purge CDN and proxy caches that may hold poisoned responses.
4. **Recover:** invalidate sessions and rotate tokens for users whose requests transited the affected connections; review back-end logs for requests to internal-only paths.
5. **Lessons learned:** add the hop to the patch baseline, add IaC policy checks, and re-run authorized smuggling tests in staging.

## 10. Implementation checklist

- [ ] Map every hop in the request chain with product, version and protocol
- [ ] Reject requests with both CL and TE, duplicate/invalid CL, or malformed TE at the edge
- [ ] Set ALB `routing.http.desync_mitigation_mode` to `strictest` (or `defensive`)
- [ ] Set ALB `routing.http.drop_invalid_header_fields.enabled` to `true`
- [ ] Enable `HttpProtocolOptions Strict` on Apache httpd
- [ ] Patch nginx, HAProxy, Envoy and CDN configurations to current versions
- [ ] Use HTTP/2 end-to-end and avoid downgrade where possible
- [ ] Disable back-end connection reuse for untrusted traffic where feasible
- [ ] Enforce authorization on back ends, not only front ends
- [ ] Add IaC policy check for ALB desync settings
- [ ] Run authorized request-smuggling checks in staging after each change
- [ ] Alert on ALB `Ambiguous`/`Severe`, CRS 921xxx and 400 spikes
- [ ] Document cache purge and session invalidation steps in IR playbook

## 11. References

- OWASP Web Security Testing Guide — Testing for HTTP Splitting Smuggling
- MITRE CWE-444 and CAPEC-33
- AWS Elastic Load Balancing documentation — Application Load Balancer desync mitigation mode and access log entries
- Apache HTTP Server documentation — `HttpProtocolOptions` directive
- OWASP ModSecurity Core Rule Set — REQUEST-921 Protocol Attack rules
- IETF RFC 9112 — HTTP/1.1 (message body length rules)
- IETF RFC 9113 — HTTP/2
