# HTTP application-layer flood

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** High · **Related:** [Slowloris (slow DoS)](../16-denial-of-service/01-slowloris-slow-dos.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [HTTP/2 rapid reset](../16-denial-of-service/06-http-2-rapid-reset.md), [Volumetric DDoS](../10-network/09-volumetric-ddos.md), [SYN flood](../10-network/08-syn-flood.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-400 / CWE-770 / MITRE ATT&CK T1499.002, T1499.003 / CAPEC-125 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption

## 1. Summary

An HTTP application-layer (layer 7) flood sends large numbers of well-formed HTTP requests that look like real traffic, aiming to exhaust web servers, application workers, caches or databases rather than network bandwidth. Because each request completes a TCP and TLS handshake and is syntactically valid, network-layer DDoS protection does not see it, and a modest request rate against an expensive endpoint (search, login, report generation) can take a site down. The control that matters most is an always-on edge layer (CDN or cloud WAF) with per-client rate-based rules and bot management, backed by caching and per-endpoint limits at the origin so that origin capacity is never exposed directly.

## 2. How the attack works

The attacker, usually controlling a botnet, rented proxy network or compromised cloud instances, issues a high volume of legitimate-looking HTTP GET or POST requests to a target site. The goal is to consume the most expensive resource behind the request: application worker threads, database connections, CPU for rendering, or upstream API quotas.

In depth:
- **GET floods on cacheable content** mainly stress the CDN and origin bandwidth; they are usually absorbed if caching works.
- **Cache-busting floods** add random query strings or headers so each request misses the cache and reaches the origin.
- **Expensive-endpoint floods** target search, login, checkout, PDF/report generation or GraphQL queries, where one request costs the server far more than it costs the client (an asymmetric workload).
- **POST floods** send form or API bodies that force parsing, validation and database writes.
- **Low-and-slow distributed floods** spread traffic across tens of thousands of residential IPs so each source stays under naive per-IP thresholds.
- **Browser-emulating bots** run headless browsers, execute JavaScript and rotate user agents and TLS fingerprints to defeat simple challenges.

Why it matters: layer 7 attacks have grown in size every year, and large public reports from CDN and cloud providers routinely describe floods of millions of requests per second. Unlike volumetric attacks, a few thousand requests per second against an uncached, database-heavy endpoint is often enough to cause an outage, and the traffic is hard to distinguish from a flash crowd (a marketing launch or news spike). Attacks are frequently paired with extortion demands (ransom DDoS) or used as a smokescreen for other intrusion activity.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Botnet or proxy network"] --> B["High rate of valid HTTP requests"]
    B --> C["Edge or CDN"]
    C --> D["Cache miss or uncacheable endpoint"]
    D --> E["Origin web and app workers"]
    E --> F["Database and backend services"]
    F --> G["Saturation and outage"]
    R["Rate-based WAF rules per IP and per key"] -.blocks.-> B
    BM["Bot management and challenges"] -.blocks.-> B
    CA["Cache rules and query string normalization"] -.blocks.-> D
    OL["Origin locked to edge IP ranges"] -.blocks.-> E
    QL["Per-endpoint concurrency limits and queues"] -.blocks.-> F
    AS["Autoscaling with cost caps"] -.blocks.-> G
    C --> D1["Edge request rate and 429 spikes"]
    E --> D2["Origin latency and 5xx alerts"]
```

## 4. Threat model

- **Preconditions:** the site is reachable from the internet; expensive endpoints are uncached or unauthenticated; the origin can be reached directly or has limited headroom; no per-client limits exist at the edge or application.
- **Assets at risk / impact:** availability of customer-facing services and APIs, revenue during outages, cloud spend (autoscaling and egress costs, sometimes called "denial of wallet"), downstream dependencies (payment or SMS providers called per request), and SOC attention during concurrent intrusions.
- **Affected environments:** any public web application or API — nginx, Apache httpd, IIS, Node.js, Java and .NET app servers, serverless HTTP functions, GraphQL gateways, and API gateways (AWS API Gateway, Azure API Management, Kong).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Always-on CDN / DDoS protection (Cloudflare, AWS Shield with CloudFront, Azure Front Door, Akamai) | Prevent | P1 |
| Edge | Rate-based WAF rules per IP, per session and per API key | Prevent | P1 |
| Edge | Bot management, JavaScript or managed challenges for suspicious clients | Prevent | P1 |
| Network | Origin accepts traffic only from edge IP ranges or via authenticated tunnel | Prevent | P1 |
| Cache | Cache static and semi-static content; normalize or ignore unused query strings | Prevent | P2 |
| Application | Per-endpoint rate limits, request timeouts and concurrency caps | Prevent | P1 |
| Application | Graceful degradation: queues, circuit breakers, feature flags to disable heavy features | Respond | P2 |
| Platform | Autoscaling with budget alarms and maximum-instance caps | Prevent | P2 |
| Monitoring | Request-rate, error-rate and latency baselines with alerts | Detect | P1 |
| Response | DDoS runbook with provider escalation contacts and pre-built emergency rules | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every internet-facing hostname and confirm whether it is fronted by a CDN/WAF; check DNS history and certificate transparency logs for origin IPs that are still publicly reachable.
- Identify expensive endpoints: profile p95 latency and DB queries per route; flag search, login, password reset, export, GraphQL and any route calling paid third-party APIs.
- Review cache hit ratio per path and which query parameters vary the cache key.
- Record current capacity: max requests per second the origin handles before latency degrades (from load tests in staging).
- Check whether your cloud provider's advanced DDoS tier (AWS Shield Advanced, Azure DDoS Protection, Google Cloud Armor Enterprise) is enabled and whether the provider's response team can be engaged.

### Phase 2 — Implement

1. **Put every public hostname behind the edge** and enable the provider's DDoS protection and managed WAF rule sets.
2. **Lock the origin** so only the edge can reach it (security groups limited to the CDN's published IP ranges, AWS managed prefix list for CloudFront, Cloudflare Tunnel or authenticated origin pulls).
3. **Add rate-based rules.** Example AWS WAF rate-based rule in Terraform, scoped to a login path:

```hcl
rule {
  name     = "login-rate-limit"
  priority = 10
  action { block {} }
  statement {
    rate_based_statement {
      limit              = 300          # requests per evaluation window per IP
      aggregate_key_type = "IP"
      scope_down_statement {
        byte_match_statement {
          search_string         = "/login"
          positional_constraint = "STARTS_WITH"
          field_to_match { uri_path {} }
          text_transformation {
            priority = 0
            type     = "LOWERCASE"
          }
        }
      }
    }
  }
  # visibility_config block (CloudWatch metrics) omitted for brevity
}
```

4. **Rate-limit at the origin proxy** as a second layer using nginx `limit_req` and `limit_conn`:

```nginx
limit_req_zone  $binary_remote_addr zone=perip:20m rate=20r/s;
limit_req_zone  $binary_remote_addr zone=search:10m rate=2r/s;
limit_conn_zone $binary_remote_addr zone=conn:10m;

server {
    limit_conn conn 50;
    limit_req_status 429;
    location / {
        limit_req zone=perip burst=40 nodelay;
    }
    location /search {
        limit_req zone=search burst=5;
    }
}
```

Use the real client IP from the CDN header via the `ngx_http_realip_module` (`set_real_ip_from` the CDN ranges and `real_ip_header`), otherwise every request appears to come from the CDN.

5. **Application-level limits** keyed on user or API key, not only IP. Example with Express and `express-rate-limit`:

```javascript
const rateLimit = require("express-rate-limit");

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,                         // per key per minute
  standardHeaders: "draft-7",
  legacyHeaders: false,
  keyGenerator: (req) => req.user?.id ?? req.ip,
});

app.get("/api/search", searchLimiter, searchHandler);
```

6. **Improve caching:** cache anonymous pages at the edge, ignore unknown query strings in the cache key, and use `stale-while-revalidate` / `stale-if-error` so the edge can keep serving during origin trouble.
7. **Bound expensive work:** timeouts on DB queries, maximum page sizes, GraphQL depth and cost limits, and a worker-pool or queue for exports so floods queue rather than exhaust workers.
8. **Bot management:** enable managed challenges for high-risk paths and for clients with bot scores or known-bad reputation; keep API clients on API keys rather than challenges.
9. **Autoscaling guardrails:** set maximum instance counts and billing alerts so an attack cannot generate unbounded cost.
10. **Prepare emergency controls:** pre-built but disabled WAF rules (geo challenge, "under attack" mode, path block) that on-call staff can toggle.

### Phase 3 — Roll out

- **Pilot:** run new rate-based rules in count/log mode for one to two weeks and compare against normal peak traffic, including known partners and monitoring probes.
- **Broad:** switch rules to block or challenge per path, starting with login and search; lock origins one hostname at a time.
- **Enforce:** make edge fronting and origin lockdown a deployment requirement checked in IaC review; run an annual authorized load or DDoS simulation with the provider's approval.
- **Compatibility risks:** shared NAT and carrier-grade NAT users can share an IP and hit per-IP limits; mobile apps and API partners may fail challenges. **Rollback:** keep rules versioned in IaC and revert to count mode; maintain allowlists for partner IP ranges.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Edge onboarding and origin lockdown | Platform / network team | M |
| WAF rate-based rules and bot management | Security engineering | M |
| Application rate limits and timeouts | Application developers | M |
| Caching improvements | Platform / web developers | S |
| Monitoring and alerting | SRE / SOC | S |
| DDoS runbook and provider escalation | SRE / incident management | S |

## 7. Verification and testing

- **Origin lockdown:** from a host outside the edge, a connection to the origin IP on 80/443 must time out or be refused; automate this check in a scheduled job.
- **Rate rules:** in staging, run an authorized load test (for example k6 or Locust) against a test path and confirm the edge returns 429 or a challenge above the configured threshold and that metrics increment.
- **Application limits:** integration tests asserting the limiter returns HTTP 429 with a `RateLimit` or `Retry-After` header after N requests.

```javascript
test("search is rate limited", async () => {
  for (let i = 0; i < 30; i++) await request(app).get("/api/search?q=a");
  const res = await request(app).get("/api/search?q=a");
  expect(res.status).toBe(429);
});
```

- **Cache:** confirm cache hit ratio for anonymous pages and that random query strings do not create cache misses on paths configured to ignore them.
- **Capacity:** load test to known limits before and after changes; record the threshold in the runbook.
- **Provider drill:** some providers require prior notice for DDoS simulations; only test with approval and through authorized vendors.

## 8. Detection and monitoring

**Log sources:** CDN/WAF logs (AWS WAF logs, CloudFront logs, Cloudflare logs, Azure Front Door logs), load balancer access logs, web server access logs, APM latency and error metrics, cloud billing alerts.

**Key signals:**
- Requests per second per host or path far above baseline; sudden growth in distinct client IPs or ASNs.
- Rising 429/403 from rate rules, or rising origin 5xx and p95 latency.
- Cache hit ratio drop with many unique query strings on the same path.
- Concentration of uncommon user agents, TLS fingerprints or source countries.

```kql
// Azure Front Door / Application Gateway access logs (table name is a placeholder for your workspace)
AzureDiagnostics
| where Category in ("FrontDoorAccessLog", "ApplicationGatewayAccessLog")
| summarize Requests = count(), Clients = dcount(clientIp_s)
    by bin(TimeGenerated, 1m), requestUri_s
| where Requests > 5000   // tune to 5x normal peak per path
| order by TimeGenerated desc
```

**Expected false positives:** marketing campaigns, product launches and news-driven flash crowds, partner batch integrations, search engine crawlers, and load tests that were not announced.

## 9. Incident response playbook

1. **Triage:** confirm user impact (error rates, latency), identify the targeted hostnames and paths, and rule out a flash crowd or a bad deployment.
2. **Contain:** enable emergency WAF rules (challenge or block for the targeted path, tighter rate limits, geo or ASN challenge); turn on the provider's "under attack" mode; disable non-essential expensive features via feature flags.
3. **Escalate:** engage the CDN or cloud DDoS response team (for example the AWS Shield Response Team with Shield Advanced) with traffic samples.
4. **Protect the origin:** verify it is not being hit directly; if it is, rotate origin IPs and enforce edge-only access.
5. **Eradicate:** convert temporary signatures (header patterns, fingerprints) into durable rules; fix any endpoint that proved disproportionately expensive.
6. **Recover:** relax emergency rules gradually while watching error rates; review cloud cost impact and request credits where the provider offers DDoS cost protection.
7. **Lessons learned:** record peak rates, which controls worked, time to mitigate; check for parallel intrusion activity, since floods can be a distraction; update thresholds and the runbook.

## 10. Implementation checklist

- [ ] Every public hostname is fronted by a CDN/WAF with DDoS protection
- [ ] Origin reachable only from edge IP ranges or an authenticated tunnel
- [ ] Rate-based WAF rules on login, search and other expensive paths
- [ ] Bot management or managed challenge on high-risk paths
- [ ] nginx or proxy `limit_req` / `limit_conn` with real client IP configured
- [ ] Application limits keyed on user or API key returning 429
- [ ] Cache rules ignore unused query strings; stale-if-error enabled
- [ ] Query timeouts, page-size caps and GraphQL cost limits
- [ ] Autoscaling maximums and billing alerts configured
- [ ] Alerts on request-rate, 5xx and latency anomalies per path
- [ ] Pre-built emergency WAF rules and provider escalation contacts in the runbook
- [ ] Origin-exposure check runs on a schedule

## 11. References

- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption
- OWASP Denial of Service Cheat Sheet
- MITRE ATT&CK T1499 Endpoint Denial of Service (T1499.002 Service Exhaustion Flood, T1499.003 Application Exhaustion Flood)
- AWS Best Practices for DDoS Resiliency (whitepaper) and AWS WAF rate-based rules documentation
- Azure DDoS Protection and Azure Front Door WAF documentation
- Cloudflare Learning Center — Application layer DDoS attack
- nginx documentation: ngx_http_limit_req_module, ngx_http_limit_conn_module, ngx_http_realip_module
- CISA / FBI / MS-ISAC guide "Understanding and Responding to Distributed Denial-of-Service Attacks"
- NIST SP 800-53 Rev. 5 — SC-5 Denial-of-Service Protection
