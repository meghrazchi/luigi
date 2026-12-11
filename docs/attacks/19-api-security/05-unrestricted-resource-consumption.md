# Unrestricted resource consumption

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md), [GraphQL abuse (introspection, batching, depth)](../19-api-security/06-graphql-abuse-introspection-batching-depth.md), [Card testing and payment fraud](../29-business-logic-fraud/03-card-testing-and-payment-fraud.md)
> **Standards:** CWE-770 / CWE-400 / MITRE ATT&CK T1499.003 / OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption

## 1. Summary

Unrestricted resource consumption covers APIs that let a caller consume unbounded CPU, memory, storage, bandwidth, downstream calls or paid third-party services, because limits on request rate, payload size, page size, execution time or cost are missing. The result ranges from denial of service to large cloud or SMS/email bills ("denial of wallet") and abuse of sensitive business flows. The control that matters most is a layered set of explicit limits — per-caller rate and quota at the gateway plus hard size, time and cost limits in each operation.

## 2. How the attack works

Every API operation costs something: database work, image processing, outbound calls, SMS, LLM tokens, storage. If nothing caps how much one caller can trigger, a single client (or a cheap botnet) can drive the cost far beyond what the service or the budget can absorb. Unlike volumetric DDoS, the traffic can be low-volume and look valid.

In depth:
- **Missing rate limits and quotas.** Endpoints accept unlimited requests per caller, so automated clients repeat expensive operations or brute-force codes and identifiers.
- **Unbounded inputs.** Large request bodies, huge uploads, enormous arrays, or `limit=1000000` page sizes force the server to allocate memory or return massive result sets.
- **Expensive operations.** Report generation, full-text search, image/video transcoding, archive extraction, regex evaluation or LLM calls cost far more than a normal request.
- **Paid downstream services.** Endpoints that send SMS, email or voice OTPs, or call metered third-party APIs, can be abused to run up charges (SMS pumping / toll fraud) or to spam victims.
- **Batch and amplification.** One request that fans out to many backend calls (batch endpoints, GraphQL aliases, webhooks to many subscribers) multiplies the cost of each call.
- **Serverless "denial of wallet".** Autoscaling absorbs the load, so availability stays up while the bill grows; concurrency and budget limits are the only brake.

OWASP separately lists "unrestricted access to sensitive business flows" (API6), where the abuse is automated use of a legitimate flow (buying stock, creating accounts, posting comments); the same rate and quota controls are part of the defense.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Automated client or botnet"] --> B["High request rate to API"]
    B --> C["Oversized payloads or page sizes"]
    C --> D["Expensive work or paid downstream calls"]
    D --> E["Exhausted CPU, memory, DB or budget"]
    E --> F["Outage or large bill"]
    G["Gateway rate limits and quotas per key and user"] -.blocks.-> B
    S["Body size, array length and page size limits"] -.blocks.-> C
    T["Timeouts, job queues and per-operation cost limits"] -.blocks.-> D
    P["Spend caps and provider-side limits for SMS and APIs"] -.blocks.-> E
    B --> D1["429 rate and per-caller request anomalies"]
    E --> D2["Cost and saturation alerts"]
```

## 4. Threat model

- **Preconditions:** API operations lack rate, size, time or cost limits; expensive or metered work is triggered synchronously per request; the attacker can send requests anonymously or with cheaply obtained accounts or keys.
- **Assets at risk / impact:** availability of the API and shared back ends, cloud and third-party spend, deliverability and reputation of SMS/email sender IDs, and fairness of business flows (inventory, promotions).
- **Affected environments:** public and partner APIs, mobile back ends, serverless functions, OTP and notification endpoints, upload and media processing pipelines, search and reporting endpoints, LLM-backed APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Gateway | Per-key, per-user and per-IP rate limits and daily quotas | Prevent | P1 |
| Gateway / server | Maximum request body size and header size | Prevent | P1 |
| Code | Validated page size, array length, string length and upload size limits | Prevent | P1 |
| Code | Timeouts on queries, outbound calls and processing jobs | Prevent | P1 |
| Architecture | Expensive work moved to queues with bounded concurrency | Prevent | P2 |
| Business | Per-user and global caps on SMS, email and metered API usage | Prevent | P1 |
| Cloud | Serverless concurrency limits and budget alerts | Prevent/Detect | P2 |
| Bot management | Bot detection or proof-of-work on sensitive flows | Prevent | P2 |
| Monitoring | Saturation, 429 rate and cost-anomaly alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- For each operation, record the resources it consumes (DB, CPU, memory, storage, outbound calls, paid services) and an estimated unit cost.
- Check gateway configuration for rate limits, quotas and body size limits per route and per consumer.
- Find unbounded parameters: `limit`, `pageSize`, array inputs, file uploads, search query length, date ranges.
- List endpoints that trigger paid services (SMS, voice, email, third-party data, LLMs) and whether per-user and global caps exist.
- Review serverless concurrency settings and cloud budget alerts.

### Phase 2 — Implement

1. **Rate-limit and quota at the gateway** per authenticated principal and per API key, with a looser per-IP limit for anonymous traffic. Example for NGINX:

```nginx
limit_req_zone $http_authorization zone=per_token:20m rate=10r/s;
limit_req_zone $binary_remote_addr zone=per_ip:20m rate=5r/s;

server {
    client_max_body_size 1m;
    location /api/ {
        limit_req zone=per_token burst=20 nodelay;
        limit_req zone=per_ip burst=10 nodelay;
        limit_req_status 429;
        proxy_read_timeout 15s;
        proxy_pass http://api_backend;
    }
}
```

Managed gateways have equivalents (AWS API Gateway usage plans and throttling, Azure API Management `rate-limit-by-key` and `quota-by-key` policies, Kong rate-limiting plugin).

2. **Validate size and shape** of every input: cap page size, array lengths, string lengths and upload sizes in schemas and code.

```python
from pydantic import BaseModel, Field, conlist

class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    page_size: int = Field(default=25, ge=1, le=100)
    filters: conlist(str, max_length=20) = []
```

3. **Bound execution time.** Set statement timeouts on database sessions (for example PostgreSQL `statement_timeout`), timeouts on all outbound HTTP clients, and maximum durations on jobs.
4. **Queue expensive work.** Move reports, media processing and bulk exports to asynchronous jobs with bounded worker concurrency and per-user job limits.
5. **Cap paid actions.** Limit OTP/SMS sends per phone number, per account and per destination country per hour; set global daily spend caps and enable the provider's fraud protections (for example geographic permissions for SMS). Do the same for LLM tokens and metered third-party calls.
6. **Limit serverless blast radius.** Set reserved or maximum concurrency per function and cloud budget alerts with automated notification.

```bash
# AWS Lambda: cap concurrency for an expensive function
aws lambda put-function-concurrency \
  --function-name report-generator \
  --reserved-concurrent-executions 20
```

7. **Return `429 Too Many Requests` with `Retry-After`** so well-behaved clients back off, and document limits for API consumers.
8. **Protect sensitive business flows** (sign-up, checkout, OTP) with bot detection, device signals or step-up challenges in addition to rate limits.

### Phase 3 — Roll out

- **Pilot:** deploy limits in log-only or high-threshold mode; measure real per-caller usage percentiles for two to four weeks.
- **Broad:** set limits at roughly the observed 99th percentile plus headroom; publish limits to API consumers; tier limits by plan.
- **Enforce:** switch to blocking, add caps on paid services and concurrency, and make limit configuration part of the route definition review.
- **Compatibility risks:** bulk integrations, mobile clients behind carrier NAT (shared IPs), and batch jobs can hit per-IP limits. **Rollback:** raise thresholds per consumer key rather than disabling limits globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Cost and resource inventory per operation | API owners | M |
| Gateway rate limits, quotas and body limits | API platform team | M |
| Input size and pagination limits | Application developers | M |
| Timeouts and async job queues | Application developers / SRE | M |
| SMS, email and metered-service caps | Product / platform team | S |
| Concurrency limits and budget alerts | Cloud platform / FinOps | S |
| Saturation and cost monitoring | SRE / SOC | S |

## 7. Verification and testing

- **Configuration checks:** export gateway policies and confirm every public route has a rate limit, quota and body size limit.
- **Load tests (authorized, staging):** run a controlled load test (for example k6 or Gatling) exceeding the configured rate and confirm 429 responses with `Retry-After`, stable latency for other consumers, and no back-end saturation.
- **Unit tests:** assert that oversized `page_size`, arrays and strings are rejected with 400/422.

```python
def test_page_size_capped(client, token):
    r = client.get("/api/search?query=a&page_size=100000", headers=auth(token))
    assert r.status_code == 422
```

- **Paid-service caps:** in a test environment with the provider's test mode, confirm that the per-number and global OTP caps trigger and that alerts fire.
- **Cloud limits:** verify concurrency settings and budget alerts via CLI or console.

## 8. Detection and monitoring

**Log sources:** API gateway logs and metrics, application performance monitoring, database metrics, cloud billing and cost-anomaly alerts, SMS/email provider usage dashboards.

**Key signals:**
- Rising 429 counts for a consumer, or a consumer consistently near its limit.
- Saturation indicators: CPU, memory, DB connections, queue depth, p95 latency.
- Unusual SMS volume to new destination countries or premium-rate prefixes.
- Cost anomalies on serverless, egress or third-party usage.

```kql
// Placeholder table: ApiGatewayLogs
ApiGatewayLogs
| where TimeGenerated > ago(15m)
| summarize Requests = count(), Throttled = countif(StatusCode == 429),
            AvgBytes = avg(RequestBytes) by ConsumerKey, bin(TimeGenerated, 1m)
| where Requests > 1000 or Throttled > 100
```

**Expected false positives:** product launches, marketing campaigns, batch partners, and retry storms caused by client bugs; correlate with release and campaign calendars.

## 9. Incident response playbook

1. **Triage:** identify the saturated resource or cost driver and the top consumers (key, user, IP, ASN) and operations involved.
2. **Contain:** tighten limits for the offending consumers, block abusive keys or networks, pause the paid service for affected destinations, and enable stricter bot challenges.
3. **Scope:** quantify the cost incurred, records or messages generated, and any secondary abuse (spam sent, codes brute-forced).
4. **Eradicate:** add the missing limits (size, time, quota, spend) to the affected operation and similar ones.
5. **Recover:** scale back to normal, drain queues, and work with providers on disputed charges (for example SMS pumping refunds).
6. **Lessons learned:** add the operation's cost to the inventory and require limits in the route-definition template.

## 10. Implementation checklist

- [ ] Per-key, per-user and per-IP rate limits on all public routes
- [ ] Daily or monthly quotas per consumer tier
- [ ] Request body and header size limits at the edge
- [ ] Page size, array, string and upload size limits validated in code
- [ ] Database statement timeouts and outbound HTTP timeouts set
- [ ] Expensive operations run as bounded asynchronous jobs
- [ ] Per-number, per-account and global caps on SMS, email and metered APIs
- [ ] Serverless concurrency limits and cloud budget alerts configured
- [ ] 429 responses include `Retry-After`; limits documented for consumers
- [ ] Alerts on 429 spikes, saturation and cost anomalies
- [ ] Authorized load test verifies limits before release

## 11. References

- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption
- OWASP API Security Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows
- OWASP Denial of Service Cheat Sheet
- OWASP Automated Threats to Web Applications (OAT) handbook
- MITRE CWE-770: Allocation of Resources Without Limits or Throttling
- IETF RFC 6585 — Additional HTTP Status Codes (429 Too Many Requests)
- NGINX documentation — ngx_http_limit_req_module
- AWS API Gateway documentation — Throttling and usage plans
