# Unsafe consumption of third-party APIs

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [SQL injection](../08-web-application/01-sql-injection.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [Webhook spoofing and abuse](../19-api-security/09-webhook-spoofing-and-abuse.md)
> **Standards:** CWE-20 / CWE-295 / CWE-918 / OWASP API Security Top 10 2023 API10 Unsafe Consumption of APIs

## 1. Summary

Unsafe consumption of APIs happens when an application trusts data and behavior from third-party or partner APIs more than it trusts user input: it skips validation, follows redirects blindly, disables TLS verification, or passes the responses straight into queries, templates or business decisions. If the provider is compromised, spoofed or simply misbehaves, that trust turns the integration into an injection, SSRF, data-integrity or availability problem inside your system. The control that matters most is treating every external API response as untrusted input — validated against a strict schema, over verified TLS, with bounded size, time and redirects — and limiting what the integration is allowed to do.

## 2. How the attack works

Developers tend to validate what users send but accept what "our payment provider", "the address service" or "the partner feed" returns. Attackers target the weakest link: compromising or impersonating the provider, tampering with traffic, or placing malicious content in the provider's data that your system later consumes.

In depth:
- **Injection via third-party data.** A business-directory or enrichment API returns a company name containing SQL, script or template syntax; your system stores it and later renders or queries it unsafely (second-order injection or stored XSS).
- **Redirect following.** The integration client follows HTTP redirects automatically, so a compromised or malicious endpoint can redirect requests (with credentials or sensitive payloads) to an attacker host or to internal addresses (SSRF).
- **Transport trust failures.** TLS verification disabled "temporarily", outdated trust stores, or plain HTTP to partners allow interception and response tampering.
- **Unbounded responses and timeouts.** A slow or huge response ties up threads, memory and connection pools, cascading into an outage of your own service.
- **Over-trusted business data.** Prices, KYC results, exchange rates or fraud scores from an external service are applied without sanity checks, so a manipulated value directly changes financial outcomes.
- **Excessive data sharing outward.** The integration sends more of your users' data than the provider needs, multiplying impact if the provider is breached.
- **Why it matters.** Supply-chain and partner compromises are increasingly common; when a provider is breached, every consumer that trusted it blindly inherits the compromise.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Third-party API compromised, spoofed or misbehaving"] --> B["Returns malicious, oversized or redirecting response"]
    B --> C["Consumer trusts response without validation"]
    C --> D["Data passed to queries, templates or decisions"]
    D --> E["Injection, SSRF, fraud or outage in consumer"]
    T["Verified TLS and pinned provider hosts"] -.blocks.-> B
    R["No automatic redirects, host allowlist"] -.blocks.-> B
    V["Strict schema validation and sanity bounds"] -.blocks.-> C
    O["Output encoding and parameterized queries"] -.blocks.-> D
    L["Timeouts, size limits and circuit breakers"] -.blocks.-> E
    C --> D1["Schema validation failure metrics"]
    E --> D2["Integration error and latency alerts"]
```

## 4. Threat model

- **Preconditions:** the application calls external APIs and uses their responses in security-relevant ways; responses are not validated or bounded; TLS or redirect handling is weak; the provider or network path can be influenced by an attacker.
- **Assets at risk / impact:** integrity of stored data and business decisions, confidentiality of data sent to providers and of credentials attached to outbound calls, internal network exposure via redirects, and availability through cascading failures.
- **Affected environments:** payment, identity, KYC, geolocation, enrichment and shipping integrations; partner B2B APIs; AI and LLM APIs; data feeds; any microservice that calls another team's service across a trust boundary.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Transport | TLS verification always on, modern TLS, no plain HTTP to providers | Prevent | P1 |
| Client | Redirects disabled or restricted to an allowlist of provider hosts | Prevent | P1 |
| Client | Connect and read timeouts, maximum response size, circuit breakers | Prevent | P1 |
| Code | Strict schema validation of responses, reject unknown or malformed data | Prevent | P1 |
| Code | Treat stored third-party data as untrusted when querying or rendering | Prevent | P1 |
| Business | Sanity bounds on financial and risk values from providers | Prevent | P2 |
| Network | Egress allowlist to approved provider endpoints | Prevent | P2 |
| Governance | Vendor security assessment and data minimization for outbound data | Prevent | P2 |
| Monitoring | Metrics on validation failures, error rates and latency per provider | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory outbound integrations: provider, endpoint hosts, data sent, data received, credentials used, and where responses are used (DB writes, rendering, decisions).
- Search code for disabled TLS verification (`verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, custom trust-all `TrustManager`).
- Check HTTP client settings for automatic redirect following, timeouts and response size limits.
- Identify responses used in financial or authorization decisions without validation.
- Review contracts and data flows for over-sharing with providers.

### Phase 2 — Implement

1. **Build a hardened client wrapper** used for all third-party calls: TLS verification on, no automatic redirects, timeouts, and a size cap.

```python
import json
import httpx

MAX_BYTES = 1_000_000
client = httpx.Client(
    timeout=httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=3.0),
    follow_redirects=False,           # handle redirects explicitly if ever needed
    verify=True,                      # never disable
)

def get_json(url: str) -> dict:
    with client.stream("GET", url) as r:
        r.raise_for_status()
        body = b""
        for chunk in r.iter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise ValueError("response too large")
    return json.loads(body)
```

2. **Validate every response against a strict schema** and reject anything unexpected.

```typescript
import { z } from "zod";

const RateQuote = z.object({
  currency: z.enum(["USD", "EUR", "GBP"]),
  rate: z.number().positive().max(1000),
  quotedAt: z.string().datetime(),
}).strict();

const quote = RateQuote.parse(await res.json()); // throws on unknown or invalid data
```

3. **Keep downstream handling safe.** Store third-party strings as data; use parameterized queries and context-aware output encoding when they are later queried or rendered, exactly as for user input.
4. **Apply business sanity checks.** Bound prices, rates and scores against expected ranges and previous values; route anomalies to manual review rather than applying them automatically.
5. **Restrict egress.** Allow outbound traffic from integration services only to approved provider hostnames through an egress proxy or firewall, which also limits SSRF via redirects.
6. **Protect resilience.** Add circuit breakers and bulkheads (for example Resilience4j, Polly) so a failing provider degrades one feature rather than the whole service.
7. **Minimize outbound data.** Send only the fields the provider needs; tokenize or pseudonymize where possible; authenticate to providers with scoped, rotated credentials.
8. **Assess providers.** Include API security, breach notification and change-notification terms in vendor reviews; subscribe to provider status and security advisories.

### Phase 3 — Roll out

- **Pilot:** move the highest-impact integrations (payments, identity, pricing) to the hardened client and schemas.
- **Broad:** make the wrapper the only approved way to call external APIs; add a lint rule banning direct HTTP client construction in application code.
- **Enforce:** turn on egress allowlisting and CI checks for disabled TLS verification.
- **Compatibility risks:** strict schemas break when providers add fields or change formats; version schemas and monitor validation failures before enforcing. **Rollback:** switch a schema to log-only for one provider while keeping TLS, timeout and redirect controls on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Integration inventory and data-flow map | Architects / AppSec | M |
| Hardened HTTP client wrapper | Platform developers | S |
| Response schemas and sanity checks | Integration developers | M |
| Egress allowlisting | Network / platform team | M |
| Circuit breakers and timeouts | Developers / SRE | S |
| Vendor security assessments | Third-party risk management | M |

## 7. Verification and testing

- **Static checks:** Semgrep or CodeQL rules flag `verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false` and trust-all trust managers; CI fails a test branch that introduces one.
- **Contract tests with a stub provider:** run integration tests against a local stub (for example WireMock) that returns malformed JSON, extra fields, oversized bodies, slow responses and 302 redirects, and assert the client rejects or times out safely.

```java
stubFor(get(urlEqualTo("/v1/quote"))
    .willReturn(aResponse().withStatus(302)
        .withHeader("Location", "http://169.254.169.254/")));

assertThrows(IntegrationException.class, () -> quoteClient.fetchQuote("EUR"));
// and verify no request was sent to the redirect target
```

- **Egress verification:** from an integration pod, confirm connections to non-allowlisted hosts are blocked.
- **TLS verification:** point the client at a test endpoint with an untrusted certificate and assert the call fails.

## 8. Detection and monitoring

**Log sources:** integration client logs and metrics (status, latency, response size, validation result), egress proxy and firewall logs, application audit logs for decisions based on provider data.

**Key signals:**
- Spikes in schema validation failures or sanity-check rejections for a provider.
- Redirect responses from provider endpoints, or egress attempts to non-allowlisted hosts.
- Changes in provider TLS certificate issuer or unexpected certificate errors.
- Latency and error-rate increases that precede cascading failures.

```kql
// Placeholder table: IntegrationClientLogs
IntegrationClientLogs
| where TimeGenerated > ago(30m)
| summarize Calls = count(),
            SchemaFailures = countif(ValidationResult == "fail"),
            Redirects = countif(StatusCode between (300 .. 399)),
            P95LatencyMs = percentile(LatencyMs, 95) by Provider
| where SchemaFailures > 10 or Redirects > 0 or P95LatencyMs > 5000
```

**Expected false positives:** announced provider schema changes, provider outages, and certificate rotations; track provider change notices.

## 9. Incident response playbook

1. **Triage:** determine whether anomalies stem from provider compromise, provider error, or tampering in transit; check the provider's status and security channels.
2. **Contain:** open the circuit breaker or disable the integration; block the provider host at egress if compromise is suspected; rotate credentials used with that provider.
3. **Scope:** identify records written and decisions made from provider data during the suspect window, and data sent to the provider.
4. **Eradicate:** add or tighten schema validation, sanity bounds and redirect handling; fix any downstream injection exposed by the event.
5. **Recover:** correct or re-process affected records, reverse wrong financial outcomes, and re-enable the integration gradually with heightened monitoring.
6. **Lessons learned:** update the vendor risk assessment and contract, and add the failure mode to the stub-provider test suite.

## 10. Implementation checklist

- [ ] Inventory of all third-party integrations and where their data is used
- [ ] TLS verification enabled everywhere; CI blocks disabling it
- [ ] Automatic redirect following disabled or host-allowlisted
- [ ] Connect and read timeouts and maximum response size on every client
- [ ] Strict schema validation of every provider response
- [ ] Third-party data handled as untrusted in queries and rendering
- [ ] Sanity bounds on financial and risk values from providers
- [ ] Egress allowlist to approved provider hosts
- [ ] Circuit breakers isolate failing providers
- [ ] Outbound data minimized; provider credentials scoped and rotated
- [ ] Monitoring of validation failures, redirects and latency per provider
- [ ] Vendor security assessment covers API security and breach notification

## 11. References

- OWASP API Security Top 10 2023 — API10 Unsafe Consumption of APIs
- OWASP Input Validation Cheat Sheet
- OWASP Server Side Request Forgery Prevention Cheat Sheet
- OWASP Transport Layer Security Cheat Sheet
- MITRE CWE-20: Improper Input Validation; CWE-295: Improper Certificate Validation
- NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management Practices
