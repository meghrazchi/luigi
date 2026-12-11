# Blind SQL injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [SQL injection](../08-web-application/01-sql-injection.md), [OS command injection](../08-web-application/09-os-command-injection.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-89 / MITRE ATT&CK T1190 / CAPEC-7 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Blind SQL injection is the same injection flaw as classic SQL injection, but the application does not return query results or errors. The attacker instead infers data one bit at a time from differences in responses (boolean-blind) or response time (time-blind), and automation extracts whole tables. Parameterized queries remove the root cause and are the control that matters most. Uniform error responses, query timeouts and rate limits shrink the oracle and slow extraction.

## 2. How the attack works

The same injection flaw where results are not returned, so the attacker infers data from boolean responses or time delays, one bit at a time.

In depth:
- **Boolean-blind.** Injected conditions make the page behave differently for true versus false (different content, status code, length or redirect). Each request answers one yes/no question about the data.
- **Time-blind.** Injected conditions trigger a delay (for example a conditional sleep) only when true, so response time reveals the answer even when the page is identical.
- **Automation.** Tools iterate these questions to extract entire tables character by character. This produces a recognizable pattern: high request volume to one parameter with small payload variations.

Because nothing is echoed back, blind SQLi is often missed by manual testing and by developers who assume "no output means no risk". The impact is the same as classic SQL injection, only slower.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends many variant requests"] --> B["Input concatenated into SQL"]
    B --> C["Injected condition evaluated by DB"]
    C --> D["Observable difference in content or timing"]
    D --> E["Attacker infers one bit per request"]
    E --> F["Whole tables reconstructed"]
    P["Parameterized queries"] -.blocks.-> B
    U["Uniform error handler and responses"] -.blocks.-> D
    T["statement_timeout and max_execution_time"] -.blocks.-> D
    R["Per-client rate limiting"] -.blocks.-> E
    A --> D1["WAF CRS 942160 alerts"]
    C --> D2["Slow-query log bursts"]
```

## 4. Threat model

- **Preconditions:** an injectable query path (string-built SQL); some observable difference between true and false conditions, either in the response or its timing; the ability to send many requests without being throttled.
- **Assets at risk / impact:** all data readable by the app's DB role; secondary DB load and degraded availability from many slow queries.
- **Affected environments:** any SQL-backed app, especially endpoints that return only status (login, "check availability", existence checks, tracking pixels, APIs returning 200/404), and background parameters such as cookies and headers that are logged to SQL.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Parameterized queries and identifier allowlists | Prevent | P1 |
| Code | Single generic error handler with identical responses | Prevent | P1 |
| Database | Statement timeout on the app role | Prevent | P2 |
| Database | Least-privilege app role | Prevent | P1 |
| Edge | Per-client / per-session rate limiting | Prevent | P2 |
| Edge | WAF CRS 942xxx including 942160 | Prevent/Detect | P2 |
| Database | Query telemetry (`pg_stat_statements`, slow-query log) | Detect | P2 |
| Monitoring | High-volume single-parameter variation alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run the same inventory and SAST baseline as for classic SQL injection: every string-built query is a blind SQLi candidate even if nothing is echoed.
- Compare error responses: do "not found", "invalid input" and DB errors produce different status codes, bodies, lengths or timings?
- Check current DB timeouts (`SHOW statement_timeout;`, `SELECT @@max_execution_time;`) and whether query logging is on.
- Check whether endpoints are rate-limited at the gateway or reverse proxy.

### Phase 2 — Implement

1. **Root fix.** Same as SQL injection: parameterize every query and allowlist dynamic identifiers.

```javascript
// node-postgres: values are bound, never interpolated
const { rows } = await pool.query(
  "SELECT 1 FROM accounts WHERE username = $1 AND tenant_id = $2",
  [username, tenantId]
);
const exists = rows.length > 0;
```

2. **Uniform errors.** Use a single generic error handler (for example Spring `@ControllerAdvice`, Express error middleware) that returns the same status/body for "not found", "invalid", and DB errors; never surface DB error text.

```java
@ControllerAdvice
public class GlobalErrors {
  @ExceptionHandler({DataAccessException.class, IllegalArgumentException.class,
                     NoSuchElementException.class})
  public ResponseEntity<Map<String, String>> handle(Exception e) {
    log.warn("request failed", e);           // detail stays in server logs
    return ResponseEntity.status(400).body(Map.of("error", "request_failed"));
  }
}
```

```javascript
// Express: last middleware, same body for every failure type
app.use((err, req, res, next) => {
  req.log?.warn({ err }, "request failed");
  res.status(400).json({ error: "request_failed" });
});
```

3. **Cap query runtime** so time-based oracles are bounded: PostgreSQL `statement_timeout` on the app role, MySQL `max_execution_time`, SQL Server command timeout in the driver.

```sql
ALTER ROLE app_rw SET statement_timeout = '5s';
ALTER SYSTEM SET log_min_duration_statement = '1000';  -- ms
SELECT pg_reload_conf();
```

```sql
-- MySQL 5.7+/8.0: SELECT timeout in milliseconds
SET GLOBAL max_execution_time = 5000;
```

4. **Enable query telemetry:** PostgreSQL `pg_stat_statements` and `log_min_duration_statement`, MySQL `slow_query_log` with `long_query_time`.

```ini
# my.cnf
[mysqld]
slow_query_log = 1
long_query_time = 1
slow_query_log_file = /var/log/mysql/slow.log
```

5. **Rate-limit** per client/session on parameterized endpoints (nginx `limit_req`, API gateway throttling) to slow automated bit-by-bit extraction.

```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
server {
  location /api/ {
    limit_req zone=api burst=20 nodelay;
    limit_req_status 429;
  }
}
```

6. **WAF backstop:** OWASP CRS 942xxx rules including 942160 (sleep()/benchmark() tests).

### Phase 3 — Roll out

- **Pilot:** apply the generic error handler and timeouts in staging; run regression tests and long-running reports to find queries that legitimately exceed the timeout.
- **Broad:** set role-level timeouts (reporting/batch roles can get a higher value), enable rate limits in log-only mode where the gateway supports it, then enforce.
- **Enforce:** WAF blocking, SAST gate blocking, rate limits active.
- **Compatibility risks:** timeouts can kill legitimate heavy reports; uniform errors can break clients that parse specific messages; rate limits can hit NAT-shared users. **Rollback:** `ALTER ROLE ... RESET statement_timeout`, raise `limit_req` rates, and version error-response changes behind a feature flag.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Parameterize queries | Application developers | L |
| Generic error handling | Application developers | S |
| Timeouts and query logging | DBA | S |
| Rate limiting | Platform / API gateway team | S |
| WAF rules and tuning | Security operations | M |
| Detection content | SOC / detection engineering | S |

## 7. Verification and testing

- `SHOW statement_timeout;` as the app role returns the cap; on MySQL `SELECT @@GLOBAL.max_execution_time;`.
- An authorized, in-scope DAST scan reports no boolean- or time-based SQLi.
- Error responses are byte-identical across failure types: an integration test requests a missing record, a malformed ID and a forced DB error, and asserts the same status and body.

```python
def test_uniform_errors(client):
    bodies = {
        client.get("/api/items/999999").get_data(),
        client.get("/api/items/not-a-number").get_data(),
    }
    assert len(bodies) == 1
```

- Rate limit: a load test from one client receives HTTP 429 above the threshold.
- SAST: CodeQL/Semgrep SQLi queries report zero findings.

## 8. Detection and monitoring

**Log sources:** WAF logs, reverse-proxy access logs (with response time), DB slow-query logs, `pg_stat_statements`.

**Key signals:**
- WAF CRS rule 942160 (sleep()/benchmark() blind SQLi tests).
- Bursts of slow-query log entries from one client or DB session.
- High request volume to one parameter with small payload variations; response times clustering at two distinct values.

```kql
// Azure Front Door / App Gateway WAF example
AzureDiagnostics
| where Category == "ApplicationGatewayFirewallLog"
| where ruleId_s startswith "942"
| summarize hits = count(), rules = make_set(ruleId_s) by clientIp_s, requestUri_s, bin(TimeGenerated, 5m)
| where hits > 30
```

**Expected false positives:** load tests, legitimate slow reports, crawlers paginating heavily, and authorized scanners.

## 9. Incident response playbook

1. **Triage:** identify the parameter and endpoint; look for the volume-plus-variation pattern and timing clustering in access logs.
2. **Contain:** block the source, tighten the rate limit on the endpoint, or disable the feature; add a targeted WAF rule.
3. **Scope:** estimate how many requests succeeded and which tables could be inferred (roughly one bit per request); review DB audit logs.
4. **Eradicate:** deploy the parameterized fix and regression test; search for sibling patterns.
5. **Recover:** rotate DB credentials and any secrets stored in reachable tables; reset affected user credentials; handle breach-notification obligations.
6. **Lessons learned:** add the endpoint pattern to SAST rules and review why "no output" endpoints were not tested.

## 10. Implementation checklist

- [ ] Every query parameterized; identifiers allowlisted
- [ ] Single generic error handler returns identical status and body
- [ ] DB error text never reaches clients
- [ ] `statement_timeout` / `max_execution_time` / driver command timeout set
- [ ] `pg_stat_statements` or MySQL slow-query log enabled
- [ ] Per-client rate limits on parameterized endpoints
- [ ] WAF CRS 942xxx (including 942160) enabled
- [ ] Alerts on slow-query bursts and single-parameter variation
- [ ] Integration test asserts uniform error responses
- [ ] Authorized DAST scan covers boolean and time-based checks

## 11. References

- OWASP SQL Injection Prevention Cheat Sheet
- OWASP Error Handling Cheat Sheet
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-89 and CAPEC-7: Blind SQL Injection
- PostgreSQL documentation — `statement_timeout`, `log_min_duration_statement`, `pg_stat_statements`
- MySQL Reference Manual — `max_execution_time`, slow query log
- OWASP ModSecurity Core Rule Set documentation (REQUEST-942)
