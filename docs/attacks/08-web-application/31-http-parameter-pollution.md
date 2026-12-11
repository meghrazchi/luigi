# HTTP parameter pollution

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Mass assignment](../19-api-security/03-mass-assignment.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md)
> **Standards:** CWE-235 / CAPEC-460 / OWASP Top 10 2021 A03 Injection

## 1. Summary

HTTP parameter pollution (HPP) abuses the fact that HTTP does not define what happens when a parameter appears more than once: one component may take the first value, another the last, and a third may join them. When a WAF, gateway, validator and back-end disagree, a request can pass checks on one value and be executed with another, or a server can inject an attacker value into a request it builds for a downstream API. The control that matters most is defining one canonical parsing rule per parameter — reject duplicates for single-valued parameters — and building outbound requests with proper encoding instead of string concatenation.

## 2. How the attack works

A query string or form body such as `a=1&a=2` is legal, but its meaning depends on the parser. Different stacks historically differ: some return the first occurrence, some the last, some an array, and some concatenate values with a comma. HPP exploits those differences between components that handle the same request.

In depth:
- **Server-side HPP.** The application takes user input and concatenates it into a query string for an internal or third-party API (payment gateway, search service, social API). An encoded `&` in the input smuggles an extra parameter, for example overriding an amount, an account ID or an action, because the downstream service sees two values and picks the attacker's.
- **Client-side HPP.** User input is reflected unencoded into links or form actions, so a generated URL carries an extra parameter that changes what the victim's click does.
- **Filter and WAF bypass.** A WAF inspects the first occurrence (or each value separately) while the application uses the last or a concatenation, so a value split across duplicates evades signatures.
- **Authorization confusion.** An access check reads `user_id` from one parser and the data layer reads it from another, so the check validates the caller's own ID while the query uses someone else's.
- **Protocol flows.** OAuth and SSO flows that build redirect or callback URLs by concatenation have suffered duplicate `redirect_uri`, `state` or `client_id` issues.

HPP rarely stands alone; it is an enabler that turns parser inconsistencies into access-control bypass, business-logic abuse (price or quantity manipulation) or injection that slips past filters.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends request with duplicate or embedded parameters"] --> B["WAF or validator reads one value"]
    B --> C["Back-end parser reads another value"]
    C --> D["App builds downstream request by string concatenation"]
    D --> E["Downstream API receives injected parameter"]
    E --> F["Logic bypass, price change or unauthorized action"]
    R["Reject duplicate single-valued parameters"] -.blocks.-> B
    N["One canonical parser shared by checks and handlers"] -.blocks.-> C
    U["URL builder with per-value encoding"] -.blocks.-> D
    S["Server-side recomputation of critical values"] -.blocks.-> F
    B --> D1["Log duplicate parameter events"]
    E --> D2["Downstream value mismatch alerts"]
```

## 4. Threat model

- **Preconditions:** at least two components parse the same request differently, or the application builds an outbound URL/body by concatenating user input without encoding; a sensitive parameter (amount, ID, role, action, redirect) influences behavior.
- **Assets at risk / impact:** integrity of business transactions (prices, quantities, recipients), authorization decisions, effectiveness of WAF and input validation, integrity of calls to partner APIs.
- **Affected environments:** multi-tier stacks combining CDNs, WAFs, API gateways and app servers from different vendors; PHP, Java Servlet, ASP.NET, Node/Express, Python frameworks; microservices that proxy or rebuild requests; OAuth/SSO and payment integrations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Reject requests with duplicates of single-valued parameters | Prevent | P1 |
| Code | Build outbound URLs/bodies with a URL builder or JSON serializer, never concatenation | Prevent | P1 |
| Code | Recompute critical values (price, owner, role) server-side | Prevent | P1 |
| Code | Schema validation of requests (OpenAPI, JSON Schema) with strict types | Prevent | P2 |
| Architecture | Same parsing rule in gateway, WAF and back-end; normalize at the edge | Prevent | P2 |
| Edge | WAF configured to inspect all occurrences and flag duplicates | Prevent/Detect | P2 |
| Output | Encode user values when reflecting them into URLs and form actions | Prevent | P2 |
| Monitoring | Log and alert on duplicate parameters on sensitive endpoints | Detect | P3 |
| Response | Transaction reconciliation and reversal playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Map each request path through CDN, WAF, gateway, app framework and downstream services; document how each component resolves duplicate parameters.
- Grep for outbound URLs built by concatenation or interpolation (`"?amount=" +`, f-strings with `&`, `sprintf` building query strings) and for reflected values inside `href`/`action` attributes.
- Identify sensitive parameters: monetary values, quantities, IDs, roles, redirect and callback URLs, OAuth parameters.
- Check whether input validation reads the same accessor as the handler (for example `getParameter` vs `getParameterValues`, `request.args.get` vs `getlist`).

### Phase 2 — Implement

1. **Reject duplicates for single-valued parameters** in a shared middleware.

```python
# Flask: refuse duplicate scalar parameters globally
from flask import request, abort

MULTI_VALUED = {"tag", "ids"}  # explicit allowlist of list params

@app.before_request
def reject_duplicate_params():
    for source in (request.args, request.form):
        for key in source.keys():
            if key not in MULTI_VALUED and len(source.getlist(key)) > 1:
                abort(400, description=f"duplicate parameter: {key}")
```

```javascript
// Express: query parser yields arrays for duplicates; reject unexpected arrays
app.use((req, res, next) => {
  const allowArrays = new Set(["tag", "ids"]);
  for (const [k, v] of Object.entries(req.query)) {
    if (Array.isArray(v) && !allowArrays.has(k)) {
      return res.status(400).json({ error: `duplicate parameter: ${k}` });
    }
  }
  next();
});
```

2. **Build outbound requests with encoders.** Use `urllib.parse.urlencode`, `URLSearchParams`, `UriComponentsBuilder`, or send JSON bodies; never concatenate user text into a query string.

```java
// Spring: each value is encoded, so '&' or '=' in input cannot add parameters
URI uri = UriComponentsBuilder.fromHttpUrl("https://pay.example.com/charge")
        .queryParam("orderId", orderId)
        .queryParam("amount", order.getTotal())   // from server-side record
        .encode()
        .build()
        .toUri();
```

3. **Recompute critical values server-side:** look up price, currency, owner and role from the database by ID instead of trusting a request parameter.
4. **Validate against a schema** (OpenAPI request validation in the gateway or framework) with explicit types so an array where a scalar is expected fails.
5. **Align parsers:** normalize at the edge (gateway rejects duplicates) so downstream components never see ambiguous requests; ensure the WAF inspects all argument instances (OWASP CRS evaluates each `ARGS` occurrence).
6. **Encode reflected values** with the framework's URL helpers when placing user input into links and form actions.

### Phase 3 — Roll out

- **Pilot:** run the duplicate-parameter middleware in log-only mode to find legitimate clients that send repeated keys (checkbox groups, filters, legacy SDKs).
- **Broad:** add discovered list parameters to the allowlist, then enforce on sensitive endpoints first (checkout, account, auth).
- **Enforce:** reject duplicates globally; add the gateway schema validation; refactor concatenated outbound calls.
- **Compatibility risks:** some clients legitimately repeat parameters (`?id=1&id=2`); breaking them is the main risk. **Rollback:** feature-flag the middleware and keep the allowlist in config.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Parser behavior mapping across tiers | AppSec / platform team | M |
| Duplicate-parameter middleware | Application developers | S |
| Refactor outbound URL construction | Application developers | M |
| Gateway schema validation | API platform team | M |
| WAF tuning | Security operations | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** send duplicate scalar parameters to each sensitive endpoint and assert `400`; send list parameters on the allowlist and assert success.
- **Outbound encoding tests:** feed values containing `&`, `=`, `#` and `%26` into the outbound client and assert the downstream request contains exactly one instance of each parameter (use a mock server that records the raw query).

```python
def test_outbound_amount_not_overridable(mock_gateway):
    create_charge(order_id="42&amount=1")
    q = mock_gateway.last_request.query_params
    assert q.getlist("amount") == ["1999"]          # server-side price only
    assert q.getlist("orderId") == ["42&amount=1"]  # treated as literal data
```

- **Static analysis:** Semgrep/CodeQL rules flag string-built URLs passed to HTTP clients.
- **Authorized testing:** an in-scope DAST scan or manual review in staging confirms the gateway, WAF and app agree on duplicate handling.

## 8. Detection and monitoring

**Log sources:** API gateway and WAF logs (full query string), application request logs, downstream partner API logs, payment reconciliation reports.

**Key signals:**
- Requests to sensitive endpoints containing the same parameter name more than once.
- Encoded `&` or `=` (`%26`, `%3D`) inside values of parameters that should be IDs or numbers.
- Mismatch between the amount/ID the app recorded and the one the downstream service processed.

```spl
index=gateway sourcetype=access_combined uri_path IN ("/checkout*", "/api/account*")
| rex field=uri_query max_match=50 "(?<pname>[^&=]+)="
| eval dupes=mvcount(pname) - mvcount(mvdedup(pname))
| where dupes > 0 OR match(uri_query, "(?i)%26|%3d")
| stats count values(uri_path) AS paths BY src_ip
```

**Expected false positives:** legitimate multi-select filters, values that genuinely contain encoded characters (search terms, URLs), and authorized scanners.

## 9. Incident response playbook

1. **Triage:** identify the endpoint, the parameter and which component interpreted it differently; check whether transactions or authorization decisions were affected.
2. **Contain:** enable duplicate rejection at the gateway for the affected path, or disable the feature; block abusing accounts or IPs.
3. **Scope:** reconcile app records against downstream logs (payments, partner APIs) to find manipulated transactions.
4. **Eradicate:** fix parsing/encoding in code, add regression tests, and search for the same concatenation pattern elsewhere.
5. **Recover:** reverse fraudulent transactions, correct data, and notify partners if their APIs received injected parameters.
6. **Lessons learned:** document the canonical parsing rule and add it to API design standards and code review checklists.

## 10. Implementation checklist

- [ ] Parser behavior documented for CDN, WAF, gateway, app and downstream services
- [ ] Duplicate single-valued parameters rejected with `400`
- [ ] Multi-valued parameters explicitly allowlisted
- [ ] Outbound requests built with encoders or JSON, never concatenation
- [ ] Prices, owners and roles recomputed server-side
- [ ] Gateway or framework schema validation enforces scalar types
- [ ] WAF inspects all argument occurrences
- [ ] Reflected values URL-encoded in links and form actions
- [ ] Unit tests cover duplicate and embedded-delimiter inputs
- [ ] Alerts on duplicate parameters for sensitive endpoints
- [ ] Reconciliation between app and downstream transaction records

## 11. References

- OWASP Web Security Testing Guide — Testing for HTTP Parameter Pollution (WSTG-INPV-04)
- MITRE CWE-235: Improper Handling of Extra Parameters
- MITRE CAPEC-460: HTTP Parameter Pollution
- OWASP Top 10 2021 — A03 Injection
- OWASP Input Validation Cheat Sheet
- OWASP REST Security Cheat Sheet
- Balduzzi, Torrano Gimenez, Balzarotti, Kirda — "Automated Discovery of Parameter Pollution Vulnerabilities in Web Applications" (NDSS 2011)
