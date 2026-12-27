# JSON parser differentials and schema validation gaps

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Mass assignment](../19-api-security/03-mass-assignment.md), [HTTP parameter pollution](../08-web-application/31-http-parameter-pollution.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [Unicode normalization and case-mapping flaws](../08-web-application/36-unicode-normalization-and-case-mapping-flaws.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md)
> **Standards:** CWE-436 / CWE-20 / CWE-1286 / OWASP API Security Top 10 2023 API8 Security Misconfiguration

## 1. Summary

A request often passes through several JSON parsers: a WAF or gateway, a validation layer, the application and a downstream service. JSON specifications leave some behavior open, such as which value wins for duplicate keys, how large numbers are handled, and what happens with invalid Unicode, comments or trailing content. When two parsers in the same path disagree, a check can approve one interpretation while the business logic acts on another. Schema validation that is missing, permissive or applied to a different representation has the same effect. The control that matters most is to parse once with a strict parser that rejects duplicate keys and invalid input, validate that single parsed object against a strict schema, and pass the parsed object, not the raw text, onward.

## 2. How the attack works

RFC 8259 says object member names "SHOULD be unique" and that behavior with duplicates is unpredictable. Libraries therefore differ: some keep the first value, many keep the last, some raise an error. Similar differences exist for numbers beyond 64-bit precision, lone surrogates and invalid UTF-8, nesting depth, comments, and data after the closing brace.

In depth:
- **Duplicate key differentials.** A gateway authorization rule or validator reads the first occurrence of a key (for example a role or amount) while the application reads the last, so the checked value and the used value differ.
- **Number precision.** One component parses a large integer exactly while another converts it to a floating-point number and rounds it, changing identifiers or amounts.
- **Character handling.** Invalid escape sequences or code points are replaced, dropped or kept differently, so a key that a filter does not recognize becomes a recognized key after another parser normalizes it.
- **Content-type confusion.** An endpoint expects JSON but the framework also accepts form encoding or XML for the same route, and validation is only configured for JSON.
- **Schema gaps.** OpenAPI or JSON Schema definitions without `additionalProperties: false`, without type and range constraints, or not enforced at runtime, so unexpected fields and types reach handlers (a common root of mass assignment).
- **Re-serialization.** A component validates, then re-serializes and forwards. If the original raw body is forwarded instead, the downstream parser sees the unvalidated version.

Public research (for example Bishop Fox's 2021 survey of JSON interoperability across dozens of parsers) documented these differences across popular libraries.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Request body with ambiguous JSON"] --> B["Gateway or validator parser reads value X"]
    A --> C["Application parser reads value Y"]
    B --> D["Check approves X"]
    C --> E["Logic acts on Y"]
    D --> F["Authorization or validation bypass"]
    E --> F
    S["Strict parser rejects duplicates and invalid input"] -.blocks.-> A
    O["Parse once and forward the parsed object"] -.blocks.-> C
    V["Strict schema with additionalProperties false"] -.blocks.-> E
    T["Content-type allowlist per route"] -.blocks.-> A
    L["Alerts on parse and schema rejections"] -.detects.-> F
```

## 4. Threat model

- **Preconditions:** more than one JSON parser in the request path, or validation applied to a different representation than the one used; lenient parser settings; schemas that allow extra properties or loose types.
- **Assets at risk / impact:** authorization decisions taken at the gateway or WAF, financial amounts and quantities, identifiers, and data integrity across services.
- **Affected environments:** API gateways and WAFs with JSON inspection, polyglot microservices (Go, Java, Python, Node.js), message queues carrying JSON between services, and webhook and partner integrations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Parsing | Reject duplicate keys, invalid UTF-8, lone surrogates and trailing data | Prevent | P1 |
| Architecture | Parse once; make security decisions on the same object the logic uses | Prevent | P1 |
| Schema | Runtime schema validation with `additionalProperties: false`, types, ranges and formats | Prevent | P1 |
| Routing | Accept only the declared content types per route | Prevent | P2 |
| Numbers | Represent large identifiers and money as strings or decimals, not floats | Prevent | P2 |
| Limits | Maximum body size, nesting depth and string length | Prevent | P2 |
| Testing | Differential tests feeding ambiguous documents to every parser in the path | Detect | P2 |
| Monitoring | Log and alert on parse and schema rejections by caller | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the request path for critical endpoints and list every component that parses the body (WAF, gateway plugins, validators, frameworks, downstream services).
- Record each parser's library and settings for duplicates, numbers, invalid Unicode, comments and trailing data.
- Check whether OpenAPI schemas are enforced at runtime and whether they forbid additional properties.
- Check which content types each route accepts in practice.

### Phase 2 — Implement

1. **Use strict parsing.** Configure parsers to fail on duplicate keys and unknown fields where the language supports it.

```java
ObjectMapper mapper = JsonMapper.builder()
    .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
    .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
    .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
    .build();
```

2. **Python and Node.js:** use an `object_pairs_hook` that raises on repeated keys (Python `json`), or a parser option or library that rejects duplicates in Node.js; then validate with a strict schema.

```python
def no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)

payload = json.loads(raw_body, object_pairs_hook=no_duplicates)
validate(instance=payload, schema=ORDER_SCHEMA)   # jsonschema, additionalProperties: false
```

3. **Enforce schemas at runtime** with request validation middleware generated from the OpenAPI document; set `additionalProperties: false`, numeric bounds, string formats and maximum lengths.
4. **Forward parsed objects.** Gateways or BFFs that validate should forward a re-serialized canonical body, never the original raw bytes.
5. **Restrict content types** per route and return 415 for anything else.
6. **Use string or decimal types** for identifiers and amounts that exceed safe integer ranges.
7. **Align WAF and gateway inspection** with the application: if they cannot reject duplicates, enforce the rejection at the application edge before any decision.

### Phase 3 — Roll out

- **Pilot:** enable strict parsing in log-only mode where the framework allows, to discover legitimate clients sending duplicates or extra fields.
- **Broad:** enforce strict parsing and schemas on authentication, payment and admin endpoints first.
- **Enforce:** all routes validate against the published schema; CI runs differential tests.
- **Compatibility risks:** older clients sending extra fields, partners sending numbers as floats. **Rollback:** relax unknown-field rejection per route while keeping duplicate-key rejection.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Parser inventory along request paths | AppSec / architecture | M |
| Strict parser configuration | Backend developers | S |
| Runtime schema validation | Backend developers | M |
| Gateway forwarding and content-type rules | Platform engineering | S |
| Differential test suite | AppSec / QA | M |

## 7. Verification and testing

- **Differential tests:** a fixed corpus of ambiguous documents (duplicate keys, large numbers, invalid escapes, trailing data, deep nesting) is sent to each parser in the path in CI; the expected outcome for all is rejection.
- **Schema tests:** requests with extra properties, wrong types and out-of-range values return 400.
- **Content-type tests:** the same body sent as form or XML to a JSON route returns 415.
- **End-to-end:** a staging request with a duplicate key is rejected at the first parser, before any authorization decision.

## 8. Detection and monitoring

**Log sources:** application validation logs, gateway and WAF logs, and API access logs.

**Key signals:**
- Duplicate-key, trailing-data and schema rejections, especially clustered by caller.
- 415 responses from callers trying alternative content types on the same route.
- Mismatches between values seen at the gateway and values recorded by the application (where both are logged).

```spl
index=app sourcetype=api_validation (reason="duplicate_key" OR reason="unknown_property" OR reason="trailing_data")
| stats count values(reason) AS reasons dc(path) AS paths BY caller_id, src_ip
| where count > 10
```

**Expected false positives:** outdated client versions, partner integrations with generated code that adds fields, and fuzzing by internal QA.

## 9. Incident response playbook

1. **Triage:** compare what the security layer decided with what the application recorded for the suspicious requests.
2. **Contain:** enable strict parsing on the affected route and block the caller if abuse is confirmed.
3. **Eradicate:** align parsers, enforce schemas and remove raw-body forwarding.
4. **Recover:** correct records changed under the mismatched interpretation (amounts, roles, identifiers).
5. **Lessons learned:** add the corpus case that reproduced the mismatch to the differential test suite.

## 10. Implementation checklist

- [ ] Every parser in critical request paths documented
- [ ] Duplicate keys, invalid Unicode and trailing data rejected
- [ ] Security decisions use the same parsed object as business logic
- [ ] Runtime schema validation with `additionalProperties: false`
- [ ] Content types restricted per route
- [ ] Large identifiers and amounts not parsed as floats
- [ ] Body size, depth and string length limits set
- [ ] Differential tests in CI
- [ ] Alerts on validation rejections

## 11. References

- IETF RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format
- IETF RFC 7493 — The I-JSON Message Format
- OWASP API Security Top 10 2023 — API8 Security Misconfiguration
- OWASP Input Validation Cheat Sheet
- OpenAPI Specification and JSON Schema documentation (`additionalProperties`)
- Bishop Fox — "An Exploration of JSON Interoperability Vulnerabilities" (2021)
- MITRE CWE-436: Interpretation Conflict; CWE-1286: Improper Validation of Syntactic Correctness of Input
