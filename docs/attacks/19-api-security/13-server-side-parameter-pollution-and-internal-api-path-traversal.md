# Server-side parameter pollution and internal API path traversal

> **Category:** API security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [HTTP parameter pollution](../08-web-application/31-http-parameter-pollution.md), [Path traversal](../08-web-application/10-path-traversal.md), [Broken service-to-service authentication and gateway bypass](../19-api-security/12-broken-service-to-service-authentication-and-gateway-bypass.md), [Broken object level authorization (BOLA)](../19-api-security/01-broken-object-level-authorization-bola.md), [Client-side path traversal (CSPT)](../08-web-application/33-client-side-path-traversal-cspt.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md)
> **Standards:** CWE-88 / CWE-22 / CWE-74 / CWE-235 / OWASP API Security Top 10 2023 API1 Broken Object Level Authorization and API8 Security Misconfiguration

## 1. Summary

Public-facing services often forward user input into requests to internal APIs by concatenating it into a URL path, query string or body. When the input is not encoded for the position it lands in, a caller can add, override or truncate parameters, or move the request to a different internal path, in a request the user never sees. Because internal APIs commonly trust the calling service more than the user, this reaches data and functions the public API never exposes. The control that matters most is building internal requests with a URL builder that encodes every user value for its exact position, together with internal APIs that authorize the end user rather than trusting the caller service.

## 2. How the attack works

The front service acts as a proxy. A typical handler takes a username or identifier from the public request and builds a call such as "internal service, path for this user, query fields for this view". If the value is placed into the string without component-specific encoding, characters that have meaning in URLs change the structure of the internal request.

In depth:
- **Query-string pollution.** Characters that separate or start query parameters, when not encoded, let the input add a second parameter or repeat an existing one. Back ends differ in whether they take the first, last or all values of a duplicated name, so a later value can override a server-set field such as a role filter or a field list.
- **Truncation.** Characters that end the query or begin a fragment can cut off parameters the front service appended after the user value, removing a tenant filter or a restriction.
- **Path traversal into internal routes.** When the value goes into a path segment, dot-segments and encoded slashes can move the request to a sibling or parent route on the internal API, for example from a per-user resource to an administrative collection. Double decoding between layers makes encoded forms dangerous even when the front service filters the plain forms.
- **Structured body injection.** Building internal JSON or XML bodies by string concatenation lets a value close a field and add new ones, a server-side variant of mass assignment.
- **Header and method influence.** Inputs that reach internal header values or select the internal method create similar effects.

This class is documented in public web security research (for example PortSwigger's material on server-side parameter pollution) and appears regularly in bug bounty reports against API gateways and BFF layers.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User value in public request"] --> B["Front service concatenates into internal URL or body"]
    B --> C["Internal request gains extra parameters or new path"]
    C --> D["Internal API trusts calling service"]
    D --> E["Data or admin function exposed"]
    U["URL builder with per-component encoding"] -.blocks.-> B
    V["Strict input validation by type and pattern"] -.blocks.-> A
    R["Internal API rejects duplicate params and dot-segments"] -.blocks.-> C
    Z["Internal API authorizes the end user"] -.blocks.-> D
    L["Logs of internal request paths and params"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** a public endpoint that forwards user input into internal HTTP, REST or RPC requests; string concatenation instead of encoding; internal APIs that trust the calling service or accept duplicate parameters and non-normalized paths.
- **Assets at risk / impact:** other users' records, administrative internal endpoints, hidden fields, and integrity of internal operations.
- **Affected environments:** BFF layers, API gateways with path rewriting, microservices calling each other over REST, search and reporting services that build query strings, and integrations with third-party APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Front service | Build internal URLs with a URL builder that encodes each path segment and query value | Prevent | P1 |
| Front service | Validate inputs by type and pattern (IDs numeric or UUID, usernames from an allowlisted alphabet) | Prevent | P1 |
| Front service | Serialize internal bodies with a JSON or XML library, never by concatenation | Prevent | P1 |
| Internal API | Authorize the end user (propagated identity), not only the calling service | Prevent | P1 |
| Internal API | Reject duplicate query parameters and non-normalized or encoded-slash paths | Prevent | P2 |
| Gateway | Normalize and decode once; reject encoded dot-segments and encoded slashes | Prevent | P2 |
| Monitoring | Log internal request lines and alert on unexpected routes or duplicate params | Detect | P2 |
| Testing | Security tests for structure-changing characters on every proxying endpoint | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find code that builds internal URLs or bodies: string formatting or concatenation around HTTP client calls, path templates filled with raw values, and gateway rewrite rules that copy path parts.
- For each, record which user inputs reach which component (path segment, query value, header, body field).
- Check how each internal API handles duplicate parameters, encoded slashes, dot-segments and double encoding.
- Check whether internal APIs perform their own authorization of the end user.

### Phase 2 — Implement

1. **Use a URL builder with component encoding.** Encode path segments as segments (slashes and dots encoded), and add query values through the builder rather than formatting strings.

```python
from urllib.parse import quote, urlencode

def internal_user_url(base: str, username: str, fields: list[str]) -> str:
    if not USERNAME_RE.fullmatch(username):          # allowlist validation first
        raise ValueError("invalid username")
    segment = quote(username, safe="")              # encode "/" and "." too
    query = urlencode({"fields": ",".join(f for f in fields if f in ALLOWED_FIELDS)})
    return f"{base}/v1/users/{segment}?{query}"
```

2. **Serialize bodies with a library** (`json.dumps`, a typed client, or generated Protobuf/OpenAPI clients) so values cannot change structure.
3. **Prefer generated clients** from OpenAPI or Protobuf definitions, which encode parameters correctly by construction.
4. **Harden internal APIs:** reject requests with repeated parameter names where only one is expected, reject encoded slashes and dot-segments after a single decode, and return 400 rather than guessing.
5. **Propagate end-user identity** (a signed internal token, see the related plan on service-to-service authentication) and authorize objects against it on the internal side.
6. **Configure gateways** to normalize paths once and reject encoded path separators. For example, in Envoy enable path normalization and merging of slashes, and reject rather than forward escaped slashes.

```yaml
# Envoy HTTP connection manager fragment
normalize_path: true
merge_slashes: true
path_with_escaped_slashes_action: REJECT_REQUEST
```

### Phase 3 — Roll out

- **Pilot:** replace string building in the highest-risk proxying endpoints (account, billing, admin back ends) and add negative tests.
- **Broad:** add a static analysis rule that flags HTTP client calls whose URL argument is built with string formatting from request data.
- **Enforce:** internal APIs reject duplicate parameters and encoded separators; the rule runs as a required CI check.
- **Compatibility risks:** legitimate identifiers that contain reserved characters, and clients that relied on repeated parameters. **Rollback:** relax duplicate rejection per endpoint with an explicit allowlist rather than globally.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Find internal request construction sites | AppSec | M |
| Replace with URL builders and generated clients | Backend developers | M |
| Internal API strict parsing and end-user authorization | Backend developers | M |
| Gateway normalization settings | Platform engineering | S |
| Static analysis rule and negative tests | AppSec / QA | S |

## 7. Verification and testing

- **Unit tests:** for each proxying function, assert that inputs containing reserved URL characters are either rejected by validation or appear encoded in a single path segment or query value of the outgoing request (capture outgoing requests with a mock HTTP client).
- **Contract tests on internal APIs:** duplicate parameters, encoded slashes and dot-segments return 400.
- **Authorization tests:** the internal API refuses objects not owned by the propagated end user even when the calling service is trusted.
- **Authorized DAST:** run an approved scanner profile for server-side parameter pollution against staging endpoints that forward input.

## 8. Detection and monitoring

**Log sources:** internal API access logs (full request line), gateway logs, and front-service logs that record the outgoing internal URL template and parameters.

**Key signals:**
- Internal requests with repeated parameter names or unexpected parameters.
- Internal requests to routes that the calling service never normally uses.
- 400 responses for encoded separators, which indicate attempts after hardening.

```spl
index=internal_api sourcetype=access
| rex field=uri_query max_match=20 "(?<pname>[^&=]+)="
| eval dup=mvcount(pname) - mvcount(mvdedup(pname))
| stats count AS requests sum(dup) AS duplicates values(uri_path) AS paths BY src_service
| where duplicates > 0
```

**Expected false positives:** APIs that legitimately accept repeated parameters (multi-value filters), and new front-end releases that add routes.

## 9. Incident response playbook

1. **Triage:** identify the public endpoint whose outgoing internal requests changed structure, and list affected internal routes and returned data.
2. **Contain:** add input validation or temporarily disable the proxying endpoint; block repeated parameters at the internal API.
3. **Eradicate:** replace string concatenation with encoding builders or generated clients, and add end-user authorization on the internal side.
4. **Recover:** assess which records were exposed or changed and notify affected users.
5. **Lessons learned:** add the static analysis rule and the outgoing-request unit tests to the standard for all proxying code.

## 10. Implementation checklist

- [ ] All code that builds internal requests from user input identified
- [ ] URL builders encode each path segment and query value
- [ ] Internal bodies serialized with libraries or generated clients
- [ ] Inputs validated by type and allowlisted pattern
- [ ] Internal APIs reject duplicate parameters and encoded separators
- [ ] Internal APIs authorize the propagated end user
- [ ] Gateway normalizes paths and rejects escaped slashes
- [ ] Static analysis rule as a required CI check
- [ ] Alerts on unexpected internal routes and duplicate parameters

## 11. References

- OWASP API Security Top 10 2023 — API1 and API8
- OWASP Web Security Testing Guide — Testing for HTTP Parameter Pollution
- PortSwigger Web Security Academy — Server-side parameter pollution
- IETF RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax (percent-encoding and dot-segment removal)
- Envoy documentation — HTTP connection manager path normalization options
- MITRE CWE-88: Improper Neutralization of Argument Delimiters in a Command; CWE-22: Path Traversal; CWE-235: Improper Handling of Extra Parameters
