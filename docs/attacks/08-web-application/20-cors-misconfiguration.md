# CORS misconfiguration

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Broken access control](../08-web-application/14-broken-access-control.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md)
> **Standards:** CWE-942 (Permissive Cross-domain Policy with Untrusted Domains), CWE-346 (Origin Validation Error) / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

CORS misconfiguration happens when overly permissive cross-origin headers — typically reflecting the request `Origin` and allowing credentials — let malicious sites read authenticated responses from an API. Any site the victim visits can then fetch and read their private data using the victim's own browser session. The control that matters most: an exact-match origin allowlist, with `Access-Control-Allow-Credentials: true` returned only to explicitly trusted origins.

## 2. How the attack works

Overly permissive cross-origin headers — reflecting the Origin and allowing credentials — let malicious sites read authenticated responses from the API.

Combining `Access-Control-Allow-Origin` reflected from any Origin with `Allow-Credentials: true` means an attacker page can make the victim's browser fetch and read their private data cross-origin. The same-origin policy normally lets a cross-site page *send* a request but not *read* the response; a misconfigured CORS policy removes that read barrier.

Common misconfiguration patterns:

- Echoing the `Origin` header back unchecked.
- Allowing the `null` origin (sent by sandboxed iframes and some local files).
- Suffix, prefix or loose regex matches that accept look-alike hosts such as `evil-example.com` or `example.com.evil.net`.
- Trusting every subdomain, so any subdomain XSS or takeover becomes a cross-origin read of the API.
- Missing `Vary: Origin`, letting a cache serve one origin's CORS headers to another.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Victim with active session visits attacker page"] --> A2["Attacker page issues credentialed cross-origin request"]
    A2 --> A3["API reflects Origin and sets Allow-Credentials true"]
    A3 --> A4["Browser lets attacker script read response"]
    A4 --> A5["Private data exfiltrated"]
    C1["SameSite cookies or token-in-header auth"] -.blocks.-> A2
    C2["Exact-match origin allowlist, no null, no suffix match"] -.blocks.-> A3
    C3["Credentials only for allowlisted origins"] -.blocks.-> A4
    C4["CORS enabled only on routes that need it"] -.blocks.-> A3
    C5["Vary Origin to prevent cache poisoning"] -.blocks.-> A4
    D1["Detect: credentialed requests from non-allowlisted Origin"] -.monitors.-> A2
    D2["Detect: CI test for Origin echo"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** the API uses ambient credentials (cookies or HTTP auth) sent cross-site; the server returns `Access-Control-Allow-Origin` matching an untrusted origin together with `Access-Control-Allow-Credentials: true`; the victim visits attacker-controlled content while logged in.
- **Assets at risk / impact:** any data the authenticated API returns — PII, account details, API keys and CSRF tokens in responses — plus follow-on account takeover when tokens are exposed. With permissive allowed methods/headers, state-changing requests become easier too.
- **Affected environments:** REST and GraphQL APIs, SPAs with separate API origins, API gateways (AWS API Gateway, Azure API Management), CDN/edge CORS settings, object storage buckets with CORS rules, frameworks such as Express `cors`, Spring, ASP.NET Core, Django `django-cors-headers`.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code / gateway | Strict exact-match origin allowlist (scheme + host + port) | Prevent | P1 |
| Code / gateway | Never reflect arbitrary Origins with credentials, never allow `null` | Prevent | P1 |
| Code / gateway | `Allow-Credentials: true` only for allowlisted origins, never with `*` | Prevent | P1 |
| Code | Enable CORS per route, minimize CORS-enabled endpoints | Prevent | P2 |
| Cache | `Vary: Origin` when response depends on Origin | Prevent | P2 |
| Auth | Token-in-header auth for broadly cross-origin APIs, `SameSite` cookies | Prevent | P2 |
| CI | Untrusted-Origin test asserting no echo and no credentials | Prevent | P1 |
| Config audit | Gateway / CDN / bucket CORS review for `*` with credentials | Detect | P2 |
| Logs | Alert on authenticated requests from non-allowlisted origins | Detect | P2 |
| Operations | Session and token revocation playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate all APIs and the layer that sets CORS headers (app framework, gateway, CDN, storage).
- For each, record the configured origins, whether credentials are allowed, and allowed methods/headers.
- Search code for patterns that echo the Origin header (`req.headers.origin` assigned into `Access-Control-Allow-Origin`, `origin: true`, `allowedOriginPatterns("*")`).
- Identify which endpoints genuinely need cross-origin access and from which front-end origins.

### Phase 2 — Implement

1. Configure an explicit origin allowlist and compare exactly (scheme + host + port); never echo `Origin` back unchecked, never allow `null`, and avoid suffix/regex matches that accept `evil-example.com`.
2. Only send `Access-Control-Allow-Credentials: true` for allowlisted origins; never combine it with `*` or wildcard subdomains for sensitive APIs.
3. Enable CORS per route — Express `cors()` on specific routers:

```javascript
const allowed = new Set(["https://app.example.com", "https://admin.example.com"]);
app.use("/api", cors({
  origin: (origin, cb) => cb(null, !origin || allowed.has(origin)),
  credentials: true,
}));
```

Note: `!origin` permits requests with no `Origin` header (same-origin and non-browser clients); the string `"null"` is not in the set and is therefore rejected. The `cors` package sets `Vary: Origin` when the origin is dynamic.

4. Spring: `@CrossOrigin(origins=...)` or a `CorsConfigurationSource`:

```java
@Bean
CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration cfg = new CorsConfiguration();
    cfg.setAllowedOrigins(List.of("https://app.example.com"));
    cfg.setAllowedMethods(List.of("GET", "POST"));
    cfg.setAllowedHeaders(List.of("Content-Type", "Authorization"));
    cfg.setAllowCredentials(true);
    UrlBasedCorsConfigurationSource src = new UrlBasedCorsConfigurationSource();
    src.registerCorsConfiguration("/api/**", cfg);
    return src;
}
```

5. Add `Vary: Origin` when the response depends on the Origin header to prevent cache poisoning; for hand-written middleware:

```python
ALLOWED = {"https://app.example.com"}

@app.after_request
def cors_headers(resp):
    origin = request.headers.get("Origin")
    resp.headers.add("Vary", "Origin")
    if origin in ALLOWED:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp
```

6. Prefer token-in-header auth for APIs that must be broadly cross-origin (`Access-Control-Allow-Origin: *` without credentials), and set `SameSite` on session cookies.
7. Restrict `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` to what is needed; set a modest `Access-Control-Max-Age`.
8. Manage gateway, CDN and storage CORS rules in IaC so they are reviewable.

### Phase 3 — Roll out

- **Pilot:** log-only mode — compute the allowlist decision and log mismatches without changing headers, for one release cycle.
- **Broad:** enforce the allowlist on all credentialed APIs; remove CORS from routes that do not need it.
- **Enforce:** blocking CI test plus a config audit rule rejecting `*` with credentials in gateway/CDN/bucket configs.
- **Compatibility risks:** forgotten front-end origins (staging, mobile web views, partner portals, localhost for developers) will fail with browser CORS errors. **Rollback:** add the missing origin to the allowlist via configuration; never revert to reflecting arbitrary origins.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CORS inventory across app, gateway, CDN, storage | AppSec engineer | M |
| Allowlist configuration per service | Application developers | S |
| Gateway / CDN / bucket CORS in IaC | Cloud engineering | M |
| Token-in-header auth for public APIs | API platform team | L |
| CI CORS tests | QA / application developers | S |
| Origin logging and alerts | Detection engineering | S |

## 7. Verification and testing

- A CI test sends requests with an untrusted `Origin` and asserts no `Access-Control-Allow-Origin` echo and no `Allow-Credentials`.

```javascript
const request = require("supertest");
const app = require("../app");

describe("CORS policy", () => {
  for (const origin of ["https://evil.example", "null", "https://app.example.com.evil.net"]) {
    it(`rejects ${origin}`, async () => {
      const res = await request(app).get("/api/me").set("Origin", origin);
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
      expect(res.headers["access-control-allow-credentials"]).toBeUndefined();
    });
  }
  it("allows trusted origin", async () => {
    const res = await request(app).get("/api/me").set("Origin", "https://app.example.com");
    expect(res.headers["access-control-allow-origin"]).toBe("https://app.example.com");
    expect(res.headers["vary"]).toMatch(/Origin/);
  });
});
```

- Audit API gateway / CDN CORS settings for `*` with credentials.
- Manual check against staging: `curl -sI -H "Origin: https://untrusted.example" https://staging-api.example.com/api/me` returns no CORS allow headers.
- Authorized, in-scope DAST scan with CORS checks enabled.

## 8. Detection and monitoring

**Log sources:** API gateway and application access logs including the `Origin` request header and authenticated user, CDN logs, cloud configuration audit (for CORS rule changes).

**Key signals:** authenticated requests from origins outside the allowlist; sudden appearance of new origins on credentialed endpoints; configuration changes introducing `*` or credentials.

```kql
ApiAccessLogs
| where TimeGenerated > ago(1h)
| where isnotempty(UserId) and isnotempty(Origin)
| where Origin !in ("https://app.example.com", "https://admin.example.com")
| summarize Requests = count(), Users = dcount(UserId), Paths = make_set(Path, 20)
    by Origin, bin(TimeGenerated, 10m)
| where Users > 1
```

**Expected false positives:** new legitimate front ends not yet added, developer localhost origins, browser extensions, and authorized scanners. (`ApiAccessLogs` is a placeholder custom table — map to your log schema.)

## 9. Incident response playbook

1. **Triage:** confirm the misconfiguration by inspecting response headers for the offending origin; identify affected endpoints, the data they return, and users who made credentialed requests from untrusted origins.
2. **Contain:** deploy the exact-match allowlist or remove CORS from the endpoint; block the malicious origin's domain where possible.
3. **Eradicate:** fix all layers setting CORS (app, gateway, CDN, bucket); purge caches holding responses without `Vary: Origin`.
4. **Recover:** revoke sessions and rotate tokens or API keys that were exposed in responses; notify affected users as required.
5. **Lessons learned:** add the failing origin pattern to CI tests and add a config policy check for the layer that was misconfigured.

## 10. Implementation checklist

- [ ] Inventory every layer that sets CORS headers
- [ ] Configure exact-match origin allowlists (scheme + host + port)
- [ ] Remove Origin reflection, `null` origin and suffix/regex matches
- [ ] Send `Access-Control-Allow-Credentials: true` only for allowlisted origins
- [ ] Never combine credentials with `*` or wildcard subdomains
- [ ] Add `Vary: Origin` on origin-dependent responses
- [ ] Enable CORS only on routes that need it
- [ ] Use token-in-header auth for broadly cross-origin APIs and `SameSite` cookies
- [ ] Manage gateway, CDN and bucket CORS rules in IaC
- [ ] Add CI tests for untrusted, `null` and look-alike origins
- [ ] Log `Origin` on credentialed calls and alert on non-allowlisted origins
- [ ] Document token revocation and cache purge steps in IR playbook

## 11. References

- OWASP HTML5 Security Cheat Sheet — Cross Origin Resource Sharing
- OWASP Web Security Testing Guide — Testing Cross Origin Resource Sharing
- MITRE CWE-942 and CWE-346
- WHATWG Fetch Standard — CORS protocol
- MDN Web Docs — Cross-Origin Resource Sharing (CORS)
- Spring Framework reference — CORS
- Express `cors` middleware documentation
