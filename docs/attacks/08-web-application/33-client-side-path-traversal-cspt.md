# Client-side path traversal (CSPT)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Path traversal](../08-web-application/10-path-traversal.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [Open redirect](../08-web-application/17-open-redirect.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Unicode normalization and case-mapping flaws](../08-web-application/36-unicode-normalization-and-case-mapping-flaws.md)
> **Standards:** CWE-22 / CWE-352 / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Client-side path traversal (CSPT) happens when front-end code builds an API path from attacker-influenced input (a URL parameter, a route segment, a stored value) without encoding it, so dot-segments or extra slashes make the browser send the request to a different endpoint on the same origin. Because the request comes from the victim's own browser with the victim's cookies or bearer token, it behaves like a CSRF that bypasses SameSite cookies and CSRF tokens attached by the client. The control that matters most is encoding every dynamic path segment with `encodeURIComponent` (or a typed URL builder) and rejecting identifiers that do not match the expected format before any request is made.

## 2. How the attack works

Single-page applications commonly read an identifier from the page URL and interpolate it into a fetch call, for example a template such as `/api/orders/${id}/details`. If `id` is not encoded, a value containing `../` segments is normalized by the browser before sending, so the request reaches a sibling or parent path such as another resource type or an administrative action.

In depth:
- **Source of input.** Query parameters, hash fragments, route parameters, `postMessage` data, and values stored server-side then rendered back (stored CSPT) all feed path construction.
- **Sink.** `fetch`, `XMLHttpRequest`, framework HTTP clients and router-driven data loaders that concatenate strings into paths. Browsers resolve dot-segments per the URL standard before sending, and some servers also decode `%2e%2e%2f` sequences, widening the variants.
- **Why it bypasses CSRF defenses.** The request is same-origin, so SameSite cookies are sent; client code usually adds the anti-CSRF header or `Authorization` bearer token to every request it makes, including the redirected one.
- **Impact chain.** The attacker controls the target path but usually not the method or body. Impact therefore depends on which same-method endpoints exist: state-changing GET routes, JSON responses later rendered unsafely (leading to [DOM-based XSS](../08-web-application/05-dom-based-xss.md)), or chained with an [open redirect](../08-web-application/17-open-redirect.md) on the API to leak tokens to an external host.
- **CSPT to CSRF on POST.** Some flows send POST/PUT requests to a path built from a parameter (for example "accept invitation" or "approve item"), letting a crafted link trigger a privileged action with the victim's credentials.

Public research from 2023 onwards documented CSPT in popular products, including CSPT-to-CSRF chains and cache-related variants, which renewed attention on client-side path building.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker crafts link with traversal in an ID parameter"] --> B["Victim opens link while logged in"]
    B --> C["Front end builds API path by string concatenation"]
    C --> D["Browser normalizes path to a different endpoint"]
    D --> E["Request carries victim cookies, CSRF header or bearer token"]
    E --> F["Unintended action or response used unsafely"]
    P1["encodeURIComponent on every path segment"] -.blocks.-> C
    P2["Strict ID format validation before request"] -.blocks.-> C
    P3["No state change on GET and per-action CSRF binding"] -.blocks.-> F
    P4["Server rejects encoded dot-segments"] -.blocks.-> D
    D1["API logs: requests with dot-segments or unexpected Referer route"] -.detects.-> E
```

## 4. Threat model

- **Preconditions:** client code interpolates untrusted input into a request path without encoding; the authenticated client attaches credentials automatically; a reachable endpoint on the same origin produces a useful effect with the method used.
- **Assets at risk / impact:** victim account actions (approve, delete, accept, link), data integrity, token leakage when chained with open redirects, and XSS when the response is rendered unsafely.
- **Affected environments:** SPAs (React, Angular, Vue, Svelte), mobile web views, browser extensions and desktop apps that call same-origin or first-party APIs; API gateways that normalize or decode paths.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Front end | Encode every dynamic path segment with `encodeURIComponent` or a URL builder | Prevent | P1 |
| Front end | Validate identifiers against an allowlist pattern (UUID, numeric) before use | Prevent | P1 |
| Front end | Lint rule banning template-string API paths outside a central client | Prevent | P2 |
| API | No state-changing GET endpoints; require explicit method and body for actions | Prevent | P1 |
| API | Reject requests whose raw path contains dot-segments or encoded slashes | Prevent | P2 |
| API | Bind sensitive actions to the resource ID in the body and re-check authorization | Prevent | P2 |
| API | Remove open redirects on API hosts | Prevent | P2 |
| Monitoring | Alert on API requests with traversal sequences or encoded separators | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Search front-end code for string-built request paths: template literals or `+` concatenation passed to `fetch`, `axios`, `HttpClient`, `$http`, `ky` and router loaders.
- Trace each dynamic segment back to its source: URL, route params, storage, `postMessage`, server data.
- List API endpoints that change state on GET, and endpoints that accept the same method as common read calls.
- Check how the gateway and app servers treat `%2e`, `%2f` and `..` in paths.

### Phase 2 — Implement

1. **Central API client with segment encoding.** All calls go through one helper that encodes segments and validates IDs.

```typescript
const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function apiPath(template: string[], ...segments: string[]): string {
  return template.reduce((path, part, index) => {
    const segment = segments[index];
    if (segment === undefined) return path + part;
    if (!ID_PATTERN.test(segment)) {
      throw new Error("invalid path segment");
    }
    return path + part + encodeURIComponent(segment);
  }, "");
}

// usage: fetch(apiPath`/api/orders/${orderId}/details`)
```

2. **Ban raw path concatenation** with an ESLint `no-restricted-syntax` rule that flags template literals passed directly to `fetch` outside the central client.
3. **Make the server strict.** Reject requests containing dot-segments or encoded slashes before routing, for example in NGINX:

```nginx
# Reject encoded or literal traversal in API paths
if ($request_uri ~* "(\.\./|%2e%2e|%2f)") {
    return 400;
}
```

4. **Move actions off GET** and require the resource ID in the body for sensitive actions, re-authorizing the caller against it on the server.
5. **Remove open redirects** from API hosts so a traversal cannot be chained into an external token leak.

### Phase 3 — Roll out

- **Pilot:** introduce the central client in one application; run the lint rule as a warning to size the backlog.
- **Broad:** migrate all call sites; flip the lint rule to error in CI.
- **Enforce:** enable server-side rejection of traversal sequences after confirming no legitimate IDs contain encoded slashes.
- **Compatibility risks:** identifiers that legitimately contain `/` (file paths, hierarchical keys) need a dedicated query parameter instead of a path segment. **Rollback:** the gateway rule can be put in log-only mode.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Inventory of string-built request paths | Front-end lead | S |
| Central API client and lint rule | Front-end developers | M |
| Remove state-changing GET endpoints | Back-end developers | M |
| Gateway traversal rejection | Platform engineering | S |
| Detection rule | Detection engineering | S |

## 7. Verification and testing

- **Unit tests:** the path helper throws on segments containing `/`, `..`, `%2e` or empty strings, and encodes allowed values unchanged.

```typescript
test("apiPath rejects traversal segments", () => {
  for (const bad of ["..", "../admin", "a/b", "%2e%2e", ""]) {
    expect(() => apiPath`/api/orders/${bad}/details`).toThrow();
  }
  expect(apiPath`/api/orders/${"A1-b2"}/details`).toBe("/api/orders/A1-b2/details");
});
```

- **Static checks:** CI fails on lint violations for raw request path construction.
- **Authorized DAST:** in a test environment, run a scanner with client-side path traversal checks against your SPA routes and confirm no request leaves the intended endpoint.
- **Server check:** requests with traversal sequences in the raw path return 400 at the gateway.

## 8. Detection and monitoring

**Log sources:** gateway and API access logs with the raw request URI, front-end error telemetry (path helper rejections), WAF logs.

**Key signals:** API requests containing dot-segments or encoded separators; sensitive endpoints reached with a `Referer` page route that never calls them; spikes in path-helper validation errors.

```spl
index=web sourcetype=nginx:access uri_path="/api/*"
| regex request_uri="(?i)(\.\./|%2e%2e|%2f)"
| stats count dc(src_ip) AS sources values(http_referer) AS referrers BY uri_path, status
| where count > 5
```

**Expected false positives:** scanners in authorized test windows, broken clients, and legitimate IDs containing encoded characters before migration.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable route and which endpoints were reachable; pull access logs for traversal requests and the sessions involved.
2. **Contain:** deploy the gateway rejection rule and disable the vulnerable front-end route if needed.
3. **Eradicate:** fix path construction through the central client; move affected actions off GET.
4. **Recover:** reverse unintended actions (accepted invitations, approvals, deletions) for affected accounts; rotate any tokens exposed through redirect chains.
5. **Lessons learned:** add the lint rule and unit tests to the shared front-end template.

## 10. Implementation checklist

- [ ] All request paths built through one client that encodes segments
- [ ] Identifiers validated against a strict pattern before use
- [ ] Lint rule blocks raw template-literal paths in CI
- [ ] No state-changing GET endpoints
- [ ] Sensitive actions re-authorize the resource ID from the body
- [ ] Gateway rejects dot-segments and encoded slashes
- [ ] Open redirects removed from API hosts
- [ ] Detection for traversal sequences in API logs

## 11. References

- OWASP Path Traversal (community page) and OWASP Cross-Site Request Forgery Prevention Cheat Sheet
- WHATWG URL Standard — path segment normalization
- MDN Web Docs — `encodeURIComponent`
- OWASP Top 10 2021 — A01 Broken Access Control
- MITRE CWE-22: Improper Limitation of a Pathname to a Restricted Directory; CWE-352: Cross-Site Request Forgery
