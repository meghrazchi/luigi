# Web cache deception

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md), [Path traversal](../08-web-application/10-path-traversal.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken access control](../08-web-application/14-broken-access-control.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md)
> **Standards:** CWE-524 / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Web cache deception tricks a shared cache into storing a victim's private, authenticated page as if it were a public static file, so the attacker can later fetch it from the cache. It works because the cache and the origin interpret the same URL differently: the cache sees "a `.css` file", the origin sees "the account page". The control that matters most is that the origin marks every authenticated response `Cache-Control: no-store` (or `private`) and that the cache respects origin headers instead of caching by file extension or path pattern alone.

## 2. How the attack works

The attacker lures a logged-in victim to a URL that the origin routes to a sensitive dynamic page but that the cache considers static and cacheable. The victim's browser fetches it with their session cookie, the origin returns their private data, and the cache stores that response under a public key. The attacker then requests the same URL without credentials and receives the cached copy.

In depth:
- **Path confusion.** Many frameworks ignore trailing path segments or treat them as parameters, so `/account/settings/anything.css` still renders the settings page, while a CDN rule "cache all `.css`" stores it.
- **Delimiter discrepancies.** Characters such as `;`, encoded slashes, `%23` or `%3F` may be treated as delimiters by the origin but as part of the path by the cache, or the reverse.
- **Normalization discrepancies.** Dot-segments and percent-encoding are resolved differently by cache and origin, so a path that the cache maps to a static directory resolves to a dynamic endpoint at the origin.
- **Static directory rules.** Rules like "cache everything under `/static/`" are dangerous if a crafted path can reach dynamic content while still matching the prefix at the cache.

It matters because the leaked data can include names, addresses, API keys, CSRF tokens and session-bound content, and the attack needs only one click from the victim. The technique was publicly described in 2017 against a large payment provider and has since been found across many CDN-fronted sites.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker lures victim to crafted URL"] --> B["Victim browser sends request with session cookie"]
    B --> C["Origin routes URL to private dynamic page"]
    C --> D["Cache treats URL as static and stores response"]
    D --> E["Attacker fetches same URL without credentials"]
    E --> F["Private data disclosed from cache"]
    R["Strict routing rejects extra path segments"] -.blocks.-> C
    H["Origin sends Cache-Control no-store on authenticated pages"] -.blocks.-> D
    X["Cache honors origin headers and checks content type"] -.blocks.-> D
    K["Bypass cache when Cookie or Authorization present"] -.blocks.-> D
    D --> M1["Alert on cached responses with Set-Cookie or private markers"]
    E --> M2["Alert on cache hits for static-like paths under account routes"]
```

## 4. Threat model

- **Preconditions:** a shared cache caches by extension or path pattern and overrides or ignores origin `Cache-Control`; the origin serves a sensitive page for a URL that also matches a cacheable pattern; the victim is authenticated and follows a link.
- **Assets at risk / impact:** confidentiality of personal data, account details, API keys and anti-CSRF tokens; possible account takeover if tokens in the page are reusable.
- **Affected environments:** CDN and reverse-proxy deployments with extension-based or directory-based caching rules; frameworks with lenient routing (path parameters, suffix matching, trailing segment tolerance); single-page apps whose API responses are cached at the edge.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Origin | `Cache-Control: no-store` on every authenticated or personalized response | Prevent | P1 |
| Edge/CDN | Respect origin cache headers; do not force-cache by extension | Prevent | P1 |
| Edge/CDN | Bypass cache when `Cookie` session or `Authorization` is present on non-static routes | Prevent | P1 |
| Origin | Strict routing that returns 404 for unexpected trailing segments or suffixes | Prevent | P1 |
| Edge/CDN | Content-type and extension consistency check before caching | Prevent | P2 |
| Edge/CDN | Cache only from dedicated static hostnames or exact static paths | Prevent | P2 |
| Origin | Consistent URL normalization and delimiter handling between layers | Prevent | P2 |
| Monitoring | Detect cached responses that set cookies or contain user markers | Detect | P2 |
| Response | Purge runbook and token rotation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every CDN and proxy caching rule; flag rules that cache by extension (`.css`, `.js`, `.png`, `.ico`) or directory prefix and that override origin TTLs ("cache everything", "edge TTL ignores origin").
- List all authenticated routes and confirm what `Cache-Control` they return today.
- Check framework routing for leniency: does `/account/profile/x.css` or `/account/profile;x.css` still return the profile page?
- Identify whether static assets are on a separate hostname (preferred) or mixed with dynamic routes.

### Phase 2 — Implement

1. **Mark authenticated responses uncacheable at the origin**, centrally in middleware so new routes inherit it.

```python
# Django middleware: no shared caching for any authenticated response
class NoStoreForAuthenticated:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.user.is_authenticated:
            response["Cache-Control"] = "no-store, private"
            response["Vary"] = "Cookie"
        return response
```

2. **Make routing strict.** Return 404 for unexpected path suffixes rather than silently serving the parent route. In Spring MVC, keep suffix pattern matching disabled (the default since 5.3):

```java
@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void configurePathMatch(PathMatchConfigurer configurer) {
        configurer.setUseSuffixPatternMatch(false);   // deprecated API; false is the safe value
        configurer.setUseTrailingSlashMatch(false);
    }
}
```

3. **Make the cache honor origin headers.** Remove "cache everything" or forced edge TTL rules on dynamic hostnames; cache static content only where the origin sends `public` with a `max-age`.

```nginx
proxy_cache_path /var/cache/nginx keys_zone=static:50m;
location /assets/ {
    proxy_cache static;
    proxy_cache_valid 200 1h;          # used only when origin gives no explicit header
    proxy_ignore_headers Set-Cookie;   # assets must never set cookies
    proxy_pass http://app_upstream;
}
location / {
    proxy_no_cache 1;                  # dynamic routes never cached
    proxy_cache_bypass 1;
    proxy_pass http://app_upstream;
}
```

4. **Bypass cache for authenticated traffic** on non-static routes: if a session cookie or `Authorization` header is present, do not store the response.
5. **Enable CDN-side protections** where available, such as Cloudflare Cache Deception Armor, which only caches when the response content type matches the URL extension. Prefer exact static paths over extension rules.
6. **Serve static assets from a dedicated cookieless hostname** (for example a static subdomain) and do not cache the application hostname by extension at all.
7. **Align normalization.** Ensure the cache and the origin decode and normalize paths the same way, and reject encoded delimiters (`%2F`, `%3B`) on dynamic routes.

### Phase 3 — Roll out

- **Pilot:** apply `no-store` middleware and strict routing to the account area first; verify cache hit ratio on static assets is unchanged.
- **Broad:** replace extension-based rules with path- and hostname-based rules across all properties via IaC.
- **Enforce:** CI check that fails when an authenticated route response lacks `no-store`/`private`; CDN config review in change management.
- **Compatibility risks:** strict routing can break clients relying on trailing slashes or suffixes; `no-store` disables back/forward cache for those pages. **Rollback:** revert the routing change per route; keep the `no-store` header and the CDN rule change since they are low risk.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CDN rule inventory and replacement | Platform / CDN owners | M |
| `no-store` middleware for authenticated responses | Application developers | S |
| Strict routing configuration | Application developers | M |
| Static hostname split | Platform / frontend team | M |
| Detection and purge runbook | SOC / SRE | S |

## 7. Verification and testing

- **Header check:** for each authenticated route, confirm the response carries `Cache-Control: no-store` or `private`.
- **Routing test:** assert that appending a static-looking suffix to a sensitive route returns 404, not the page.

```python
import pytest

@pytest.mark.parametrize("suffix", ["/x.css", ";x.js", "/..%2Fx.png"])
def test_sensitive_route_rejects_suffix(auth_client, suffix):
    resp = auth_client.get("/account/settings" + suffix)
    assert resp.status_code == 404

def test_authenticated_response_not_cacheable(auth_client):
    resp = auth_client.get("/account/settings")
    assert "no-store" in resp["Cache-Control"]
```

- **Edge check in staging:** request a static-looking variant of a sensitive URL while logged in with a test account, then request it again without cookies and confirm the edge returns a miss or 404 and never the private body.
- **Authorized scanning:** include web cache deception checks in authorized, in-scope DAST runs against staging.

## 8. Detection and monitoring

**Log sources:** CDN logs with cache status, content type and response size; origin access logs; WAF logs.

**Key signals:**
- Cache `HIT` for URLs under authenticated prefixes (`/account`, `/profile`, `/api/me`).
- Cached responses whose content type is `text/html` or `application/json` while the URL ends in a static extension.
- Responses with `Set-Cookie` that were stored by the cache.

```spl
index=cdn_logs cache_status=HIT
| regex uri_path="(?i)^/(account|profile|settings|api/me).*\.(css|js|png|jpg|ico|svg)$"
| stats count values(content_type) AS types BY host uri_path
| sort - count
```

(`index=cdn_logs` is a placeholder index name.)

**Expected false positives:** legitimate static assets that happen to live under an account path, and security testing by authorized teams.

## 9. Incident response playbook

1. **Triage:** identify the cached URL pattern and confirm whether private content was stored (inspect the cached object, not a fresh origin response).
2. **Contain:** purge the affected path patterns; add an edge rule that bypasses cache for the affected prefix.
3. **Scope:** use CDN logs to find which cached objects were served to which clients and which user accounts' data was in them.
4. **Eradicate:** add `no-store` at the origin, tighten routing, replace the extension-based cache rule.
5. **Recover:** rotate any tokens or API keys exposed in cached pages; invalidate affected sessions; notify affected users per breach obligations.
6. **Lessons learned:** add the pattern to CDN configuration review and to the authenticated-route CI check.

## 10. Implementation checklist

- [ ] All CDN/proxy rules inventoried; extension-based and forced-TTL rules flagged
- [ ] Middleware sets `Cache-Control: no-store, private` on authenticated responses
- [ ] Strict routing returns 404 for unexpected suffixes and delimiters
- [ ] Cache honors origin `Cache-Control` on dynamic hostnames
- [ ] Cache bypassed when session cookie or `Authorization` present
- [ ] Content-type versus extension check enabled at the CDN where available
- [ ] Static assets served from a dedicated cookieless hostname
- [ ] Path normalization consistent between cache and origin
- [ ] CI tests for suffix handling and `no-store` headers
- [ ] Alert on cache hits under authenticated prefixes
- [ ] Purge and token-rotation runbook tested

## 11. References

- PortSwigger Web Security Academy — Web cache deception
- Omer Gil, "Web Cache Deception Attack" (2017)
- RFC 9111 — HTTP Caching (`no-store`, `private`)
- OWASP Web Security Testing Guide
- MITRE CWE-524: Use of Cache Containing Sensitive Information
- Cloudflare documentation — Cache Deception Armor
- Spring Framework documentation — path matching configuration
