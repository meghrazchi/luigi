# Web cache poisoning

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Web cache deception](../08-web-application/22-web-cache-deception.md), [Host header injection](../08-web-application/24-host-header-injection.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md)
> **Standards:** CAPEC-141 / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Web cache poisoning happens when an attacker gets a shared cache (CDN, reverse proxy, framework cache) to store a harmful response under a cache key that ordinary users will request. Because the cache then serves that response to everyone, a single request can turn into stored XSS, a site-wide redirect or a denial of service. The control that matters most is making sure every input that changes the response is either part of the cache key or stripped before it reaches the origin, and that dynamic responses are not cached by shared caches at all.

## 2. How the attack works

A cache decides whether two requests are "the same" using a cache key, usually the method, host, path and query string. Anything not in the key is **unkeyed**. If the origin uses an unkeyed input (a header, cookie or ignored parameter) to build the response, a request carrying a crafted value produces a response that the cache stores and replays to every user who sends the matching key.

In depth:
- **Unkeyed headers.** Frameworks often trust forwarding headers such as `X-Forwarded-Host`, `X-Forwarded-Proto` or `X-Original-URL` to build absolute URLs, script sources or redirects. If the cache does not key on them, the attacker's value is reflected into a cached page.
- **Unkeyed or normalized parameters.** Caches commonly exclude tracking parameters (for example `utm_*`) from the key or normalize the query string differently from the origin, so a parameter the origin acts on is invisible to the cache ("parameter cloaking").
- **Fat GET and method confusion.** Some origins read a body on `GET` or honor method-override headers, while the cache keys only on the URL.
- **Cache-poisoned denial of service (CPDoS).** An oversized header, an invalid header character or a method override makes the origin return an error, and the cache stores the error page for the normal URL.
- **Chaining.** Poisoning amplifies other bugs: reflected XSS becomes stored for all users, an open redirect becomes site-wide, and request smuggling can poison the cache without any unkeyed header.

It matters because CDNs and reverse proxies sit in front of almost every public site, and the impact scales with traffic: one poisoned entry on a home page or a shared JavaScript file affects every visitor until the entry expires or is purged. Public research since 2018 has shown it across major CDNs and frameworks, usually caused by mismatches between what the cache keys on and what the application reads.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends request with unkeyed input"] --> B["Cache miss forwards request to origin"]
    B --> C["Origin reflects unkeyed input into response"]
    C --> D["Cache stores response under normal key"]
    D --> E["Victims receive poisoned response"]
    E --> F["XSS, redirect or denial of service at scale"]
    S["Edge strips unknown forwarding headers"] -.blocks.-> B
    K["Cache key includes every input that varies output"] -.blocks.-> D
    O["Origin ignores untrusted headers for URLs"] -.blocks.-> C
    N["Cache-Control private or no-store on dynamic pages"] -.blocks.-> D
    E1["Error responses not cached"] -.blocks.-> D
    D --> M1["Alert on cached body hash change per key"]
    A --> M2["Alert on unusual forwarding headers at edge"]
```

## 4. Threat model

- **Preconditions:** a shared cache sits in front of the application; the origin builds part of a response from an input the cache does not key on; the response is cacheable (explicit `Cache-Control: public`/`s-maxage`, heuristic caching, or CDN rules that cache by path or extension).
- **Assets at risk / impact:** integrity of pages and scripts served to all users; session tokens and credentials via injected script; availability when error pages are cached; brand trust and SEO when redirects are poisoned.
- **Affected environments:** CDNs (Cloudflare, Akamai, Fastly, CloudFront, Azure Front Door), reverse proxies (Varnish, NGINX `proxy_cache`, Apache `mod_cache`), framework or application caches, and any app that trusts `X-Forwarded-*` or method-override headers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge/CDN | Strip or overwrite forwarding headers from clients; only the edge sets them | Prevent | P1 |
| Edge/CDN | Cache only explicitly cacheable content; default to no caching for dynamic routes | Prevent | P1 |
| Edge/CDN | Do not cache error responses, or cache them for seconds only | Prevent | P1 |
| Origin | Build absolute URLs from configuration, not request headers | Prevent | P1 |
| Origin | Send `Cache-Control: private` or `no-store` on personalized responses | Prevent | P1 |
| Origin | `Vary` on any header that legitimately changes output | Prevent | P2 |
| Origin | Reject bodies on `GET` and disable method-override headers | Prevent | P2 |
| Edge/CDN | Normalize query strings identically at cache and origin | Prevent | P2 |
| Monitoring | Alert on body hash changes per cache key and unusual header use | Detect | P2 |
| Response | Purge-by-key/tag runbook and CDN API access | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every caching layer per hostname: CDN, load balancer, reverse proxy, application cache. Record the cache key definition and TTL rules for each.
- For each cacheable route, list every request input the origin reads: headers (`Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Original-URL`, `X-HTTP-Method-Override`), cookies and query parameters.
- Compare the two lists: any input that influences the response and is not in the key is an exposure.
- Check what the CDN does with query strings (excluded parameters, sorting, case) and with error status codes.
- Review framework settings that trust proxy headers (for example Django `USE_X_FORWARDED_HOST`, Express `trust proxy`, Spring `server.forward-headers-strategy`).

### Phase 2 — Implement

1. **Strip client-supplied forwarding headers at the edge** and set them only from trusted values. In NGINX acting as the first proxy:

```nginx
location / {
    # Overwrite, never append, client-supplied values
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-Host  $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Original-URL    "";
    proxy_set_header X-Rewrite-URL     "";
    proxy_set_header X-HTTP-Method-Override "";
    proxy_pass http://app_upstream;
}
```

2. **Define an explicit cache key and cache only what is meant to be shared.** In Varnish, remove risky headers in `vcl_recv` and refuse to cache personalized or error responses:

```vcl
sub vcl_recv {
    unset req.http.X-Forwarded-Host;
    unset req.http.X-Original-URL;
    unset req.http.X-HTTP-Method-Override;
    if (req.method != "GET" && req.method != "HEAD") { return (pass); }
    if (req.http.Authorization || req.http.Cookie ~ "session=") { return (pass); }
}

sub vcl_backend_response {
    if (beresp.status >= 400) { set beresp.ttl = 0s; set beresp.uncacheable = true; }
    if (beresp.http.Cache-Control ~ "(private|no-store)") { set beresp.uncacheable = true; }
}
```

3. **Build URLs from configuration at the origin.** Never derive script sources, canonical links or redirect targets from request headers.

```python
# settings.py (Django)
ALLOWED_HOSTS = ["www.example.com"]
USE_X_FORWARDED_HOST = False          # default; keep it off unless the edge sets it
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")  # only if edge overwrites it
PUBLIC_BASE_URL = "https://www.example.com"  # use this for absolute links
```

4. **Mark dynamic responses uncacheable by shared caches.** Use `Cache-Control: private, no-store` for personalized pages, and `Cache-Control: public, max-age=..., immutable` only for fingerprinted static assets.

```javascript
// Express: default to no shared caching, opt in for static assets
app.use((req, res, next) => {
  res.set("Cache-Control", "private, no-store");
  next();
});
app.use("/assets", express.static("dist", { immutable: true, maxAge: "365d" }));
```

5. **Use `Vary` honestly.** If a header legitimately changes the response (for example `Accept-Encoding`, `Accept-Language`), send `Vary` for it or add it to the CDN cache key. Avoid varying on high-cardinality headers such as `User-Agent`.
6. **Disable fat GET and method override.** Reject request bodies on `GET`/`HEAD` and remove method-override middleware unless strictly needed.
7. **Align query-string handling.** If the CDN excludes parameters from the key, ensure the origin ignores them too, or include them in the key.
8. **Limit error caching.** Configure the CDN to bypass cache for 4xx/5xx or set a very short TTL, so CPDoS cannot persist.

### Phase 3 — Roll out

- **Pilot:** apply header stripping and the explicit cache policy to one hostname; monitor cache hit ratio and origin load for a week.
- **Broad:** roll the edge configuration to all hostnames through infrastructure as code; add the `Cache-Control` defaults to shared framework middleware.
- **Enforce:** block deploys whose CDN configuration caches routes not on the approved list; review cache rules on every new route.
- **Compatibility risks:** lower hit ratio and higher origin load; apps that relied on `X-Forwarded-Host` for multi-tenant routing. **Rollback:** keep the previous CDN configuration version and revert through the CDN's versioned config or IaC; never roll back header stripping without a compensating origin fix.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Cache layer and key inventory | Platform / SRE | M |
| Edge header stripping and cache policy | Platform / CDN owners | M |
| Origin URL building and `Cache-Control` defaults | Application developers | M |
| Error-caching and query normalization rules | Platform / CDN owners | S |
| Detection and purge runbook | SOC / SRE | S |

## 7. Verification and testing

- **Header stripping:** from a test client, send a request with a benign marker value in `X-Forwarded-Host` to staging and confirm the origin access log shows the edge-set value, not the marker.
- **Cache policy:** confirm with response headers (`Cache-Control`, `Age`, CDN status headers such as `CF-Cache-Status` or `X-Cache`) that personalized routes are never `HIT` and error responses are not cached.
- **Integration test:** assert that a response for the same URL is byte-identical regardless of non-keyed header values.

```python
def test_unkeyed_header_not_reflected(client):
    base = client.get("/").content
    marked = client.get("/", headers={"X-Forwarded-Host": "marker.invalid"}).content
    assert b"marker.invalid" not in marked
    assert base == marked
```

- **Authorized scanning:** run an authorized, in-scope DAST or cache-poisoning check against staging with a cache-buster parameter so production users are never affected.

## 8. Detection and monitoring

**Log sources:** CDN/edge request logs (with request headers and cache status), reverse proxy logs, origin access logs, synthetic monitoring of key pages.

**Key signals:**
- Requests carrying forwarding or override headers from the internet (they should be rare once stripped at the first hop).
- Changes in response body hash or size for the same cache key without a deploy.
- Cached 4xx/5xx responses on high-traffic URLs.

```kql
// Placeholder table: CdnRequestLogs
CdnRequestLogs
| where TimeGenerated > ago(1h)
| where isnotempty(RequestHeader_XForwardedHost) or isnotempty(RequestHeader_XOriginalUrl)
| summarize Requests = count(), Paths = make_set(RequestPath, 20) by ClientIp
| where Requests > 10
| order by Requests desc
```

**Expected false positives:** legitimate upstream proxies or partner integrations that send forwarding headers, monitoring tools, and content changes from planned deploys.

## 9. Incident response playbook

1. **Triage:** confirm which cache key is poisoned, what the cached response contains and when it was stored (`Age`, CDN logs).
2. **Contain:** purge the affected keys or tags immediately; if the source input is known, add an edge rule to strip or block it; temporarily bypass the cache for the affected path if needed.
3. **Scope:** use CDN logs to count users served the poisoned entry and identify the originating requests and clients.
4. **Eradicate:** fix the origin so the input is no longer reflected, or add it to the cache key; add a regression test.
5. **Recover:** re-warm the cache from clean origin responses; if script injection reached users, invalidate sessions and notify affected users as required.
6. **Lessons learned:** add the header or parameter to the edge strip list for all hostnames and to the cache-key review checklist.

## 10. Implementation checklist

- [ ] Cache layers and cache-key definitions inventoried per hostname
- [ ] Client-supplied `X-Forwarded-*`, `X-Original-URL` and method-override headers stripped at the first hop
- [ ] Absolute URLs built from configuration, not request headers
- [ ] Personalized responses send `Cache-Control: private, no-store`
- [ ] Only fingerprinted static assets cached long-term
- [ ] `Vary` or cache key covers every header that legitimately changes output
- [ ] Error responses not cached or cached only briefly
- [ ] Query-string handling identical at cache and origin
- [ ] Bodies on `GET` rejected and method override disabled
- [ ] Integration test for unkeyed header reflection in CI
- [ ] Alerts on body hash changes per key and on forwarding headers from the internet
- [ ] Purge runbook with CDN API access tested

## 11. References

- PortSwigger Web Security Academy — Web cache poisoning
- James Kettle, "Practical Web Cache Poisoning" (PortSwigger Research, 2018)
- RFC 9111 — HTTP Caching
- RFC 9110 — HTTP Semantics (`Vary`)
- OWASP Web Security Testing Guide
- MITRE CAPEC-141: Cache Poisoning
- CDN vendor documentation on cache keys and cache rules (Cloudflare, Akamai, Fastly, Amazon CloudFront)
