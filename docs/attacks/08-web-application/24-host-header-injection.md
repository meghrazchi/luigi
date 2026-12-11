# Host header injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md), [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Open redirect](../08-web-application/17-open-redirect.md), [DNS rebinding](../25-dns-domain/05-dns-rebinding.md)
> **Standards:** OWASP Top 10 2021 A05 Security Misconfiguration / OWASP WSTG-INPV-17

## 1. Summary

Host header injection happens when an application trusts the `Host` header (or forwarding headers such as `X-Forwarded-Host`) supplied by the client and uses it to build links, redirects, cache entries or routing decisions. Because the client fully controls these headers, an attacker can make the application generate password-reset links to their own domain, poison shared caches, or reach internal virtual hosts. The control that matters most is validating the host against an explicit allowlist and building absolute URLs from configuration, never from the request.

## 2. How the attack works

HTTP/1.1 requires a `Host` header so one server can serve many sites, and HTTP/2 carries the same value as `:authority`. Many frameworks expose it through helpers like "get current host" or "build absolute URI". If the web server forwards requests with unexpected hosts to the application (for example through a catch-all default virtual host), the application receives an attacker-chosen value and may trust it.

In depth:
- **Password reset poisoning.** The app emails a reset link built from the request host; the victim receives a genuine email whose link points to the attacker's domain, leaking the reset token when clicked.
- **Cache poisoning.** A page whose links or script sources reflect the host is cached and served to other users.
- **Routing-based SSRF.** Load balancers or reverse proxies that route by `Host` can be steered to internal back ends or metadata services.
- **Virtual host access control bypass.** Internal-only virtual hosts (admin panels, staging) become reachable through a public IP by supplying their name.
- **Ambiguity tricks.** Duplicate `Host` headers, absolute-form request lines, a port suffix, or a conflicting `X-Forwarded-Host` can make proxy and application see different hosts.

It matters because the vulnerable code looks harmless (a link builder or redirect helper), and the impact usually lands in a different feature: account takeover through reset emails, or site-wide compromise through a cache.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends request with forged Host or X-Forwarded-Host"] --> B["Web server accepts unknown host"]
    B --> C["Application trusts header to build URL or route"]
    C --> D1["Reset email link points to attacker domain"]
    C --> D2["Cached page reflects attacker host"]
    C --> D3["Proxy routes to internal back end"]
    D1 --> F["Token theft and account takeover"]
    V["Default server rejects unknown hosts"] -.blocks.-> B
    H["Framework host allowlist"] -.blocks.-> C
    U["Absolute URLs from configuration"] -.blocks.-> D1
    X["Forwarding headers stripped and only trusted from known proxies"] -.blocks.-> C
    R["Proxy routes only to fixed upstreams"] -.blocks.-> D3
    B --> M1["Alert on requests with unknown Host values"]
    D1 --> M2["Alert on outbound emails with non-canonical domains"]
```

## 4. Threat model

- **Preconditions:** the web server or load balancer forwards requests with unrecognized `Host` values; the application reads `Host`, `X-Forwarded-Host` or similar to build URLs, select tenants or route; for cache or reset abuse, a cache or email flow uses the result.
- **Assets at risk / impact:** user accounts (via reset tokens), integrity of cached content, internal services reachable by host routing, and tenant isolation in multi-tenant apps.
- **Affected environments:** Django, Rails, Laravel, Spring, ASP.NET Core, Express and PHP applications; NGINX, Apache, HAProxy and cloud load balancers; multi-tenant SaaS selecting tenants by hostname.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Web server | Catch-all default server that rejects unknown hosts | Prevent | P1 |
| Application | Framework host allowlist (`ALLOWED_HOSTS`, `config.hosts`, `AllowedHosts`) | Prevent | P1 |
| Application | Build absolute URLs (emails, redirects, canonical links) from configuration | Prevent | P1 |
| Proxy | Strip client `X-Forwarded-Host`; trust forwarding headers only from known proxies | Prevent | P1 |
| Proxy | Route by fixed `server_name` to fixed upstreams; never proxy to a host taken from the request | Prevent | P1 |
| Application | Tenant lookup validated against a registered-domain table | Prevent | P2 |
| Cache | Include host in cache key; strip forwarding headers before cache | Prevent | P2 |
| Monitoring | Alerts on unknown host values and host allowlist rejections | Detect | P2 |
| Response | Reset-token invalidation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory virtual hosts and default servers on every web server and load balancer; note which one answers unknown hosts.
- Grep code for host-derived URL builders: Django `request.get_host()` / `build_absolute_uri()`, Rails `request.host` / `*_url` helpers, Laravel `url()` with request host, ASP.NET `Request.Host`, Express `req.hostname` / `req.get('host')`, PHP `$_SERVER['HTTP_HOST']`.
- Check framework proxy trust settings: Django `USE_X_FORWARDED_HOST`, Express `trust proxy`, ASP.NET Core `ForwardedHeadersOptions`, Spring `server.forward-headers-strategy`.
- Review email templates (password reset, invitations, verification) for how links are built.

### Phase 2 — Implement

1. **Reject unknown hosts at the web server.** In NGINX, add a default server that closes connections for any host not explicitly configured:

```nginx
server {
    listen 80  default_server;
    listen 443 ssl default_server;
    ssl_reject_handshake on;     # NGINX 1.19.4+: no certificate for unknown SNI
    server_name _;
    return 444;                  # close without response
}

server {
    listen 443 ssl;
    server_name www.example.com;
    # ... real site
}
```

2. **Enable the framework host allowlist.**

```python
# Django settings.py
ALLOWED_HOSTS = ["www.example.com", "api.example.com"]
USE_X_FORWARDED_HOST = False
```

```ruby
# Rails config/environments/production.rb (HostAuthorization middleware)
config.hosts << "www.example.com"
config.hosts << "api.example.com"
```

```json
{ "AllowedHosts": "www.example.com;api.example.com" }
```

The last block is ASP.NET Core `appsettings.json`, enforced by host filtering middleware.

3. **Build absolute URLs from configuration.** Never use the request host in emails or redirects.

```javascript
// Express
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL; // e.g. https://www.example.com

function resetLink(token) {
  const url = new URL("/reset-password", PUBLIC_BASE_URL);
  url.searchParams.set("token", token);
  return url.toString();
}
```

4. **Trust forwarding headers only from known proxies.** Express: `app.set("trust proxy", ["10.0.0.0/8"])` rather than `true`; ASP.NET Core: set `KnownProxies`/`KnownNetworks` in `ForwardedHeadersOptions`; Werkzeug `ProxyFix` with explicit `x_host` counts. At the edge, overwrite `X-Forwarded-Host` with the validated host.
5. **Fix proxy routing.** Never use `$host` or `$http_host` to choose an upstream; map each `server_name` to a fixed upstream.
6. **Multi-tenant apps:** resolve the tenant from a registered-domain table and reject unknown domains with 404 or 421.
7. **Cache layer:** keep host in the cache key and strip client forwarding headers before the cache (see web cache poisoning).

### Phase 3 — Roll out

- **Pilot:** add the reject-unknown default server and framework allowlist in staging; check logs for legitimate hosts that would be rejected (health checks, IP-based probes, alternate domains).
- **Broad:** apply to production one property at a time, with health checks updated to send the correct host.
- **Enforce:** configuration tests in CI for the default server and allowlist; code review rule against host-derived URLs.
- **Compatibility risks:** load balancer health checks by IP, legacy domains, and mobile apps pinned to old hostnames may be rejected. **Rollback:** add the missing host to the allowlist rather than disabling the check.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Default server and virtual host review | Platform / web operations | S |
| Framework allowlists and proxy trust | Application developers | S |
| Replace host-derived URL builders | Application developers | M |
| Proxy routing review | Platform / network | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Server config:** send a request with an unregistered `Host` value to staging and confirm the connection is closed or a 4xx is returned, never the application page.

```bash
# Expect connection closed (curl error 52) or 4xx; never 200 with app content
curl -sk -o /dev/null -w "%{http_code}\n" \
  -H "Host: unregistered.invalid" https://staging.example.com/
```

- **Unit test:** assert generated reset links always use the configured base URL regardless of the request host.

```python
from django.test import override_settings

@override_settings(ALLOWED_HOSTS=["www.example.com"])
def test_unknown_host_rejected(client):
    resp = client.get("/", HTTP_HOST="unregistered.invalid")
    assert resp.status_code == 400

def test_reset_link_uses_configured_base(client, mailoutbox, user):
    client.post("/password-reset/", {"email": user.email},
                HTTP_HOST="www.example.com", HTTP_X_FORWARDED_HOST="other.invalid")
    assert "https://www.example.com/" in mailoutbox[0].body
    assert "other.invalid" not in mailoutbox[0].body
```

- **Authorized scanning:** include host header checks in authorized, in-scope DAST runs against staging.

## 8. Detection and monitoring

**Log sources:** web server and load balancer access logs (log the `Host` header), framework security logs (Django `django.security.DisallowedHost`), CDN logs, outbound email logs.

**Key signals:**
- Requests whose `Host` is not on the allowlist, or that carry `X-Forwarded-Host` from the internet.
- Bursts of Django `DisallowedHost` or ASP.NET host filtering rejections.
- Password reset requests where the request host differs from the canonical domain.

```kql
// Placeholder table: WebAccessLogs
let allowed = dynamic(["www.example.com", "api.example.com"]);
WebAccessLogs
| where TimeGenerated > ago(1h)
| where not(Host in~ (allowed)) or isnotempty(XForwardedHost)
| summarize Requests = count(), Hosts = make_set(Host, 10), Paths = make_set(Url, 10) by ClientIp
| order by Requests desc
```

**Expected false positives:** internet-wide scanners hitting the IP address directly, health checks without a host name, and legitimate alternate domains missing from the allowlist.

## 9. Incident response playbook

1. **Triage:** identify which feature used the forged host (reset email, cache, routing) and confirm with logs.
2. **Contain:** enable the host allowlist or default-deny server immediately; purge caches that may hold poisoned entries.
3. **Scope:** list password reset or invitation emails sent while the flaw was exposed whose links used non-canonical hosts; check proxy logs for requests routed to internal upstreams.
4. **Eradicate:** replace host-derived URL builders with configured base URLs; fix proxy routing.
5. **Recover:** invalidate all outstanding reset and invitation tokens; force password resets for accounts whose tokens may have leaked; review sessions created after suspicious resets.
6. **Lessons learned:** add host-header test cases to CI and to the review checklist for any feature that emails links.

## 10. Implementation checklist

- [ ] Default server rejects unknown hosts on every listener
- [ ] Framework host allowlist enabled (`ALLOWED_HOSTS`, `config.hosts`, `AllowedHosts`)
- [ ] Absolute URLs in emails and redirects built from configured base URL
- [ ] Client `X-Forwarded-Host` stripped at the edge
- [ ] Forwarding headers trusted only from known proxy addresses
- [ ] Proxy upstreams fixed per `server_name`, never taken from the request
- [ ] Tenant resolution validated against registered domains
- [ ] Host included in cache keys
- [ ] Unit tests for reset links and unknown-host rejection in CI
- [ ] Alerts on unknown hosts and `DisallowedHost` bursts
- [ ] Runbook covers reset-token invalidation

## 11. References

- OWASP Web Security Testing Guide — WSTG-INPV-17 Testing for Host Header Injection
- PortSwigger Web Security Academy — HTTP Host header attacks
- OWASP Forgot Password Cheat Sheet
- RFC 9110 — HTTP Semantics (Host and `:authority`)
- Django documentation — `ALLOWED_HOSTS` and `USE_X_FORWARDED_HOST`
- Ruby on Rails Guides — Configuring Rails Applications (`config.hosts`)
- Microsoft Learn — ASP.NET Core host filtering and Forwarded Headers Middleware
- NGINX documentation — `server_name`, `default_server`, `ssl_reject_handshake`
