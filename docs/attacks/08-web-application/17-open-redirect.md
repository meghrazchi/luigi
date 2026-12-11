# Open redirect

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Phishing](../12-social-engineering/01-phishing.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Reflected XSS](../08-web-application/03-reflected-xss.md)
> **Standards:** CWE-601 (URL Redirection to Untrusted Site) / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

An open redirect exists when a redirect parameter accepts any URL, so links on the trusted site silently forward victims to attacker pages. On its own it lends credibility to phishing; chained with OAuth/OIDC flows it can leak authorization codes or tokens to an attacker-controlled callback, raising the effective severity. The control that matters most: accept only relative paths or opaque mapping keys for redirect targets, and register exact `redirect_uri` values at the identity provider.

## 2. How the attack works

A redirect parameter (commonly `next`, `returnUrl`, `redirect`, `continue`, `url`) accepts any URL, so links to the trusted site silently forward victims to attacker pages.

It lends credibility to phishing — the link really is on the trusted domain, so users and mail filters that check the visible host are fooled. It is also chained to steal OAuth tokens or codes by redirecting the flow to an attacker-controlled callback: if the IdP accepts a broadly-matched `redirect_uri` on the trusted domain and that domain has an open redirect, the code or token is forwarded onward to the attacker.

Naive validation fails because browsers treat several forms as absolute external URLs even when they look relative: protocol-relative `//host`, backslash variants such as `/\host`, scheme-prefixed values, and percent-encoded versions of these. Prefix or substring checks (`startswith("https://example.com")`) are also bypassable with look-alike hosts.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker crafts link on trusted domain with redirect parameter"] --> A2["Victim clicks trusted-looking link"]
    A2 --> A3["App reads redirect parameter"]
    A3 --> A4["App issues redirect to external host"]
    A4 --> A5["Victim lands on attacker page or token leaks to attacker callback"]
    C1["User awareness and mail link scanning"] -.blocks.-> A2
    C2["Relative-path only or opaque mapping keys"] -.blocks.-> A3
    C3["Framework helper such as IsLocalUrl or url_has_allowed_host_and_scheme"] -.blocks.-> A4
    C4["Interstitial for permitted external targets"] -.blocks.-> A5
    C5["Exact redirect_uri registration at IdP"] -.blocks.-> A5
    D1["Detect: redirect host not in allowlist"] -.monitors.-> A4
    D2["Detect: IdP redirect_uri mismatch errors"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** an endpoint redirects based on user-controlled input; validation is absent or bypassable; for token theft, an OAuth/OIDC client registered with wildcard or prefix-matched redirect URIs.
- **Assets at risk / impact:** user credentials (phishing via trusted domain), OAuth authorization codes and access tokens, brand trust, and session integrity when chained with other flaws.
- **Affected environments:** any web framework (Django, ASP.NET Core, Spring, Express, Rails, PHP); login and logout flows, SSO and OAuth callbacks, link trackers, marketing click-through endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Accept only relative paths starting with a single `/`, or opaque mapping keys | Prevent | P1 |
| Code | Use framework helpers for local-URL validation | Prevent | P1 |
| Code | Allowlist of external redirect targets compared by parsed host | Prevent | P2 |
| UX | Interstitial warning for permitted external redirects | Prevent | P2 |
| Identity | Exact `redirect_uri` registration and exact-match validation | Prevent | P1 |
| CI | Unit tests for bypass variants | Prevent | P1 |
| Logs | Alert on non-allowlisted redirect hosts | Detect | P2 |
| IdP logs | Alert on `redirect_uri` mismatch errors | Detect | P3 |
| Operations | Playbook for phishing campaign abusing redirect | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory redirect sinks: Django `redirect()` / `HttpResponseRedirect`, ASP.NET `Redirect()`, Spring `redirect:` view names and `sendRedirect`, Express `res.redirect()`, client-side `window.location` assignments from query parameters.
- Grep for common parameter names (`next`, `returnUrl`, `redirect_uri`, `continue`, `url`, `dest`).
- Audit IdP app registrations for wildcard or overly broad redirect URIs.
- Review access logs for redirect parameters currently carrying absolute URLs to understand legitimate use.

### Phase 2 — Implement

1. Accept only relative paths starting with a single `/` (reject `//`, `/\`, and schemes), or map opaque keys to destinations (`?next=billing` -> `/account/billing`).

```python
REDIRECTS = {"billing": "/account/billing", "home": "/"}

def safe_next(key: str) -> str:
    return REDIRECTS.get(key, "/")
```

2. Use framework helpers. Django `url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}, require_https=True)`:

```python
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme

def login_done(request):
    target = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=True
    ):
        target = "/"
    return redirect(target)
```

3. ASP.NET Core: `Url.IsLocalUrl()` / `LocalRedirect()` (`LocalRedirect` throws if the URL is not local, so validate first).

```csharp
if (!Url.IsLocalUrl(returnUrl)) returnUrl = "/";
return LocalRedirect(returnUrl);
```

4. Spring: perform an allowlist check before returning `redirect:`.

```java
private static final Set<String> ALLOWED_HOSTS = Set.of("app.example.com");

String safeRedirect(String target) {
    URI uri = URI.create(target).normalize();
    if (uri.getHost() == null && target.startsWith("/") && !target.startsWith("//")
            && !target.startsWith("/\\")) {
        return "redirect:" + target;
    }
    if ("https".equals(uri.getScheme()) && ALLOWED_HOSTS.contains(uri.getHost())) {
        return "redirect:" + uri;
    }
    return "redirect:/";
}
```

5. For OAuth/OIDC, register exact `redirect_uri` values (no wildcards) at the IdP and enforce exact-match validation; use PKCE and the `state` parameter so a leaked code alone is less useful.
6. Show an interstitial ("You are leaving example.com") for any permitted external target, displaying the full destination host.
7. Log every rejected redirect with the parsed host for detection.

### Phase 3 — Roll out

- **Pilot:** apply validation to login/logout and SSO callbacks first, in log-only mode for a week to capture legitimate external targets.
- **Broad:** move to enforce mode; add legitimate partner hosts to the allowlist or convert them to mapping keys.
- **Enforce:** wrap redirects in a shared `safe_redirect` helper and add a lint rule disallowing raw redirect calls with request data.
- **Compatibility risks:** marketing links and partner integrations relying on arbitrary redirects will break; IdP redirect URI tightening can break clients using dynamic subpaths. **Rollback:** revert to log-only mode via configuration, never to unvalidated redirects on authentication flows.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory redirect sinks and parameters | AppSec engineer | S |
| Implement shared safe-redirect helper | Application developers | S |
| Migrate endpoints to helper / mapping keys | Application developers | M |
| Tighten IdP redirect URI registrations | Identity team | M |
| Interstitial page | Frontend team | S |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- Unit tests assert rejection of `https://evil`, `//evil`, `/\evil`, and encoded variants.

```python
import pytest

BAD = ["https://evil.example", "//evil.example", "/\\evil.example",
       "%2F%2Fevil.example", "javascript:void(0)", "https:evil.example"]

@pytest.mark.parametrize("target", BAD)
def test_rejects_external(client, target):
    resp = client.get("/login/done", params={"next": target})
    assert resp.headers["Location"] == "/"

def test_allows_local(client):
    resp = client.get("/login/done", params={"next": "/account/billing"})
    assert resp.headers["Location"] == "/account/billing"
```

- Audit IdP app registrations for wildcard or overly broad redirect URIs (export the client list and review each redirect URI).
- Authorized, in-scope DAST scan of staging with open-redirect checks enabled.
- Manual review that the interstitial shows the full destination and requires a click.

## 8. Detection and monitoring

**Log sources:** application logs for redirect decisions, web server / CDN access logs (query strings and `Location` response headers), IdP sign-in and error logs.

**Key signals:** redirect parameters whose resolved host is not in the allowlist; IdP logs showing `redirect_uri` mismatch errors; bursts of hits on a redirect endpoint from email referrers.

```spl
index=web sourcetype=app_redirect
| eval dest_host=lower(redirect_host)
| search NOT dest_host IN ("app.example.com", "www.example.com", "partner.example.net")
| stats count min(_time) as first max(_time) as last values(src_ip) as srcs by dest_host, uri_path
| where count > 5
```

**Expected false positives:** legitimate partner hosts not yet on the allowlist, security scanners, and marketing campaigns launched without coordination.

## 9. Incident response playbook

1. **Triage:** identify the endpoint and destination host; determine if it is a phishing campaign (email referrers, volume) or an OAuth chain (codes or tokens in logs).
2. **Contain:** block the destination host or parameter pattern at the WAF/CDN; deploy the validation fix or disable the endpoint; request takedown of the phishing destination.
3. **Eradicate:** fix all redirect sinks with the shared helper; tighten IdP redirect URIs; revoke OAuth tokens and grants issued during the window.
4. **Recover:** force password resets or session revocation for users who submitted credentials to the phishing page; notify affected users.
5. **Lessons learned:** add regression tests, include redirect checks in code review guidance, and add the bypass variant seen to the test list.

## 10. Implementation checklist

- [ ] Inventory all redirect sinks and redirect parameters
- [ ] Implement a shared safe-redirect helper (relative-only or mapping keys)
- [ ] Use `url_has_allowed_host_and_scheme`, `Url.IsLocalUrl()` / `LocalRedirect()`, or a Spring allowlist check
- [ ] Reject `//`, `/\`, schemes and encoded variants
- [ ] Register exact `redirect_uri` values at the IdP with no wildcards
- [ ] Enforce PKCE and `state` on OAuth/OIDC flows
- [ ] Add interstitial for permitted external targets
- [ ] Add unit tests for bypass variants in CI
- [ ] Log and alert on non-allowlisted redirect hosts
- [ ] Alert on IdP `redirect_uri` mismatch errors
- [ ] Document IR steps including token revocation

## 11. References

- OWASP Unvalidated Redirects and Forwards Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Client-side URL Redirect
- MITRE CWE-601
- Django documentation — `django.utils.http.url_has_allowed_host_and_scheme`
- Microsoft ASP.NET Core documentation — Prevent open redirect attacks (`IsLocalUrl`, `LocalRedirect`)
- IETF RFC 9700 — OAuth 2.0 Security Best Current Practice (exact redirect URI matching)
- IETF RFC 6749 — The OAuth 2.0 Authorization Framework
