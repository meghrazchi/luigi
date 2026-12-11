# Password reset poisoning

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Host header injection](../08-web-application/24-host-header-injection.md), [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md), [Email header injection](../08-web-application/32-email-header-injection.md)
> **Standards:** CWE-640 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Password reset poisoning happens when an application builds the reset link in a password-reset email from request data the attacker controls — usually the `Host` or `X-Forwarded-Host` header. The attacker requests a reset for the victim's account, the genuine email points to the attacker's domain, and when the victim clicks it the secret reset token is delivered to the attacker, giving full account takeover. The control that matters most is generating every absolute URL from a server-side configured base URL and validating `Host` against an allowlist, backed by short-lived, single-use, hashed reset tokens.

## 2. How the attack works

Many frameworks expose helpers that build absolute URLs from the incoming request (`request.build_absolute_uri()`, `url_for(..., _external=True)`, Rails `*_url` helpers, `$_SERVER['HTTP_HOST']`). If a password-reset handler uses one of them and the `Host` header is not validated, the link in the email reflects whatever host the requester sent.

In depth:
- **Host header poisoning.** The attacker submits the reset form for the victim's email with a modified `Host`. The server sends the legitimate email — from the real domain, to the real victim — but the link points to an attacker-controlled host carrying the victim's token.
- **Forwarded header variants.** Apps behind proxies often trust `X-Forwarded-Host`, `X-Host`, `Forwarded` or `X-Forwarded-Proto` unconditionally, so poisoning works even when the front-end validates `Host`.
- **Partial leaks.** Ambiguous or duplicated host values, port injection, or dangling markup in HTML emails can leak the token through image or link loads, link-preview scanners or `Referer` headers even when the domain itself looks correct.
- **Token handling weaknesses** amplify impact: long-lived tokens, reusable tokens, tokens stored in plaintext, or tokens not invalidated after a password change.
- **Victim interaction** is sometimes not needed: corporate mail security scanners that pre-fetch links can deliver the token to the attacker automatically.

Poisoning bugs have repeatedly been reported in popular frameworks and SaaS products because the vulnerable code path looks innocent — it is just a URL helper.

## 3. Attack and defense diagram

```mermaid
sequenceDiagram
    participant A as Attacker
    participant S as Application
    participant V as Victim mailbox
    participant X as Attacker host
    A->>S: Reset request for victim with forged Host header
    Note over S: Control - Host allowlist rejects unknown host
    S->>V: Reset email with link built from request host
    Note over S: Control - links built from configured base URL
    V->>X: Victim or scanner follows link carrying token
    X->>A: Token captured
    A->>S: Uses token to set new password
    Note over S: Control - short TTL, single use, notify user, step-up MFA
```

```mermaid
flowchart LR
    H["Untrusted Host or X-Forwarded-Host"] --> U["URL helper builds absolute link"]
    U --> M["Reset email to victim"]
    M --> T["Token sent to attacker host"]
    T --> K["Account takeover"]
    AH["ALLOWED_HOSTS or config.hosts allowlist"] -.blocks.-> H
    BU["Fixed PUBLIC_BASE_URL for emails"] -.blocks.-> U
    TT["Short TTL and single-use hashed token"] -.blocks.-> K
    MF["MFA still required after reset"] -.blocks.-> K
    H --> D1["Alert on rejected host values"]
    K --> D2["Reset followed by new device login alert"]
```

## 4. Threat model

- **Preconditions:** the reset handler builds links from request-derived host data; the web server or proxy forwards unrecognized `Host`/forwarded headers to the app; the attacker knows or can guess the victim's email or username; the reset token alone is sufficient to change the password.
- **Assets at risk / impact:** full account takeover, including privileged and admin accounts; data and actions reachable from the account; trust in genuine security emails.
- **Affected environments:** Django, Flask, Rails, Laravel, Spring, ASP.NET and Node apps using request-based URL helpers; multi-tenant SaaS deriving tenant URLs from `Host`; apps behind load balancers or CDNs that pass forwarded headers; email verification, magic-link login and invitation flows share the same pattern.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Build email links from a configured base URL, never from the request | Prevent | P1 |
| Framework | Host allowlist (`ALLOWED_HOSTS`, `config.hosts`, `AllowedHosts`) | Prevent | P1 |
| Proxy | Default virtual host rejects unknown `Host`; strip or overwrite forwarded headers | Prevent | P1 |
| Token | Random token of at least 128 bits, stored hashed, single use, TTL 15–60 minutes | Prevent | P1 |
| Account | Invalidate all sessions and outstanding tokens on password change | Prevent | P2 |
| Account | Keep MFA required after reset; notify user of reset by email | Prevent/Detect | P2 |
| Email | Plain, minimal reset templates without remote content | Prevent | P3 |
| Monitoring | Alerts on rejected hosts and reset-then-new-device logins | Detect | P2 |
| Response | Forced reset and session revocation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every flow that emails a link: password reset, email verification, magic login, invitations, sharing.
- Trace how the link host is derived: grep for `build_absolute_uri`, `_external=True`, `request.host`, `HTTP_HOST`, `X-Forwarded-Host`, `Request.Host`, `ServletUriComponentsBuilder.fromCurrentRequest`.
- Review proxy and app config for host validation (`ALLOWED_HOSTS`, `USE_X_FORWARDED_HOST`, Rails `config.hosts`, ASP.NET `AllowedHosts`/`ForwardedHeadersOptions`, Nginx `server_name` and default server).
- Review token design: generation source, length, storage (hashed or not), expiry, single-use, invalidation on password change.

### Phase 2 — Implement

1. **Use a configured base URL** for every emailed link.

```python
# Django: never derive email links from the request
from django.conf import settings
from django.urls import reverse

def reset_link(uidb64: str, token: str) -> str:
    path = reverse("password_reset_confirm", args=[uidb64, token])
    return f"{settings.PUBLIC_BASE_URL}{path}"   # e.g. https://app.example.com
```

2. **Enforce a host allowlist** in the framework.

```python
# Django settings.py
ALLOWED_HOSTS = ["app.example.com"]
USE_X_FORWARDED_HOST = False            # only enable behind a proxy that overwrites it
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")  # only if proxy sets it
```

```ruby
# Rails config/environments/production.rb
config.hosts = ["app.example.com"]
Rails.application.routes.default_url_options = { host: "app.example.com", protocol: "https" }
config.action_mailer.default_url_options = { host: "app.example.com", protocol: "https" }
```

3. **Reject unknown hosts at the proxy** with a catch-all default server, and overwrite forwarded headers instead of passing client values through.

```nginx
server {
    listen 443 ssl default_server;
    ssl_reject_handshake on;        # nginx 1.19.4+: no cert for unknown SNI
    return 444;
}
server {
    listen 443 ssl;
    server_name app.example.com;
    location / {
        proxy_set_header Host app.example.com;
        proxy_set_header X-Forwarded-Host app.example.com;
        proxy_pass http://app_upstream;
    }
}
```

4. **ASP.NET Core:** set `"AllowedHosts": "app.example.com"` in `appsettings.json` and configure `ForwardedHeadersOptions.AllowedHosts` and `KnownProxies` so forwarded headers are accepted only from your proxy.
5. **Harden tokens:** generate with a CSPRNG (`secrets.token_urlsafe(32)`, `SecureRandom`), store only a hash, expire within 15–60 minutes, consume on first use, invalidate on password change and on new reset requests.
6. **After reset:** revoke all sessions and refresh tokens, require MFA on next login, and email the user a "your password was changed" notice.
7. **Uniform responses:** return the same message whether or not the account exists, to avoid enumeration.

### Phase 3 — Roll out

- **Pilot:** set the base URL and host allowlist in staging and verify all email templates; log rejected hosts in production before enforcing.
- **Broad:** enforce host validation at the proxy and in the framework; migrate all link-building code to the base URL helper.
- **Enforce:** add SAST rules flagging request-based URL helpers in mailer code; add token TTL and single-use tests to CI.
- **Compatibility risks:** multi-tenant apps with custom domains need a tenant-domain table rather than a single base URL; health checks that hit the IP directly may break under strict host rules. **Rollback:** host allowlists live in config and can be extended quickly; never roll back to request-derived links.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory emailed-link flows | AppSec | S |
| Base-URL refactor in mailers | Application developers | S |
| Framework and proxy host validation | Platform / SRE | M |
| Token redesign (hashing, TTL, single use) | Identity / application developers | M |
| Session revocation and notifications | Identity team | M |
| Detection rules | SOC | S |

## 7. Verification and testing

- **Integration test:** request a reset with a non-allowlisted `Host` and with `X-Forwarded-Host` set; assert either a `400` or an email whose link uses the configured base URL.

```python
def test_reset_link_ignores_request_host(client, mailoutbox, user):
    client.post("/password-reset/", {"email": user.email},
                HTTP_HOST="app.example.com",
                HTTP_X_FORWARDED_HOST="untrusted.example.net")
    body = mailoutbox[0].body
    assert "https://app.example.com/" in body
    assert "untrusted.example.net" not in body
```

- **Token tests:** assert a token fails after first use, after the TTL, and after a password change; assert the database stores only a hash.
- **Proxy check:** a request with an unknown `Host` to the public IP is dropped or returns an error.
- **Authorized testing:** include host-header manipulation of reset flows in in-scope pentests and DAST profiles.

## 8. Detection and monitoring

**Log sources:** reverse proxy and WAF logs (Host and forwarded headers), framework logs (Django `DisallowedHost`, Rails blocked hosts), identity/auth logs for reset events, email provider click and delivery logs.

**Key signals:**
- Password reset requests carrying a `Host` or `X-Forwarded-Host` that is not an allowed host.
- Reset completed shortly after request from an IP or ASN different from the user's usual one, followed by a login from a new device.
- Many reset requests across accounts from one source.

```spl
index=proxy uri_path="/password-reset*" method=POST
| eval bad_host=if(NOT host_header IN ("app.example.com"), 1, 0)
| eval bad_fwd=if(isnotnull(x_forwarded_host) AND x_forwarded_host!="app.example.com", 1, 0)
| where bad_host=1 OR bad_fwd=1
| stats count values(host_header) values(x_forwarded_host) BY src_ip
```

**Expected false positives:** vulnerability scanners, misconfigured internal clients, health checks using IP addresses, and staging hosts sharing logs.

## 9. Incident response playbook

1. **Triage:** identify reset requests with poisoned host values and which accounts they targeted; check whether those tokens were redeemed.
2. **Contain:** invalidate all outstanding reset tokens, enforce host validation, and revoke sessions for accounts reset during the exposure window.
3. **Scope:** for each redeemed token, review subsequent logins, MFA changes, data access and API key creation.
4. **Eradicate:** ship the base-URL fix, proxy header hardening and token redesign; audit other emailed-link flows.
5. **Recover:** force password resets through a verified channel, restore MFA settings, and notify affected users.
6. **Lessons learned:** add host-header test cases to the auth test suite and the secure coding standard for mailers.

## 10. Implementation checklist

- [ ] All emailed-link flows inventoried
- [ ] Links built from a configured base URL, not the request
- [ ] Framework host allowlist configured
- [ ] Proxy default server rejects unknown hosts; forwarded headers overwritten
- [ ] Forwarded headers trusted only from known proxies
- [ ] Reset tokens CSPRNG-generated, hashed, single use, TTL 60 minutes or less
- [ ] Sessions and tokens revoked on password change
- [ ] MFA still required after a reset; change notification sent
- [ ] Uniform response for existing and unknown accounts
- [ ] Integration tests for poisoned host headers in CI
- [ ] Alerts on rejected hosts and reset-then-new-device sequences

## 11. References

- OWASP Forgot Password Cheat Sheet
- OWASP Web Security Testing Guide — Testing for Host Header Injection (WSTG-INPV-17)
- OWASP Web Security Testing Guide — Testing for Weak Password Change or Reset Functionalities (WSTG-ATHN-09)
- MITRE CWE-640: Weak Password Recovery Mechanism for Forgotten Password
- Django documentation — `ALLOWED_HOSTS` and host header validation
- Rails Guides — Configuring Rails Applications (`config.hosts`)
- NIST SP 800-63B — Digital Identity Guidelines, Authentication and Lifecycle Management
