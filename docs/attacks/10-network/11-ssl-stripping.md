# SSL stripping

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [Open redirect](../08-web-application/17-open-redirect.md)
> **Standards:** CWE-319, CWE-523 / MITRE ATT&CK T1557 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

SSL stripping is a man-in-the-middle technique that keeps the victim on plain HTTP while the attacker talks HTTPS to the real server, so credentials typed into an apparently normal site are captured in clear text. It works whenever the browser's first request is HTTP and nothing forces an upgrade. The most important control is HTTP Strict Transport Security (HSTS) with `includeSubDomains`, ideally preloaded, so browsers never attempt HTTP to your domains.

## 2. How the attack works

A man-in-the-middle downgrades HTTPS links to HTTP so traffic is sent in the clear.

The attacker proxies the victim's HTTP, rewriting HTTPS links and redirects so the victim-to-attacker leg is plaintext while the attacker-to-server leg stays encrypted — capturing credentials entered on the "secure" site. No certificate warning appears because the victim never starts a TLS session. The attack relies on the initial HTTP navigation (typed domain without a scheme, old bookmarks, HTTP links from other sites) and on the site not having HSTS recorded in the browser. Once a browser has seen an HSTS header, or the domain is on the browser's built-in preload list, it rewrites all requests to HTTPS internally and refuses to click through certificate errors.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains MitM position"] --> A2["Victim makes first request over HTTP"]
    A2 --> A3["Attacker rewrites HTTPS redirects and links to HTTP"]
    A3 --> A4["Victim submits credentials over HTTP"]
    A4 --> A5["Attacker relays over HTTPS and harvests credentials and cookies"]
    C1["DAI, 802.1X, WPA3, trusted networks"] -.blocks.-> A1
    C2["HSTS preload and browser HttpsOnlyMode"] -.blocks.-> A2
    C3["HSTS includeSubDomains, no content on port 80"] -.blocks.-> A3
    C4["Secure and __Host- cookies, CSP upgrade-insecure-requests"] -.blocks.-> A5
    D1["Detect: port-80 requests to login or POST endpoints"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** Attacker in the network path (public Wi-Fi, ARP/DHCP spoofing, rogue AP); target site lacks HSTS or preload, or a subdomain is HTTP-only; victim's first request is HTTP.
- **Assets at risk / impact:** User credentials, session cookies without `Secure`, form data, MFA codes typed into a stripped page; ability to inject content into the plaintext page.
- **Affected environments:** Public websites and SSO portals, internal web apps reachable on HTTP, captive-portal environments, unmanaged browsers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Web server | HSTS `max-age=63072000; includeSubDomains; preload` | Prevent | P1 |
| Browser vendors | HSTS preload list submission | Prevent | P1 |
| Web server | Port 80 serves only 301 redirect to HTTPS | Prevent | P1 |
| Application | `Secure` cookies with `__Host-` prefix | Prevent | P1 |
| Application | CSP `upgrade-insecure-requests`, no mixed content | Prevent | P2 |
| Endpoint | Chrome/Edge `HttpsOnlyMode` = `force_enabled` | Prevent | P2 |
| Users | Training to heed certificate warnings | Prevent | P3 |
| Monitoring | Alerts on HTTP to login/POST endpoints, CSP reports | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate all domains and subdomains (DNS zones, CT logs) and check each for HTTPS availability and HSTS header.
- Check preload status for apex domains; identify HTTP-only subdomains that would block `includeSubDomains`.
- Review cookies for missing `Secure` and scan pages for mixed content.
- Check managed browser policies.

### Phase 2 — Implement

1. Port 80 serves only a 301 redirect to HTTPS; send HSTS on every HTTPS response; add CSP `upgrade-insecure-requests`:

```nginx
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header Content-Security-Policy "upgrade-insecure-requests" always;
}
```

2. Apache equivalent:

```apache
<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>
<VirtualHost *:443>
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
</VirtualHost>
```

3. Cookies `Secure` with the `__Host-` prefix (requires `Secure`, `Path=/` and no `Domain`). Express example:

```javascript
app.use(helmet.hsts({ maxAge: 63072000, includeSubDomains: true, preload: true }));
res.cookie("__Host-session", token, {
  secure: true, httpOnly: true, sameSite: "lax", path: "/"
});
```

Django:

```python
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 63072000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_NAME = "__Host-sessionid"
```

4. Eliminate mixed content (all assets via HTTPS or relative URLs).
5. Submit the apex domain to the HSTS preload list (hstspreload.org) once all subdomains support HTTPS.
6. Managed browsers: set Chrome/Edge policy `HttpsOnlyMode` to `force_enabled` where business allows (GPO, Intune, or `HKLM\SOFTWARE\Policies\Google\Chrome\HttpsOnlyMode` = `force_enabled`).
7. Educate users to heed certificate warnings and to be suspicious of login pages without the padlock.

### Phase 3 — Roll out

- **Pilot:** Start HSTS with `max-age=300` without `includeSubDomains` on the main host; monitor for broken HTTP-only resources.
- **Broad:** Increase to 1 week, 1 month, then 2 years; add `includeSubDomains` after every subdomain is HTTPS.
- **Enforce:** Add `preload` and submit; enforce `HttpsOnlyMode` on managed browsers.
- **Compatibility risks:** Internal HTTP-only subdomains become unreachable under `includeSubDomains`; preload removal takes months to propagate through browser releases; `__Host-` prefix breaks cookies shared across subdomains. **Rollback:** serve `max-age=0` to clear HSTS for visitors who see it (does not undo preload); request preload removal via hstspreload.org.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain and subdomain HTTPS audit | Security engineering | S |
| HSTS and redirects on web tier | Platform / web ops | S |
| Cookie and mixed-content fixes | Development teams | M |
| Preload submission | Security engineering with domain owner | S |
| Browser policy | Endpoint engineering | S |

## 7. Verification and testing

- `curl -sI https://example.com | grep -i strict-transport-security` shows the header; `curl -sI http://example.com` returns only `301` with a `Location: https://` header and no body content.
- Check preload status at hstspreload.org and inspect `chrome://net-internals/#hsts` for your domain.
- Automated test in CI against staging:

```python
import requests
def test_http_redirects_and_hsts():
    r = requests.get("http://staging.example.com/login", allow_redirects=False, timeout=5)
    assert r.status_code == 301 and r.headers["Location"].startswith("https://")
    s = requests.get("https://staging.example.com/", timeout=5)
    assert "includeSubDomains" in s.headers["Strict-Transport-Security"]
```

- Check cookies in browser developer tools for `Secure` and `__Host-` names; Mozilla Observatory or similar scanner gives an HSTS/cookie pass.

## 8. Detection and monitoring

- **Log sources:** Web server and load balancer access logs, CSP violation reports (`report-to`/`report-uri`), endpoint and help-desk reports of certificate warnings.
- **Key signals:** Any port-80 request to login or POST endpoints (there should be none after the redirect), CSP violation reports for insecure resources, endpoint/user reports of certificate warnings, credentials reported phished from public Wi-Fi.
- **Example detection (SPL on LB logs):**

```text
index=web sourcetype=aws:elb:accesslogs listener_port=80
| search request_method=POST OR uri_path IN ("/login","/signin","/oauth/authorize")
| stats count values(client_ip) as clients by host uri_path request_method
```

- **Expected false positives:** Old API clients or monitoring probes still using HTTP, misconfigured internal tools.

## 9. Incident response playbook

1. **Triage:** Identify affected users, time, network location (e.g. a specific Wi-Fi), and whether credentials or sessions were submitted over HTTP.
2. **Contain:** Revoke sessions and force password resets for affected users; if on corporate network, locate and remove the MitM device (see ARP/DHCP/evil twin playbooks).
3. **Eradicate:** Fix the gap: add missing HSTS, redirect, `Secure` flags; fix HTTP-only subdomains.
4. **Recover:** Re-enable accounts with MFA re-registration if MFA codes may have been captured; monitor accounts for misuse.
5. **Lessons learned:** Move toward preload, enforce `HttpsOnlyMode`, and add HTTPS checks to deployment pipelines.

## 10. Implementation checklist

- [ ] All domains and subdomains inventoried and HTTPS-capable
- [ ] Port 80 returns only 301 to HTTPS
- [ ] HSTS header sent on every HTTPS response with 2-year `max-age`
- [ ] `includeSubDomains` enabled after subdomain audit
- [ ] Apex domain submitted to and listed on HSTS preload list
- [ ] Session cookies `Secure`, `HttpOnly`, `__Host-` prefix
- [ ] CSP `upgrade-insecure-requests` and mixed content eliminated
- [ ] Chrome/Edge `HttpsOnlyMode` enforced on managed browsers
- [ ] CI test for redirect and HSTS header
- [ ] Alerts on HTTP requests to login/POST endpoints
- [ ] User awareness on certificate warnings

## 11. References

- OWASP HTTP Strict Transport Security Cheat Sheet
- OWASP Session Management Cheat Sheet (cookie attributes)
- OWASP Transport Layer Security Cheat Sheet
- RFC 6797, HTTP Strict Transport Security (HSTS)
- hstspreload.org submission requirements
- MDN Web Docs: Strict-Transport-Security; Set-Cookie cookie prefixes; CSP upgrade-insecure-requests
- Chrome Enterprise policy list: HttpsOnlyMode
