# Reflected XSS

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Stored XSS](../08-web-application/04-stored-xss.md), [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Open redirect](../08-web-application/17-open-redirect.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md)
> **Standards:** CWE-79 / CAPEC-591 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Reflected XSS occurs when a request parameter is echoed back into the page without encoding, so a crafted link runs attacker JavaScript in the victim's browser. The script runs with the victim's privileges on that origin: it can steal cookies, make authenticated requests or capture keystrokes. The control that matters most is context-aware output encoding, ideally through auto-escaping templates. A strict nonce-based Content-Security-Policy and `HttpOnly` cookies limit what a missed encoding can do.

## 2. How the attack works

A request parameter is echoed back into the page without encoding, so a crafted link runs attacker JavaScript in the victim's browser session.

In depth:
- **Delivery.** The payload lives in the URL, so it is delivered through phishing, chat messages, malicious ads or open redirects that make the link look trustworthy.
- **Execution context.** The reflected value can land in HTML body text, an attribute, a URL, a script block or a style context. Each context needs a different encoding; HTML-encoding alone is not enough inside JavaScript or URLs.
- **Impact.** Once it runs it can steal cookies (if not `HttpOnly`), make authenticated requests, read page data, or key-log the page, all with the victim's privileges on that origin.

Typical sources are search boxes, error messages that echo input, and redirect or "return to" parameters rendered into the page.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker crafts link with script in parameter"] --> B["Victim clicks link"]
    B --> C["Server reflects parameter into HTML"]
    C --> D["Browser parses and runs script"]
    D --> E["Script reads cookies or page data"]
    E --> F["Session theft or actions as victim"]
    V["Input type validation"] -.blocks.-> C
    O["Context-aware output encoding"] -.blocks.-> C
    CSP["Nonce-based strict CSP"] -.blocks.-> D
    H["HttpOnly Secure SameSite cookies"] -.blocks.-> E
    W["WAF CRS 941xxx"] -.blocks.-> B
    D --> R["CSP violation reports"]
    B --> RW["WAF 941xxx alerts"]
```

## 4. Threat model

- **Preconditions:** the app reflects request data into a response without correct contextual encoding; the response is rendered as HTML; no CSP (or a weak one with `'unsafe-inline'`) prevents execution; the victim can be persuaded to open a link.
- **Assets at risk / impact:** session tokens, account takeover, actions performed as the victim (including admins), data shown on the page, credential capture through fake login forms on the trusted origin.
- **Affected environments:** server-rendered apps (PHP, JSP, ASP.NET, Rails, Django, Flask), legacy pages with manual string building, error pages, and API endpoints that return user input with a `text/html` content type.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Auto-escaping templates; ban bypasses without review | Prevent | P1 |
| Code | Context-specific encoders where manual encoding is needed | Prevent | P1 |
| Code | Parameter type/format validation | Prevent | P2 |
| Browser | Nonce-based strict CSP, no `'unsafe-inline'` / `'unsafe-eval'` | Prevent | P1 |
| Session | `HttpOnly; Secure; SameSite`, `__Host-` prefix | Prevent | P1 |
| Response | Correct `Content-Type` and `X-Content-Type-Options: nosniff` | Prevent | P2 |
| Edge | WAF CRS 941xxx XSS rules | Prevent/Detect | P3 |
| Monitoring | CSP violation report collection and alerting | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search templates for escaping bypasses: `|safe`, `{% autoescape off %}`, `dangerouslySetInnerHTML`, `@Html.Raw`, `th:utext`, `<%-` (EJS), `{!! !!}` (Blade).
- Find manual HTML building in code (string concatenation into HTML, `Response.Write`, `print` of request values).
- Check live response headers for CSP and cookie flags on every app.
- Run SAST (CodeQL `js/reflected-xss`, `java/xss`, `py/reflective-xss`) for a baseline.

### Phase 2 — Implement

1. **Auto-escaping templates.** Rely on auto-escaping templates (Jinja2 `autoescape=True`, Django templates, React JSX, Razor, Thymeleaf `th:text`) and forbid bypasses (`|safe`, `dangerouslySetInnerHTML`, `@Html.Raw`, `th:utext`) without review.

```python
from jinja2 import Environment, FileSystemLoader, select_autoescape

env = Environment(
    loader=FileSystemLoader("templates"),
    autoescape=select_autoescape(["html", "htm", "xml"]),
)
```

2. **Context-specific encoders** where manual encoding is needed: OWASP Java Encoder (`Encode.forHtml`, `Encode.forHtmlAttribute`, `Encode.forJavaScript`), .NET `HtmlEncoder.Default.Encode`.

```java
import org.owasp.encoder.Encode;

out.write("<p>Results for " + Encode.forHtml(query) + "</p>");
out.write("<input value=\"" + Encode.forHtmlAttribute(query) + "\">");
out.write("<script>var q = '" + Encode.forJavaScript(query) + "';</script>");
```

3. **Nonce-based strict CSP** generated per response; avoid `'unsafe-inline'` and `'unsafe-eval'`. Set session cookies `HttpOnly; Secure; SameSite=Lax` (or Strict) and use the `__Host-` prefix.

```http
Content-Security-Policy: script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; report-to csp
Set-Cookie: __Host-session=...; Path=/; Secure; HttpOnly; SameSite=Lax
```

```javascript
// Express: fresh nonce per response, passed to templates
const crypto = require("crypto");
app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString("base64");
  res.setHeader("Content-Security-Policy",
    `script-src 'nonce-${res.locals.nonce}' 'strict-dynamic'; ` +
    "object-src 'none'; base-uri 'none'; report-to csp");
  res.setHeader("Reporting-Endpoints", 'csp="/csp-reports"');
  next();
});
```

4. **Validate parameters** against expected types/formats (IDs numeric, enums from a list) before use.
5. **Content type hygiene:** return JSON APIs as `application/json` and set `X-Content-Type-Options: nosniff` so reflected data is never rendered as HTML.
6. **Lint and SAST:** Semgrep/CodeQL XSS rules and a review rule for every escaping bypass.
7. **WAF backstop:** CRS 941xxx XSS rules for query strings.

### Phase 3 — Roll out

- **Pilot:** deploy CSP as `Content-Security-Policy-Report-Only` on one app, collect reports for 1–2 weeks, move inline scripts and event handlers to nonce'd scripts or external files.
- **Broad:** roll Report-Only to all apps, fix violations, then switch to enforcing CSP per app.
- **Enforce:** CI fails on new escaping bypasses; enforcing CSP everywhere; cookie flags set by the framework, not ad hoc.
- **Compatibility risks:** third-party widgets and analytics that inject inline script; legacy inline `onclick` handlers; `SameSite=Strict` breaking inbound links that need a session. **Rollback:** revert to Report-Only header (config flag), relax to `SameSite=Lax`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remove escaping bypasses and manual HTML building | Application developers | M |
| CSP nonce middleware and inline script refactor | Front-end / platform team | L |
| Cookie flags | Application developers | S |
| CSP report endpoint and alerting | Security engineering / SOC | S |
| SAST rules in CI | AppSec / DevOps | S |

## 7. Verification and testing

- Check the live header with Google CSP Evaluator and browser devtools (cookie flags).

```bash
curl -sI https://staging.example.com/ | grep -iE "content-security-policy|set-cookie|x-content-type"
```

- Run an authorized DAST scan (for example OWASP ZAP active scan) in CI against staging.
- Unit tests render templates with HTML-special characters (`<`, `>`, `"`, `'`, `&`) and assert they appear encoded in the output.

```python
def test_search_escapes(client):
    html = client.get("/search?q=<b>x</b>").get_data(as_text=True)
    assert "&lt;b&gt;x&lt;/b&gt;" in html
    assert "<b>x</b>" not in html
```

- Confirm the CSP nonce differs on each response and that no page needs `'unsafe-inline'`.

## 8. Detection and monitoring

**Log sources:** CSP violation reports (`report-to` / `report-uri` endpoint), WAF logs, web access logs.

**Key signals:**
- CSP `script-src` violations, especially with an `inline` blocked URI on pages that should have none.
- WAF CRS 941xxx XSS rule hits in query strings.
- Referrers from external mail or chat domains landing on parameters with HTML-like content.

```yaml
title: CSP script-src violations spike
logsource:
  product: webapp
  service: csp-reports
detection:
  selection:
    effective_directive|startswith: 'script-src'
  condition: selection
fields: [document_uri, blocked_uri, source_file]
level: medium
# alert when count by document_uri exceeds baseline in 10 minutes
```

**Expected false positives:** browser extensions injecting scripts (very common in CSP reports), stale cached pages after deployments, and security scanners.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable page and parameter from CSP reports, WAF hits or a bug report; confirm the reflection in staging.
2. **Contain:** deploy a targeted WAF rule or input restriction for the parameter; if session theft is suspected, invalidate active sessions for affected users.
3. **Scope:** search access logs for requests to the vulnerable URL containing script-like content and identify affected users and referrers.
4. **Eradicate:** fix the encoding, remove the bypass, add a regression test, and scan for the same pattern elsewhere.
5. **Recover:** force re-login and rotate tokens for affected users; notify users if accounts were taken over.
6. **Lessons learned:** tighten CSP (move toward enforcing strict CSP everywhere) and add a lint rule for the bypass used.

## 10. Implementation checklist

- [ ] Auto-escaping enabled in every template engine
- [ ] Escaping bypasses require security review and are tracked
- [ ] Context-specific encoders used for manual output
- [ ] Nonce-based strict CSP enforced on all HTML responses
- [ ] No `'unsafe-inline'` or `'unsafe-eval'` in `script-src`
- [ ] Session cookies `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` or Strict
- [ ] `X-Content-Type-Options: nosniff` and correct content types
- [ ] Parameter type/format validation
- [ ] CSP report endpoint collecting and alerting
- [ ] XSS SAST rules and authorized DAST in CI
- [ ] WAF CRS 941xxx enabled

## 11. References

- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP Content Security Policy Cheat Sheet
- OWASP Java Encoder project documentation
- W3C Content Security Policy Level 3
- Google CSP Evaluator and "Strict CSP" guidance (web.dev)
- MITRE CWE-79 and CAPEC-591: Reflected XSS
- OWASP Top 10 2021 — A03 Injection
