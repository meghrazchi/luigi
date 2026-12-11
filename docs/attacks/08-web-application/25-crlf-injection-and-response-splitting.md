# CRLF injection and response splitting

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Reflected XSS](../08-web-application/03-reflected-xss.md), [Web cache poisoning](../08-web-application/21-web-cache-poisoning.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [Email header injection](../08-web-application/32-email-header-injection.md), [Session fixation](../09-authentication-session/05-session-fixation.md), [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md)
> **Standards:** CWE-93 / CWE-113 / CWE-117 / CAPEC-34 / OWASP Top 10 2021 A03 Injection

## 1. Summary

CRLF injection happens when untrusted input containing carriage-return and line-feed characters (`\r\n`) is written into a protocol that uses those characters as delimiters, such as HTTP headers, log files or mail headers. In HTTP responses this enables response splitting: the attacker ends the header block early and injects headers (for example `Set-Cookie`) or a whole body, leading to XSS, session fixation or cache poisoning. The control that matters most is rejecting or encoding CR and LF in any value placed into headers or line-based records, which modern HTTP libraries do by default and which must not be bypassed.

## 2. How the attack works

HTTP/1.1 separates header lines with CRLF and ends the header block with a blank line. If an application copies request data into a response header (a redirect `Location`, a `Set-Cookie` value, a custom header) without stripping CR and LF, the input can add new header lines or terminate the headers and begin an attacker-controlled body. The same idea applies to any line-based format.

In depth:
- **Header injection.** Inserting extra headers such as `Set-Cookie` (session fixation), or removing security headers by pushing them into the body.
- **Response splitting.** Ending headers early and supplying a body containing script (XSS), or, with some intermediaries, a second complete response that a shared cache or connection pool attributes to a different request (cache poisoning, response queue desync).
- **Log injection (CWE-117).** CR/LF in a logged value forges extra log entries, hides activity or breaks parsers in the SIEM.
- **Other protocols.** Mail headers (see email header injection), SMTP, and request lines built by server-side HTTP clients (request splitting in outbound calls).
- **Encoding pitfalls.** Values that are URL-decoded after validation, or proxies that decode paths before using them in a redirect, reintroduce raw CR/LF. A known NGINX misconfiguration uses the decoded `$uri` in a `return` or `add_header` directive.

It matters less than it used to because most modern HTTP stacks reject CR/LF in header values, but it persists in custom servers, legacy frameworks, proxy configuration, embedded devices, and logging code, and its consequences (XSS, fixation, cache poisoning) are serious.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker supplies input containing encoded CR LF"] --> B["Input decoded by app or proxy"]
    B --> C["Value written into response header or log line"]
    C --> D["Extra header lines or early end of headers"]
    D --> E1["Injected Set-Cookie or body"]
    D --> E2["Forged log entries"]
    E1 --> F["XSS, session fixation or cache poisoning"]
    V["Validate and reject CR LF in header values"] -.blocks.-> C
    L["HTTP library header validation left enabled"] -.blocks.-> D
    P["Proxy uses raw request_uri not decoded uri"] -.blocks.-> B
    S["Structured JSON logging with encoding"] -.blocks.-> E2
    R["Redirects built from allowlisted paths"] -.blocks.-> C
    A --> M1["WAF alerts on encoded CR LF in requests"]
    C --> M2["App alerts on rejected header values"]
```

## 4. Threat model

- **Preconditions:** request data flows into a response header, a log line or another line-delimited record; CR/LF survive validation or are introduced by decoding; the HTTP library or proxy does not reject them.
- **Assets at risk / impact:** user sessions (fixation via injected cookies), user browsers (XSS), shared caches (poisoning), and integrity of audit logs.
- **Affected environments:** custom or legacy HTTP servers, older framework versions, CGI scripts, proxy and CDN configuration (NGINX `return`/`add_header`, Apache `Header` and `RewriteRule`), embedded web interfaces, outbound HTTP clients, and plain-text logging.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Reject CR, LF and other control characters in any header value | Prevent | P1 |
| Code | Use framework APIs for redirects and cookies; never write raw headers | Prevent | P1 |
| Platform | Keep HTTP libraries current with built-in header validation enabled | Prevent | P1 |
| Proxy | Use `$request_uri` instead of decoded `$uri` in redirects and headers | Prevent | P1 |
| Code | Redirect targets from allowlisted paths or IDs | Prevent | P2 |
| Logging | Structured (JSON) logging that encodes control characters | Prevent | P2 |
| SDLC | SAST rules for header injection and log injection | Prevent | P2 |
| Edge | WAF rules for encoded CR/LF (OWASP CRS 921xxx protocol attack rules) | Prevent/Detect | P2 |
| Monitoring | Alerts on rejected header values and encoded CR/LF in requests | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Find code that writes headers from input: `setHeader`, `addHeader`, `header()` in PHP, `Response.Headers.Append`, `HttpServletResponse.setHeader`/`sendRedirect`, raw socket writes in custom servers.
- Find logging calls that include request data in plain-text formats.
- Review proxy and CDN configuration for redirects and headers built from decoded variables (NGINX `$uri`, `$document_uri`, regex captures from decoded paths); a config linter such as gixy flags HTTP splitting in NGINX.
- Record runtime and framework versions and check whether their header validation is enabled.

### Phase 2 — Implement

1. **Validate header values centrally.** Reject, do not silently strip, any CR, LF or other control character.

```python
import re

_CTL = re.compile(r"[\x00-\x1f\x7f]")

def safe_header_value(value: str) -> str:
    if _CTL.search(value):
        raise ValueError("control character in header value")
    return value

# usage
response["X-Request-Ref"] = safe_header_value(ref)
```

```java
private static final Pattern CTL = Pattern.compile("[\\x00-\\x1F\\x7F]");

static String safeHeaderValue(String value) {
    if (CTL.matcher(value).find()) {
        throw new IllegalArgumentException("control character in header value");
    }
    return value;
}
```

2. **Rely on built-in library checks and do not disable them.** Node.js `http` throws `ERR_INVALID_CHAR` for invalid characters in `setHeader`; Python `http.client` and modern WSGI/ASGI servers reject header values with newlines; Go `net/http` sanitizes newlines when writing headers. Avoid flags or custom writers that bypass these checks.
3. **Build redirects safely.** Map user input to allowlisted paths and let the framework encode the `Location` header.

```javascript
const REDIRECTS = { home: "/", orders: "/account/orders", help: "/help" };

app.get("/go", (req, res) => {
  const target = REDIRECTS[req.query.to] ?? "/";
  res.redirect(302, target); // fixed values only, never raw input
});
```

4. **Fix proxy configuration.** In NGINX, use `$request_uri` (raw, undecoded) instead of `$uri` when redirecting:

```nginx
server {
    listen 80;
    server_name www.example.com;
    # Unsafe: $uri is decoded and can contain CR LF
    # return 301 https://$host$uri;
    return 301 https://www.example.com$request_uri;
}
```

5. **Use structured logging.** Emit JSON log records so CR/LF in fields are escaped, and never concatenate request data into free-text log lines.

```python
import logging, json

class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({"ts": self.formatTime(record), "level": record.levelname,
                           "msg": record.getMessage(), **getattr(record, "ctx", {})})

handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
logging.getLogger("app").addHandler(handler)
# logger.info("login failed", extra={"ctx": {"user": username}})  # newlines escaped
```

6. **Cookies through APIs only.** Set cookies with framework cookie APIs that encode values, not by concatenating `Set-Cookie` strings.
7. **SAST and WAF.** Enable CodeQL/Semgrep rules for HTTP response splitting and log injection; deploy OWASP CRS protocol attack rules (921xxx), which include detection of CR/LF in headers and arguments.

### Phase 3 — Roll out

- **Pilot:** add the header validation helper and JSON logging to one service; run the WAF rules in detection-only mode.
- **Broad:** move all services to supported framework versions; lint proxy configs in CI.
- **Enforce:** SAST blocking on new findings; WAF 921xxx rules in blocking mode after tuning.
- **Compatibility risks:** legacy clients sending folded headers, partner integrations that put unusual characters in custom headers, and log pipelines expecting plain text. **Rollback:** relax WAF rules per path with targeted exclusions; keep application-side validation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Header validation helper and redirect allowlists | Application developers | S |
| Framework and runtime upgrades | Application developers / platform | M |
| Proxy configuration review and linting | Platform / web operations | S |
| Structured logging migration | Application developers / observability | M |
| WAF tuning and detection rules | Security operations | S |

## 7. Verification and testing

- **Unit tests:** assert that header helpers reject values containing CR, LF and percent-decoded equivalents, and that redirects ignore unknown targets.

```python
import pytest

@pytest.mark.parametrize("bad", ["a\r\nb", "a\nb", "a\rb", "a\x00b"])
def test_header_value_rejects_control_chars(bad):
    with pytest.raises(ValueError):
        safe_header_value(bad)

def test_redirect_ignores_unknown_target(client):
    resp = client.get("/go", params={"to": "unknown\r\nX-Marker: 1"})
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/"
    assert "X-Marker" not in resp.headers
```

- **Proxy config:** run an NGINX configuration linter in CI and confirm no redirect uses `$uri` or decoded captures.
- **Log integrity:** confirm that a log entry containing a newline in a field is emitted as a single JSON record.
- **Authorized scanning:** include CRLF injection checks in authorized, in-scope DAST runs against staging.

## 8. Detection and monitoring

**Log sources:** WAF logs, reverse proxy access logs, application error logs (rejected header values, `ERR_INVALID_CHAR` exceptions), SIEM parser error counts.

**Key signals:**
- Encoded CR/LF (`%0d`, `%0a`, including double-encoded forms) in URLs, parameters or headers.
- Application exceptions for invalid header characters, clustered by source.
- Log parser failures or unexpected multi-line entries.

```yaml
title: Encoded CRLF in web request
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - '%0d%0a'
      - '%0D%0A'
      - '%250d%250a'
  condition: selection
falsepositives:
  - Authorized security scanners
  - Applications that legitimately pass multi-line text in query strings
level: medium
```

**Expected false positives:** authorized scanners, and form fields or APIs that legitimately carry multi-line text in query strings (better moved to request bodies).

## 9. Incident response playbook

1. **Triage:** confirm whether injected headers or bodies were actually emitted (proxy and CDN response logs, cached objects) and identify the parameter and code path.
2. **Contain:** add a WAF rule blocking encoded CR/LF on the affected path; purge caches; disable the feature if needed.
3. **Scope:** check for injected `Set-Cookie` (fixation) or script delivered to users; review whether logs were forged during the period.
4. **Eradicate:** apply header validation or fix the proxy directive; upgrade the framework if its validation was missing.
5. **Recover:** invalidate sessions that may have been fixed; restore log integrity from immutable copies where available.
6. **Lessons learned:** add the code path to SAST custom rules and the proxy pattern to the config linter.

## 10. Implementation checklist

- [ ] All response header writes go through a validating helper or framework API
- [ ] CR, LF and control characters rejected in header values
- [ ] HTTP libraries on supported versions with header validation enabled
- [ ] Redirect targets mapped from allowlists
- [ ] Cookies set only through framework cookie APIs
- [ ] NGINX/Apache redirects use raw `$request_uri`, not decoded `$uri`
- [ ] Proxy configuration linted in CI
- [ ] Structured JSON logging for request-derived fields
- [ ] SAST rules for response splitting and log injection blocking in CI
- [ ] WAF CRS 921xxx rules in blocking mode
- [ ] Alerts on encoded CR/LF and invalid-header exceptions
- [ ] Runbook covers cache purge and session invalidation

## 11. References

- OWASP — HTTP Response Splitting (community attack page)
- OWASP Logging Cheat Sheet
- OWASP Web Security Testing Guide — Testing for HTTP Splitting Smuggling
- MITRE CWE-93: Improper Neutralization of CRLF Sequences ('CRLF Injection')
- MITRE CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')
- MITRE CWE-117: Improper Output Neutralization for Logs
- MITRE CAPEC-34: HTTP Response Splitting
- RFC 9112 — HTTP/1.1 message syntax
- OWASP ModSecurity Core Rule Set documentation (REQUEST-921 protocol attack rules)
