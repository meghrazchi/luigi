# Stored XSS

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Reflected XSS](../08-web-application/03-reflected-xss.md), [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken access control](../08-web-application/14-broken-access-control.md)
> **Standards:** CWE-79 / CAPEC-592 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Stored XSS happens when malicious script is saved on the server (a comment, profile field, message) and served to everyone who views it, running in each viewer's session. Because it persists and needs no lure, it is the most severe XSS variant: one injected comment can compromise every reader, including admins in a moderation panel, and can spread like a worm. The control that matters most is encoding at render time in the correct context, plus server-side allowlist sanitization for any rich text. A strict CSP and `HttpOnly` cookies contain what slips through.

## 2. How the attack works

Malicious script is saved on the server (a comment, profile, message) and served to every viewer, running in each of their sessions.

In depth:
- **Persistence.** The payload is stored once and delivered to every user who loads the content, with no phishing step.
- **High-value victims.** Admin and moderation views render user content by design, so an injected record can run script in a privileged session and perform admin actions.
- **Worm-like spread.** Script running as a victim can post new content containing the same payload, propagating across accounts.
- **Context shifts.** Data stored safely for one context (HTML body) may later be rendered in another (attribute, JavaScript, email, PDF, export), so encoding must be applied at each render, not once at input.
- **Uploads.** User files (SVG, HTML) served from the main origin can execute as pages.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits content with script"] --> B["App stores content"]
    B --> C["Other users and admins load page"]
    C --> D["Content rendered without encoding"]
    D --> E["Script runs in each viewer session"]
    E --> F["Session theft, admin actions, self-propagation"]
    SAN["Allowlist HTML sanitizer server-side"] -.blocks.-> B
    ENC["Contextual encoding at render"] -.blocks.-> D
    CSP["Strict nonce CSP incl. admin views"] -.blocks.-> E
    HO["HttpOnly cookies"] -.blocks.-> F
    SB["Uploads on sandbox origin with attachment"] -.blocks.-> C
    E --> R1["CSP reports from authenticated pages"]
    B --> R2["Periodic stored-content scans"]
```

## 4. Threat model

- **Preconditions:** users can submit content that other users (or staff) later view; the content is rendered without correct encoding or sanitization; CSP does not stop the script.
- **Assets at risk / impact:** sessions and accounts of every viewer, admin privileges, data visible in the app, the platform's reputation (worm events), and downstream systems that render the same data (support tools, email digests).
- **Affected environments:** forums, comments, chat, ticketing/helpdesk, CMS and wiki systems, user profiles, product reviews, log viewers and admin dashboards that display user-controlled fields (user agent, names), file upload features.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Store raw input; encode at render in the correct context | Prevent | P1 |
| Code | Server-side allowlist sanitizer for rich text | Prevent | P1 |
| Browser | Nonce-based strict CSP, stricter on admin views | Prevent | P1 |
| Session | `HttpOnly; Secure; SameSite` cookies | Prevent | P1 |
| Uploads | Separate sandbox origin, `Content-Disposition: attachment`, `nosniff` | Prevent | P1 |
| Admin | Same encoders in moderation/admin views | Prevent | P1 |
| SDLC | Sanitizer round-trip unit tests | Prevent | P2 |
| Monitoring | CSP reports, WAF hits on POST bodies, stored-content scans | Detect | P2 |
| Response | Content purge and session revocation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every stored, user-controlled field and every place it is rendered (web pages, admin tools, emails, exports, mobile webviews).
- Find fields stored as pre-rendered HTML and check how they are sanitized.
- Check how uploads are served: origin, `Content-Type`, `Content-Disposition`.
- Confirm CSP coverage on admin and moderation pages, which are often separate apps.
- Run a one-off scan of existing stored content for script-like markup to find already-planted payloads.

### Phase 2 — Implement

1. **Encode at render time.** Store raw input and encode at render time in the correct context; never store pre-rendered HTML from users unless sanitized. Use auto-escaping templates as for reflected XSS.
2. **Sanitize rich text server-side** with an allowlist library: OWASP Java HTML Sanitizer (`HtmlPolicyBuilder`), Python `nh3`, Ruby `Rails::HTML5::SafeListSanitizer`, or DOMPurify (jsdom) in Node; allow only formatting tags and `http/https` links.

```java
PolicyFactory policy = new HtmlPolicyBuilder()
    .allowElements("b", "i", "em", "strong", "p", "ul", "li", "a")
    .allowUrlProtocols("https", "http")
    .allowAttributes("href").onElements("a")
    .requireRelNofollowOnLinks()
    .toFactory();
String safe = policy.sanitize(userHtml);
```

```python
import nh3

ALLOWED_TAGS = {"b", "i", "em", "strong", "p", "ul", "li", "a"}
ALLOWED_ATTRS = {"a": {"href"}}

def clean(user_html: str) -> str:
    return nh3.clean(user_html, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS,
                     url_schemes={"http", "https"}, link_rel="nofollow noopener")
```

3. **CSP and cookies.** Apply the same strict nonce-based CSP and `HttpOnly` cookies as for reflected XSS.
4. **Sandbox uploads.** Serve user uploads from a separate sandbox origin with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.

```nginx
# usercontent.example-cdn.net (separate registrable domain)
location /files/ {
  add_header Content-Disposition "attachment" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header Content-Security-Policy "default-src 'none'; sandbox" always;
}
```

5. **Admin views.** Render admin/moderation views with the same encoders (they are high-value targets) and consider a stricter CSP there (for example no third-party script sources at all).
6. **Tests.** Add unit tests that round-trip known-dangerous markup through the sanitizer and assert it is neutralized.
7. **Clean existing data.** Re-sanitize stored rich-text fields with the new policy in a batch migration, keeping a backup of the original values.

### Phase 3 — Roll out

- **Pilot:** enable the sanitizer on one content type, compare rendered output for a sample of existing posts to catch formatting regressions; CSP in Report-Only on admin views.
- **Broad:** extend to all rich-text fields, move uploads to the sandbox domain with redirects from old URLs, enforce CSP on public pages.
- **Enforce:** enforcing CSP on admin views; CI blocks raw-HTML rendering without sanitizer; periodic content scans scheduled.
- **Compatibility risks:** an overly strict allowlist strips formatting users rely on (tables, images); embedded media may need explicit allowances; moving uploads breaks hotlinks. **Rollback:** keep the original stored values so the sanitizer policy can be widened and re-applied; feature-flag the policy version.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Render-time encoding review | Application developers | M |
| Sanitizer integration and tests | Application developers | M |
| Upload sandbox domain | Platform / infrastructure | M |
| Admin CSP hardening | Front-end / security engineering | S |
| Historical content re-sanitization | Developers / DBA | M |
| Content scan and CSP alerting | SOC / detection engineering | S |

## 7. Verification and testing

- Sanitizer unit tests pass in CI, round-tripping dangerous constructs (script elements, event-handler attributes, `javascript:` URLs) and asserting they are removed.

```python
def test_sanitizer_strips_active_content():
    out = clean('<p onclick="x()">hi</p><a href="javascript:x()">l</a><script>x()</script>')
    assert "onclick" not in out
    assert "javascript:" not in out
    assert "<script" not in out
    assert "<p>hi</p>" in out
```

- CSP is present on every page, including admin: crawl staging and assert the header on each HTML response.
- An authorized DAST scan with stored-XSS checks reports no findings.
- Uploads: `curl -sI` on an uploaded file shows the sandbox host, `Content-Disposition: attachment` and `nosniff`.

## 8. Detection and monitoring

**Log sources:** CSP violation reports, WAF logs (request bodies), database content scans, application audit logs of content creation.

**Key signals:**
- CSP violation reports from authenticated pages, especially admin views.
- WAF 941xxx hits in POST bodies.
- Periodic content scans finding `<script`, event-handler attributes, or `javascript:` URLs in stored fields.

```sql
-- Scheduled scan (PostgreSQL); route results to the SIEM
SELECT id, author_id, created_at
FROM comments
WHERE body ~* '<script|javascript:|\son[a-z]+\s*='
  AND created_at > now() - interval '1 day';
```

**Expected false positives:** technical content that discusses HTML or JavaScript (code samples stored as escaped text), browser-extension CSP noise, and test accounts used by QA.

## 9. Incident response playbook

1. **Triage:** confirm the stored record, its author and when it was created; check whether it executes under current CSP.
2. **Contain:** hide or quarantine the record and any copies (worm propagation); block the author account; tighten CSP if it was bypassed.
3. **Scope:** list every user and admin who viewed the content since creation; review admin audit logs for actions taken during that window.
4. **Eradicate:** fix the encoding or sanitizer gap, re-sanitize stored content, and scan for other planted payloads.
5. **Recover:** revoke sessions for exposed users, reverse unauthorized admin actions, reset credentials where takeover is suspected, notify affected users as required.
6. **Lessons learned:** add the construct to sanitizer tests, extend scans, and review why admin views lacked equivalent protection.

## 10. Implementation checklist

- [ ] All stored fields encoded at render time in each context
- [ ] Rich text sanitized server-side with an allowlist library
- [ ] Only `http`/`https` link schemes allowed
- [ ] Strict nonce CSP enforced, including admin and moderation views
- [ ] Session cookies `HttpOnly`, `Secure`, `SameSite`
- [ ] Uploads served from a sandbox origin with `attachment` and `nosniff`
- [ ] Sanitizer round-trip tests in CI
- [ ] Historical content re-sanitized
- [ ] Scheduled stored-content scan feeding the SIEM
- [ ] Alerts on CSP reports from authenticated pages and WAF 941xxx in POST bodies
- [ ] Playbook covers content quarantine and session revocation

## 11. References

- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP HTML Sanitizer project (Java) documentation
- `nh3` (Python bindings for ammonia) documentation
- DOMPurify documentation
- OWASP File Upload Cheat Sheet
- MITRE CWE-79 and CAPEC-592: Stored XSS
- OWASP Top 10 2021 — A03 Injection
