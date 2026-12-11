# DOM-based XSS

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Reflected XSS](../08-web-application/03-reflected-xss.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Open redirect](../08-web-application/17-open-redirect.md), [Clickjacking](../08-web-application/19-clickjacking.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md)
> **Standards:** CWE-79 / CAPEC-588 / OWASP Top 10 2021 A03 Injection

## 1. Summary

DOM-based XSS happens when client-side JavaScript writes untrusted data into the DOM through a dangerous sink (`innerHTML`, `document.write`, `eval`), so the payload runs without ever reaching the server. Because the whole source-to-sink flow is in the browser, server-side filters and WAFs cannot see or stop it. The control that matters most is using safe DOM APIs (`textContent`, `setAttribute`) and enforcing that with Trusted Types via CSP, so only vetted values can reach HTML sinks.

## 2. How the attack works

Client-side JavaScript writes untrusted data into the DOM (via `innerHTML`, `document.write`, `eval`), so the payload executes without ever reaching the server.

In depth:
- **Source to sink.** The vulnerable flow is entirely in the browser — for example reading `location.hash` and assigning it to `innerHTML`.
- **Sources** include `location` (hash, search, pathname), `document.referrer`, `window.name`, `postMessage` data, and `localStorage`/`sessionStorage` values.
- **Sinks** include HTML sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`), code sinks (`eval`, `new Function`, string `setTimeout`/`setInterval`) and URL sinks (`location.href`, `src`/`href` attributes that accept `javascript:` URLs).
- **Invisible to the server.** URL fragments are never sent to the server, so server-side filters never see the payload and WAFs cannot catch it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a browser source"] --> B["Victim loads page"]
    B --> C["Script reads hash, postMessage or storage"]
    C --> D["Value passed to HTML, code or URL sink"]
    D --> E["Browser executes injected code"]
    E --> F["Session abuse and data theft"]
    V["Validate URLs and check event.origin"] -.blocks.-> C
    S["Safe DOM APIs textContent and setAttribute"] -.blocks.-> D
    TT["Trusted Types enforced via CSP"] -.blocks.-> D
    DP["DOMPurify policy for needed HTML sinks"] -.blocks.-> D
    CSP["Strict nonce CSP"] -.blocks.-> E
    L["ESLint no-unsanitized in CI"] -.blocks.-> D
    D --> R["Trusted Types violation reports"]
```

## 4. Threat model

- **Preconditions:** client-side code passes data from an attacker-influenced source to a dangerous sink without sanitization; no Trusted Types enforcement; for `postMessage`, the handler does not check `event.origin`.
- **Assets at risk / impact:** same as other XSS — sessions, tokens in browser storage (often more exposed in SPAs), actions as the user, page data.
- **Affected environments:** single-page apps (React, Angular, Vue) using escape hatches, jQuery-era code (`$(html)`, `.html()`), widgets and embeds, browser extensions' content pages, client-side routers that render hash parameters, and pages using `postMessage` for cross-window communication.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Safe DOM APIs; no strings to `eval`/`new Function`/`setTimeout` | Prevent | P1 |
| Browser | Trusted Types via `require-trusted-types-for 'script'` | Prevent | P1 |
| Code | DOMPurify policy for the few necessary HTML sinks | Prevent | P1 |
| Code | URL validation (only `https:`) and `event.origin` checks | Prevent | P1 |
| Browser | Strict nonce-based CSP | Prevent | P2 |
| SDLC | ESLint `no-unsanitized`, `react/no-danger`, Semgrep DOM-XSS rules | Prevent | P2 |
| Session | `HttpOnly` cookies; avoid tokens in `localStorage` | Prevent | P2 |
| Monitoring | CSP / Trusted Types violation reports | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Grep the front-end code and bundled dependencies for sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`, `setTimeout("`, `dangerouslySetInnerHTML`, `bypassSecurityTrust*` (Angular), `v-html` (Vue), jQuery `.html(`.
- Map sources: uses of `location.*`, `document.referrer`, `window.name`, `postMessage` listeners, storage reads.
- Deploy a Report-Only Trusted Types header to discover every sink hit in real use.

### Phase 2 — Implement

1. **Safe DOM APIs.** Replace `innerHTML`/`outerHTML`/`document.write`/`insertAdjacentHTML` with `textContent`, `createElement` + `setAttribute`; never pass strings to `eval`, `new Function`, `setTimeout(string)`.

```javascript
// Before: el.innerHTML = "Hello " + name;
const p = document.createElement("p");
p.textContent = `Hello ${name}`;
el.replaceChildren(p);
```

2. **Trusted Types.** Enforce Trusted Types via CSP so only policy-created values reach DOM sinks; route the few necessary HTML sinks through a DOMPurify policy (`DOMPurify.sanitize(x, {RETURN_TRUSTED_TYPE: true})`).

```http
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types dompurify default; report-to csp
```

```javascript
import DOMPurify from "dompurify";

const policy = window.trustedTypes?.createPolicy("dompurify", {
  createHTML: (input) => DOMPurify.sanitize(input, { RETURN_TRUSTED_TYPE: false }),
});

export function setRichHtml(el, html) {
  el.innerHTML = policy ? policy.createHTML(html)
                        : DOMPurify.sanitize(html);
}
```

3. **Validate URLs and messages.** Validate URL values from `location`, `postMessage`, and storage before use (allow only `https:`), and check `event.origin` in `message` handlers.

```javascript
const TRUSTED_ORIGINS = new Set(["https://app.example.com"]);
window.addEventListener("message", (event) => {
  if (!TRUSTED_ORIGINS.has(event.origin)) return;
  const data = event.data;
  if (typeof data?.title === "string") titleEl.textContent = data.title;
});

function safeHttpsUrl(value) {
  try { const u = new URL(value, location.origin); return u.protocol === "https:" ? u.href : null; }
  catch { return null; }
}
```

4. **Lint in CI.** Lint for dangerous sinks: `eslint-plugin-no-unsanitized`, `react/no-danger`, Semgrep DOM-XSS rules.

```json
{
  "plugins": ["no-unsanitized", "react"],
  "rules": {
    "no-unsanitized/method": "error",
    "no-unsanitized/property": "error",
    "no-eval": "error",
    "no-implied-eval": "error",
    "no-new-func": "error",
    "react/no-danger": "error"
  }
}
```

5. **Framework escape hatches:** require review for `dangerouslySetInnerHTML`, Angular `bypassSecurityTrustHtml`, Vue `v-html`; prefer framework binding, which encodes by default.
6. **Token storage:** keep session tokens in `HttpOnly` cookies rather than `localStorage`, so injected script cannot read them directly.

### Phase 3 — Roll out

- **Pilot:** ship `Content-Security-Policy-Report-Only: require-trusted-types-for 'script'` and collect violations for 2–4 weeks; fix first-party sinks.
- **Broad:** add a `default` Trusted Types policy only as a temporary shim for third-party libraries that cannot be fixed, logging each use; upgrade libraries that support Trusted Types.
- **Enforce:** switch to the enforcing header; CI lint blocks new sinks.
- **Compatibility risks:** Trusted Types is enforced only in Chromium-based browsers (other browsers ignore it, so safe APIs must still be the primary fix); third-party scripts may break under enforcement. **Rollback:** return the header to Report-Only through config, without redeploying code.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Sink inventory and refactor to safe APIs | Front-end developers | M |
| Trusted Types policy and DOMPurify integration | Front-end / security engineering | M |
| `postMessage` origin checks and URL validation | Front-end developers | S |
| ESLint/Semgrep rules in CI | DevOps / AppSec | S |
| CSP report pipeline and alerting | Security engineering / SOC | S |

## 7. Verification and testing

- Confirm the header in devtools and that the browser console shows no Trusted Types violations in normal use; CI lint must pass with sink rules enabled.
- End-to-end tests (Playwright/Cypress) in Chromium navigate key routes with special characters in the hash and query and assert that text renders literally and no console Trusted Types errors are logged.

```javascript
test("hash value renders as text", async ({ page }) => {
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  await page.goto("https://staging.example.com/#<b>hi</b>");
  await expect(page.locator("#greeting")).toContainText("<b>hi</b>");
  expect(errors.filter((e) => e.includes("TrustedHTML"))).toHaveLength(0);
});
```

- Unit tests for `message` handlers assert messages from untrusted origins are ignored.
- Authorized, in-scope DAST with DOM XSS support (for example ZAP with its browser-based scanning) against staging.

## 8. Detection and monitoring

**Log sources:** CSP violation reports (the primary signal, since DOM XSS never reaches server logs), front-end error monitoring, CI lint results.

**Key signals:**
- CSP reports whose effective directive is `require-trusted-types-for` (blocked URI `trusted-types-sink`).
- Reports of `trusted-types` policy-creation violations (an unexpected policy name).
- Spikes in front-end errors on one route after a release.

```spl
index=csp_reports effective_directive="require-trusted-types-for"
| stats count dc(user_agent) AS agents values(source_file) AS files BY document_uri
| where count > 10
| sort - count
```

**Expected false positives:** browser extensions that inject markup, third-party widgets not yet migrated, and legacy pages in Report-Only mode.

## 9. Incident response playbook

1. **Triage:** use CSP report `source_file`, line number and `document_uri` to locate the sink and the source feeding it; reproduce in staging.
2. **Contain:** hot-fix the sink or disable the feature via a flag; if not yet enforced, switch the route to enforcing Trusted Types.
3. **Scope:** fragments are not in server logs, so rely on CSP reports, front-end telemetry and referrer data to estimate affected users.
4. **Eradicate:** refactor to safe APIs, add a lint rule or unit test for the pattern, and search for the same source-to-sink pattern elsewhere.
5. **Recover:** revoke sessions and tokens for potentially affected users, especially if tokens lived in browser storage.
6. **Lessons learned:** move remaining routes to enforced Trusted Types and remove the `default` policy shim.

## 10. Implementation checklist

- [ ] Inventory of DOM sinks and sources completed
- [ ] HTML sinks replaced with `textContent` / `createElement` / `setAttribute`
- [ ] No strings passed to `eval`, `new Function`, `setTimeout`, `setInterval`
- [ ] DOMPurify-backed Trusted Types policy for necessary HTML sinks
- [ ] `require-trusted-types-for 'script'` enforced in CSP
- [ ] `postMessage` handlers check `event.origin`
- [ ] URLs from browser sources restricted to `https:`
- [ ] ESLint `no-unsanitized`, `react/no-danger`, `no-eval` block CI
- [ ] Framework escape hatches require security review
- [ ] Session tokens in `HttpOnly` cookies, not `localStorage`
- [ ] CSP / Trusted Types reports alerting in the SIEM

## 11. References

- OWASP DOM based XSS Prevention Cheat Sheet
- W3C Trusted Types specification
- web.dev "Prevent DOM-based cross-site scripting vulnerabilities with Trusted Types"
- DOMPurify documentation
- `eslint-plugin-no-unsanitized` documentation (Mozilla)
- MITRE CWE-79 and CAPEC-588: DOM-Based XSS
- OWASP Top 10 2021 — A03 Injection
