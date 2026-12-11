# Reverse tabnabbing

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Open redirect](../08-web-application/17-open-redirect.md), [postMessage abuse](../24-browser-client-side/06-postmessage-abuse.md), [Cross-site leaks (XS-Leaks)](../24-browser-client-side/05-cross-site-leaks-xs-leaks.md), [Phishing](../12-social-engineering/01-phishing.md), [Stored XSS](../08-web-application/04-stored-xss.md)
> **Standards:** CWE-1022 Use of Web Link to Untrusted Target with window.opener Access / OWASP HTML5 Security Cheat Sheet (tabnabbing)

## 1. Summary

Reverse tabnabbing happens when a page opens a link in a new tab or window and the newly opened, untrusted page uses its `window.opener` reference to navigate the original tab to a lookalike phishing page. When the user returns to the original tab, it now shows a fake login screen on an attacker domain. Modern browsers reduce the risk by treating `target="_blank"` as `noopener` by default, but `window.open()` calls, older browsers and embedded webviews remain exposed. The control that matters most is severing the opener relationship: `rel="noopener noreferrer"` on links, `noopener` in `window.open`, and a `Cross-Origin-Opener-Policy` header.

## 2. How the attack works

When page A opens page B in a new browsing context, B historically received a `window.opener` handle to A. Even across origins, B is allowed to set `window.opener.location`, redirecting A without the user's interaction.

In depth:
- **User-generated links.** Forums, comments, profile pages, ticket systems and chat apps that render user-supplied links with `target="_blank"` let any user plant a link to a page that rewrites the opener.
- **Scripted pop-ups.** `window.open(url)` without the `noopener` feature still returns and exposes the opener relationship, regardless of the anchor default.
- **The swap.** The opened page silently sets the original tab's location to a pixel-perfect copy of the site's login page on a lookalike domain; users who switch back assume their session expired and re-enter credentials.
- **Browser defaults.** Since around 2021, Chrome, Firefox and Safari apply `noopener` implicitly to `target="_blank"` anchors, but not to `window.open` without the feature, and not necessarily in custom webviews or older embedded browsers.

It matters because it is a low-effort way to make phishing look like it comes from a trusted tab, and it often affects applications that host user-generated content.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User clicks link on trusted site"] --> B["Untrusted page opens in new tab"]
    B --> C["Page obtains window.opener reference"]
    C --> D["Original tab navigated to lookalike login"]
    D --> E["User returns and enters credentials"]
    E --> F["Credentials captured"]
    P1["rel noopener noreferrer on links"] -.blocks.-> C
    P2["window.open with noopener feature"] -.blocks.-> C
    P3["Cross-Origin-Opener-Policy same-origin"] -.blocks.-> C
    P4["Phishing-resistant MFA and password manager"] -.blocks.-> F
    D --> D1["Lookalike domain referrer and proxy alerts"]
```

## 4. Threat model

- **Preconditions:** the application opens untrusted URLs in a new context while keeping the opener (custom `window.open` calls, old browsers, webviews, or explicit `rel="opener"`); users can return to the original tab and re-authenticate.
- **Assets at risk / impact:** user credentials and MFA codes, trust in the brand; typically targeted at consumer platforms and internal portals that host user content.
- **Affected environments:** web apps rendering user-supplied links (Markdown, rich text, chat), SPAs using `window.open`, Electron and mobile webviews, legacy browsers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | `rel="noopener noreferrer"` on every `target="_blank"` external link | Prevent | P1 |
| Code | `window.open(url, "_blank", "noopener,noreferrer")` | Prevent | P1 |
| HTTP headers | `Cross-Origin-Opener-Policy: same-origin` (or `same-origin-allow-popups`) | Prevent | P1 |
| Rendering | Sanitizer config that adds `rel` to user links | Prevent | P1 |
| SDLC | Lint rule (for example eslint-plugin-react `jsx-no-target-blank`) | Prevent | P2 |
| Identity | Phishing-resistant MFA and password manager autofill | Prevent | P2 |
| Monitoring | Track lookalike domains and outbound link destinations | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for `target="_blank"`, `target: "_blank"`, `window.open(` and `rel="opener"`.
- Identify every place user-supplied URLs are rendered (Markdown renderers, rich-text editors, link previews, notifications).
- Check response headers for `Cross-Origin-Opener-Policy` on authenticated pages.
- List embedded browsers and webviews in your apps and their engine versions.

### Phase 2 — Implement

1. **Anchors.** Always pair `target="_blank"` with `rel="noopener noreferrer"` (keep `noreferrer` where you do not want to leak the URL).

```html
<a href="https://external.example.org/doc" target="_blank" rel="noopener noreferrer">
  External documentation
</a>
```

2. **Scripted windows.** Pass `noopener` and do not use the return value (it is `null` when `noopener` is set).

```javascript
function openExternal(url) {
  const u = new URL(url, location.href);
  if (!["https:", "http:"].includes(u.protocol)) return;
  window.open(u.href, "_blank", "noopener,noreferrer");
}
```

3. **COOP header.** Isolate top-level documents from cross-origin pop-ups and openers.

```nginx
add_header Cross-Origin-Opener-Policy "same-origin" always;
# Use "same-origin-allow-popups" if you open OAuth/payment pop-ups that must message back
```

4. **Sanitizer hook for user content.** Force `rel` on rendered links.

```javascript
import DOMPurify from "dompurify";

DOMPurify.addHook("afterSanitizeAttributes", (node) => {
  if (node.tagName === "A" && node.hasAttribute("href")) {
    node.setAttribute("target", "_blank");
    node.setAttribute("rel", "noopener noreferrer nofollow ugc");
  }
});
const safeHtml = DOMPurify.sanitize(userHtml);
```

5. **Lint.** Enable `react/jsx-no-target-blank` (eslint-plugin-react) or an equivalent Semgrep rule; fail CI on violations.
6. **Webviews.** In Electron, handle new windows with `setWindowOpenHandler` and open external URLs in the system browser via `shell.openExternal` after URL validation.

### Phase 3 — Roll out

- **Pilot:** add COOP to a subset of pages in report-only mode (`Cross-Origin-Opener-Policy-Report-Only`) and review reports.
- **Broad:** ship the sanitizer hook and lint rule; fix existing violations.
- **Enforce:** turn on COOP for all authenticated pages.
- **Compatibility risks:** OAuth and payment pop-ups that rely on `window.opener.postMessage` break under `same-origin`; use `same-origin-allow-popups` or redirect flows. **Rollback:** switch COOP back to report-only by config.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Fix anchors and `window.open` usages | Frontend developers | S |
| Sanitizer hook for user content | Frontend developers | S |
| COOP header rollout | Platform / web infrastructure | S |
| Lint rule in CI | DevOps / AppSec | S |

## 7. Verification and testing

- **Header check:**

```bash
curl -sI https://app.example.com/ | grep -i '^cross-origin-opener-policy'
```

- **Unit test:** render user content containing a link and assert the resulting anchor has `rel` including `noopener`.
- **Integration test:** in a headless browser test, open an external test page from the app and assert `window.opener` is `null` in the opened page.
- **CI:** confirm the lint job fails on a test commit with a bare `target="_blank"`.
- **Authorized scanning:** DAST passive rules for missing `rel` and missing COOP.

## 8. Detection and monitoring

**Log sources:** COOP reporting endpoint, web analytics referrers, secure web gateway logs, brand-monitoring feeds for lookalike domains, IdP sign-in logs.

**Key signals:**
- COOP report-only violations showing cross-origin openers on sensitive pages.
- User reports of "logged out after opening a link".
- Login attempts originating shortly after clicks on user-supplied outbound links (where outbound link tracking exists).

```spl
index=coop_reports sourcetype=reporting_api type="coop"
| stats count values(body.previousResponseURL) AS openers BY body.documentURL
| where count > 10
```

The index and sourcetype above are placeholders for wherever Reporting API data lands.

**Expected false positives:** legitimate OAuth or payment pop-ups and partner integrations that open your pages.

## 9. Incident response playbook

1. **Triage:** identify the link and page that triggered the swap, and the lookalike domain.
2. **Contain:** remove or neutralize the user content, block the domain at gateways, and request takedown.
3. **Scope:** identify users who clicked the link (outbound click logs) and check for subsequent suspicious sign-ins.
4. **Eradicate:** ship the `rel`/`noopener`/COOP fixes for the affected rendering path.
5. **Recover:** force password resets and session revocation for affected users.
6. **Lessons learned:** add regression tests and extend the sanitizer hook to all rich-text surfaces.

## 10. Implementation checklist

- [ ] All `target="_blank"` links include `rel="noopener noreferrer"`
- [ ] All `window.open` calls pass `noopener`
- [ ] Sanitizer hook adds `rel` to user-generated links
- [ ] `Cross-Origin-Opener-Policy` deployed on authenticated pages
- [ ] Lint rule blocks unsafe `target="_blank"` in CI
- [ ] Electron/webview new-window handling validated
- [ ] Integration test asserts `window.opener` is null
- [ ] Lookalike domain monitoring in place
- [ ] Playbook covers content removal and credential reset

## 11. References

- OWASP HTML5 Security Cheat Sheet — Tabnabbing
- MITRE CWE-1022: Use of Web Link to Untrusted Target with window.opener Access
- WHATWG HTML Standard — link type "noopener" and Cross-Origin-Opener-Policy
- MDN Web Docs — Cross-Origin-Opener-Policy, Window.open features
- Electron Security checklist — handling new windows
