# postMessage abuse

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [Reverse tabnabbing](../24-browser-client-side/04-reverse-tabnabbing.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Clickjacking](../08-web-application/19-clickjacking.md), [WebView vulnerabilities](../20-mobile/06-webview-vulnerabilities.md), [Prototype pollution](../08-web-application/23-prototype-pollution.md)
> **Standards:** CWE-346 Origin Validation Error / CWE-345 Insufficient Verification of Data Authenticity / CWE-79

## 1. Summary

`window.postMessage` lets windows and iframes from different origins exchange messages, which is essential for embedded widgets, OAuth pop-ups and payment iframes. It becomes an attack vector when a receiver does not verify `event.origin` and passes message data into sensitive sinks (HTML, URLs, `eval`, auth state), or when a sender uses the wildcard `*` target and leaks tokens to whatever page is in the other window. The control that matters most is a strict origin allowlist on every message listener, plus an explicit target origin on every send and schema validation of the payload.

## 2. How the attack works

Any page that holds a reference to a window (by framing it, or opening it as a pop-up, or being opened by it) can post messages to it. The browser reports the sender's origin in `event.origin`, but it is the receiver's job to check it.

In depth:
- **Missing origin checks.** A listener that acts on every message lets an attacker page frame or open the target and send crafted data. If the handler writes data into `innerHTML`, sets `location`, or calls `eval`-like functions, this becomes DOM-based XSS or an open redirect.
- **Weak origin checks.** Substring or regex checks such as `origin.indexOf("example.com")` or unanchored patterns accept lookalike origins (`example.com.attacker.net`).
- **Leaky senders.** `postMessage(token, "*")` delivers tokens to whatever origin currently occupies the target window — for example after the pop-up or frame was navigated elsewhere.
- **Trusted-but-compromised senders.** An allowed origin that has its own XSS or hosts user content effectively extends trust to attackers.
- **Gadgets in libraries.** Analytics, chat and editor SDKs register their own listeners; vulnerable ones are a common source of bugs.

It matters because message handlers often sit on high-value pages (login, checkout, admin consoles) and bridge trust between origins.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker page frames or opens target"] --> B["Attacker posts crafted message"]
    B --> C["Target listener receives message"]
    C --> D["Data reaches sensitive sink"]
    D --> E["DOM XSS, redirect or state change"]
    S1["Sender posts token with wildcard target"] --> S2["Token delivered to wrong origin"]
    P1["frame-ancestors and COOP"] -.blocks.-> A
    P2["Exact origin allowlist in listener"] -.blocks.-> C
    P3["Schema validation and safe sinks"] -.blocks.-> D
    P4["Explicit targetOrigin on every send"] -.blocks.-> S2
    P5["Trusted Types enforcement"] -.blocks.-> E
    D --> D1["CSP and Trusted Types violation reports"]
```

## 4. Threat model

- **Preconditions:** a page registers a `message` listener without strict origin validation, or sends sensitive data with `"*"`; the attacker can obtain a window reference (page is frameable or opens/is opened by other origins).
- **Assets at risk / impact:** session and OAuth tokens, DOM XSS leading to account takeover, unauthorized actions in the target app, data exfiltration from embedded widgets.
- **Affected environments:** SPAs, embedded widgets and SDKs, OAuth/OIDC pop-up flows, payment iframes, micro-frontends, Electron and mobile webviews, browser extensions using content scripts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Exact-match origin allowlist in every listener | Prevent | P1 |
| Code | Explicit `targetOrigin` on every `postMessage` | Prevent | P1 |
| Code | Schema validation of message data; no dangerous sinks | Prevent | P1 |
| Code | Check `event.source` matches the expected window | Prevent | P2 |
| Browser | Trusted Types and strict CSP to neutralize DOM sinks | Prevent | P2 |
| Headers | `frame-ancestors` and COOP to limit window references | Prevent | P2 |
| Architecture | Prefer `MessageChannel` ports after a validated handshake | Prevent | P3 |
| SDLC | SAST rules for missing origin checks and wildcard targets | Detect | P2 |
| Monitoring | CSP / Trusted Types violation reporting | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code and bundled third-party scripts for `addEventListener("message"`, `onmessage`, `postMessage(` and `"*"` target arguments.
- For each listener, record accepted origins, message types and which sinks data reaches.
- Check which pages are frameable and which open or are opened by other origins.
- Run SAST queries (for example CodeQL JavaScript queries for missing origin checks and postMessage with wildcard target) to establish a baseline.

### Phase 2 — Implement

1. **Strict receiver.** Compare `event.origin` to an exact allowlist, check `event.source`, validate the payload shape, then dispatch to explicit handlers.

```javascript
const ALLOWED_ORIGINS = new Set(["https://pay.example.com", "https://auth.example.com"]);
const HANDLERS = {
  resize: (d) => { if (Number.isInteger(d.height)) frame.style.height = `${d.height}px`; },
  done:   () => showConfirmation(),
};

window.addEventListener("message", (event) => {
  if (!ALLOWED_ORIGINS.has(event.origin)) return;
  if (event.source !== frame.contentWindow) return;
  const msg = event.data;
  if (typeof msg !== "object" || msg === null || typeof msg.type !== "string") return;
  const handler = Object.hasOwn(HANDLERS, msg.type) ? HANDLERS[msg.type] : null;
  if (handler) handler(msg);
});
```

2. **Strict sender.** Always name the target origin; never send secrets with `"*"`.

```javascript
// In the pop-up after login, send the code only to the known opener origin
if (window.opener) {
  window.opener.postMessage({ type: "auth_code", code }, "https://app.example.com");
  window.close();
}
```

3. **Safe sinks.** Use `textContent` instead of `innerHTML`; validate URLs with the `URL` constructor and an allowlist before navigating.
4. **Enable Trusted Types** in report-only mode, then enforce, so stray DOM sinks fail closed.

```http
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types default
```

5. **Restrict window references** with `frame-ancestors` and `Cross-Origin-Opener-Policy`; use `same-origin-allow-popups` only where your own pop-ups need to message back.
6. **Use MessageChannel** for long-lived iframe communication: after a validated handshake, transfer a port and ignore global `message` events.
7. **Review third-party SDK listeners** and keep them updated; prefer SDKs that document origin checks.

### Phase 3 — Roll out

- **Pilot:** fix listeners on authentication and payment pages first; enable Trusted Types report-only.
- **Broad:** apply the receiver/sender pattern via a shared messaging helper library.
- **Enforce:** CI fails on new wildcard targets or listeners not using the helper.
- **Compatibility risks:** legitimate origins missing from the allowlist (staging, regional domains); keep allowlists in config. **Rollback:** configuration change to the allowlist, not removal of checks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Listener and sender inventory | AppSec / frontend developers | S |
| Shared messaging helper and refactor | Frontend developers | M |
| Trusted Types rollout | Frontend developers / AppSec | M |
| SAST rules in CI | DevOps / AppSec | S |

## 7. Verification and testing

- **Unit tests:** dispatch synthetic `MessageEvent`s with disallowed origins, lookalike origins and malformed data; assert no handler runs.

```javascript
test("ignores messages from lookalike origin", () => {
  const spy = jest.spyOn(window, "showConfirmation");
  window.dispatchEvent(new MessageEvent("message", {
    origin: "https://pay.example.com.evil.test", data: { type: "done" },
  }));
  expect(spy).not.toHaveBeenCalled();
});
```

- **SAST:** CI shows zero findings for wildcard `postMessage` targets and listeners without origin checks.
- **Headers:** confirm `frame-ancestors` and COOP on pages with listeners.
- **Authorized testing:** include message handler review in in-scope client-side penetration tests.

## 8. Detection and monitoring

**Log sources:** CSP and Trusted Types violation reports, client-side error telemetry, SAST results, web logs for unusual referrers framing sensitive pages.

**Key signals:**
- Trusted Types violations originating from message handler code paths.
- Client telemetry counting rejected messages by origin (log the origin only, not data).
- Spikes of rejected origins that resemble your domain.

```kql
// ClientTelemetry is a placeholder table for front-end event logging
ClientTelemetry
| where EventName == "postmessage_rejected"
| summarize Count = count(), Pages = dcount(PageUrl) by RejectedOrigin, bin(TimeGenerated, 1h)
| where RejectedOrigin has "example.com" or Count > 100
```

**Expected false positives:** browser extensions posting messages into pages, ad and analytics frames, and staging origins not yet in the allowlist.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable listener or leaky sender, the data or sink involved, and whether exploitation evidence exists.
2. **Contain:** deploy a hotfix adding origin checks or explicit targets; if tokens leaked, revoke them.
3. **Scope:** review session and API logs for actions from tokens issued during the exposure window.
4. **Eradicate:** refactor to the shared helper and add regression tests; update vulnerable SDKs.
5. **Recover:** force re-authentication for affected users if session tokens may have leaked.
6. **Lessons learned:** add the pattern to SAST rules and code review checklists.

## 10. Implementation checklist

- [ ] Inventory of all message listeners and senders, including third-party SDKs
- [ ] Every listener checks `event.origin` against an exact allowlist
- [ ] Every listener validates `event.source` and message schema
- [ ] No `postMessage` call uses `"*"` with sensitive data
- [ ] Message data never reaches `innerHTML`, `eval` or unvalidated navigation
- [ ] Trusted Types enforced on sensitive pages
- [ ] `frame-ancestors` and COOP limit window references
- [ ] SAST rules for postMessage issues gate CI
- [ ] Unit tests cover lookalike and malformed messages

## 11. References

- OWASP HTML5 Security Cheat Sheet — Web Messaging
- WHATWG HTML Standard — Cross-document messaging and MessageChannel
- MDN Web Docs — Window.postMessage security concerns
- W3C Trusted Types specification
- MITRE CWE-346: Origin Validation Error
- CodeQL JavaScript query help for postMessage origin checks
