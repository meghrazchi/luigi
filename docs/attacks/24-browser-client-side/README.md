# Browser & client-side

[← All categories](../README.md) · Part III — Specialized domains · 8 attacks

Browser and client-side attacks target code and state that run in the user's browser rather than on the server: injected or compromised JavaScript, browser extensions, cross-origin messaging, cookies and session tokens held on the endpoint, and the browser's own UI. They matter because the browser is where credentials, payment data and authenticated sessions are actually used, and server-side controls such as WAFs or TLS never see what happens after the page is rendered. The common root cause is implicit trust in whatever executes in the page or the browser profile — third-party scripts, extensions, other windows and origins, and locally stored session material — without integrity checks, origin validation or isolation.

```mermaid
flowchart TD
    R["Browser and client-side attacks"]
    R --> S["Supply of page code"]
    R --> B["Browser and extension layer"]
    R --> X["Cross-origin interaction"]
    R --> T["Session material on the endpoint"]
    S --> S1["Web skimming Magecart"]
    S --> S2["Third-party script and CDN compromise"]
    B --> B1["Malicious browser extensions"]
    B --> B2["Browser-in-the-browser phishing"]
    X --> X1["Reverse tabnabbing"]
    X --> X2["Cross-site leaks XS-Leaks"]
    X --> X3["postMessage abuse"]
    T --> T1["Session cookie theft by infostealers"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Web skimming (Magecart)](01-web-skimming-magecart.md) | Critical | Web skimming (often called Magecart, after the loose group of crews that popularized it) is the injection of malicious JavaScript into checkout or login pages so that card numbers, credentials and personal data are copied from the browser to an attacker-controlled server as the customer types. |
| [Malicious browser extensions](02-malicious-browser-extensions.md) | High | Browser extensions run with powerful, user-granted permissions — reading and changing every page, accessing cookies, intercepting requests — so a malicious or compromised extension sees everything the user does in the browser, including SaaS sessions and credentials. |
| [Browser-in-the-browser phishing](03-browser-in-the-browser-phishing.md) | High | Browser-in-the-browser (BitB) phishing draws a fake pop-up window — title bar, padlock and a trusted-looking URL such as a single sign-on provider — entirely in HTML and CSS inside the attacker's page, so users believe they are entering credentials into a genuine sign-in window. |
| [Reverse tabnabbing](04-reverse-tabnabbing.md) | Medium | Reverse tabnabbing happens when a page opens a link in a new tab or window and the newly opened, untrusted page uses its `window.opener` reference to navigate the original tab to a lookalike phishing page. |
| [Cross-site leaks (XS-Leaks)](05-cross-site-leaks-xs-leaks.md) | Medium | Cross-site leaks (XS-Leaks) are a class of browser side channels where a malicious site makes cross-origin requests on behalf of a logged-in visitor and infers private information from observable side effects — timing, frame counts, error events, cache state, window references or redirects — without being able to read the response directly. |
| [postMessage abuse](06-postmessage-abuse.md) | High | `window.postMessage` lets windows and iframes from different origins exchange messages, which is essential for embedded widgets, OAuth pop-ups and payment iframes. |
| [Session cookie theft by infostealers](07-session-cookie-theft-by-infostealers.md) | Critical | Infostealer malware (commodity families sold as a service) harvests browser cookie stores, saved passwords and tokens from infected endpoints, and the stolen session cookies are replayed by attackers to enter SaaS, cloud consoles and email without needing the password or MFA. |
| [Third-party script and CDN compromise](08-third-party-script-and-cdn-compromise.md) | High | Most websites load JavaScript from third parties — analytics, tag managers, chat widgets, consent banners, A/B testing, ad tech and public CDNs — and every one of those scripts runs with full access to the page, its DOM and the user's session. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
