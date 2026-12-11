# WebView vulnerabilities

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Insecure deep links and intents](../20-mobile/04-insecure-deep-links-and-intents.md), [Exported Android components](../20-mobile/05-exported-android-components.md), [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [postMessage abuse](../24-browser-client-side/06-postmessage-abuse.md), [Open redirect](../08-web-application/17-open-redirect.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md)
> **Standards:** CWE-749 / CWE-79 / OWASP MASVS-PLATFORM-2 / OWASP Mobile Top 10 2024 M4 Insufficient Input/Output Validation

## 1. Summary

A WebView embeds a browser engine inside a native app, and many apps then bridge that web content to native code, local files and session tokens. When a WebView loads untrusted or attacker-influenced content while JavaScript bridges, file access or relaxed TLS handling are enabled, a web-level bug (XSS, open redirect, injected deep link) becomes native-level impact: token theft, local file reads or calls into privileged app functions. The control that matters most is to keep WebViews on a strict allowlist of trusted HTTPS origins and expose native bridges only to those origins, with file and content access switched off.

## 2. How the attack works

A WebView is not a sandboxed browser tab from the app's point of view: it runs inside the app's process, shares its storage, and can be wired to native functionality. The attack surface comes from the combination of what the WebView loads and what it is allowed to do.

In depth:
- **Untrusted navigation.** The WebView URL is taken from a deep link, push payload, intent extra or server field without validation, so an attacker-chosen page loads inside the trusted app chrome. Missing `shouldOverrideUrlLoading` / `decidePolicyFor` checks let in-page navigation drift to arbitrary origins.
- **Over-exposed JavaScript bridges.** On Android, `addJavascriptInterface` exposes Java/Kotlin methods to every frame and every origin loaded in that WebView; on iOS, `WKScriptMessageHandler` receives messages from any frame unless the handler checks `frameInfo`. Any script that reaches the page, including injected script, can call those methods (CWE-749).
- **File and content access.** Legacy settings such as `setAllowFileAccessFromFileURLs` and `setAllowUniversalAccessFromFileURLs` let a `file://` page read other local files or make cross-origin requests; `setAllowContentAccess` exposes content providers. Combined with a writable file, this can leak app-private data.
- **Broken TLS handling.** Overriding `onReceivedSslError` to call `handler.proceed()` silently accepts any certificate, so a network attacker can inject script into an otherwise trusted page.
- **Classic web bugs, native impact.** Stored or DOM XSS in the hybrid app's own web content runs with bridge access; mixed content allows HTTP subresources to be tampered with.

Hybrid frameworks (Cordova, Capacitor, Ionic, React Native WebView) amplify the issue because their plugin bridges expose many native capabilities by design. Public bug bounty reports for large consumer apps regularly describe chains of "deep link sets WebView URL, bridge leaks token", which is why MASVS treats WebView configuration as its own control.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker-controlled URL or injected script"] --> B["WebView loads untrusted origin"]
    B --> C["Script reaches JS bridge or file access"]
    C --> D["Native method call or local file read"]
    D --> E["Token theft or privileged action"]
    U["URL allowlist on load and navigation"] -.blocks.-> B
    T["Strict TLS - no proceed on SSL error"] -.blocks.-> B
    O["Origin-scoped bridge - addWebMessageListener or frameInfo check"] -.blocks.-> C
    F["File and content access disabled - WebViewAssetLoader"] -.blocks.-> D
    M["Bridge methods minimal and server-authorized"] -.blocks.-> E
    B --> D1["Detect: navigation to non-allowlisted host telemetry"]
    C --> D2["Detect: bridge call from unexpected origin"]
```

## 4. Threat model

- **Preconditions:** the app uses a WebView that can be pointed at or navigate to content the attacker influences (deep link parameter, server-provided URL, XSS in app web content, network injection); and that WebView has JavaScript enabled plus a native bridge, file access or session cookies worth stealing.
- **Assets at risk / impact:** session tokens and cookies, OAuth codes, app-private files, native capabilities exposed via the bridge (payments, contacts, camera, file system), user trust in UI that looks like the real app (phishing inside the app).
- **Affected environments:** Android `android.webkit.WebView` and Chrome Custom Tabs misuse; iOS `WKWebView` (and legacy `UIWebView` in old builds); hybrid frameworks (Cordova, Capacitor, Ionic, React Native WebView, Flutter `webview_flutter`); in-app browsers in super-apps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Use system browser / Custom Tabs / `ASWebAuthenticationSession` for third-party and login content | Prevent | P1 |
| Code | Allowlist of HTTPS origins enforced on initial load and every navigation | Prevent | P1 |
| Code | JS bridges scoped to allowlisted origins (`addWebMessageListener`, `frameInfo` checks) | Prevent | P1 |
| Code | File, content and universal file access disabled; local assets via `WebViewAssetLoader` | Prevent | P1 |
| Code | Never call `handler.proceed()` in `onReceivedSslError`; mixed content blocked | Prevent | P1 |
| Code | Bridge methods minimal, input-validated, sensitive actions re-authorized server-side | Prevent | P2 |
| Web | CSP and output encoding in the app's own web content | Prevent | P2 |
| Build | WebView debugging off in release builds | Prevent | P2 |
| SDLC | SAST/lint rules for risky WebView settings | Detect | P2 |
| Monitoring | Telemetry on blocked navigations and unexpected bridge origins | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every WebView: search Android sources for `WebView`, `addJavascriptInterface`, `setJavaScriptEnabled(true)`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, `onReceivedSslError`; iOS sources for `WKWebView`, `UIWebView`, `WKScriptMessageHandler`, `loadFileURL`.
- For each WebView record: where its URL comes from, which origins it may reach, whether JS is enabled, which bridges are attached, and whether cookies/tokens are injected.
- Flag any WebView whose URL can be set from a deep link, intent extra, notification or server response.
- Identify hybrid framework plugins enabled (Cordova/Capacitor plugin list) and their capabilities.
- Run MobSF static analysis or equivalent to get a baseline of WebView findings.

### Phase 2 — Implement

1. **Move third-party and authentication content out of WebViews.** Use Chrome Custom Tabs on Android and `SFSafariViewController` / `ASWebAuthenticationSession` on iOS for login and external links (RFC 8252 for OAuth).
2. **Harden Android WebView settings** explicitly rather than relying on defaults.

```kotlin
webView.settings.apply {
    javaScriptEnabled = needsJs            // only if required
    allowFileAccess = false                // default false from API 30
    allowContentAccess = false
    @Suppress("DEPRECATION") allowFileAccessFromFileURLs = false
    @Suppress("DEPRECATION") allowUniversalAccessFromFileURLs = false
    mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
    setGeolocationEnabled(false)
}
WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
```

3. **Enforce an origin allowlist on every navigation.**

```kotlin
private val allowedHosts = setOf("app.example.com", "help.example.com")

override fun shouldOverrideUrlLoading(view: WebView, req: WebResourceRequest): Boolean {
    val uri = req.url
    val ok = uri.scheme == "https" && uri.host in allowedHosts
    if (!ok) openExternally(uri)           // Custom Tab or drop
    return !ok                             // true = WebView does not load it
}

override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
    h.cancel()                             // never h.proceed()
}
```

4. **Scope native bridges to origins.** Prefer `WebViewCompat.addWebMessageListener` (androidx.webkit) with `allowedOriginRules` over `addJavascriptInterface`, which is reachable from every frame.

```kotlin
if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
    WebViewCompat.addWebMessageListener(
        webView, "nativeBridge", setOf("https://app.example.com")
    ) { _, message, sourceOrigin, isMainFrame, reply ->
        if (!isMainFrame) return@addWebMessageListener
        handleBridgeMessage(message.data, sourceOrigin, reply) // validate schema
    }
}
```

5. **Serve local content via `WebViewAssetLoader`** (`https://appassets.androidplatform.net/...`) instead of `file://` URLs, so same-origin policy applies normally.
6. **Harden iOS WKWebView.** Check navigation policy and the sender of every script message; consider App-Bound Domains (`WKAppBoundDomains` in Info.plist with `limitsNavigationsToAppBoundDomains = true`).

```swift
func webView(_ w: WKWebView, decidePolicyFor action: WKNavigationAction,
             decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    guard let url = action.request.url, url.scheme == "https",
          let host = url.host, allowedHosts.contains(host) else {
        decisionHandler(.cancel); return
    }
    decisionHandler(.allow)
}

func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
    guard m.frameInfo.isMainFrame,
          allowedHosts.contains(m.frameInfo.securityOrigin.host) else { return }
    handle(m.body)  // validate type and fields before use
}
```

7. **Minimize bridge capability.** Expose narrow, typed operations; never expose generic "exec", file path or token-returning methods; require server-side authorization for sensitive actions triggered from web content.
8. **Harden the web content itself:** strict Content-Security-Policy, output encoding, no `eval`, and leave `isInspectable` (iOS 16.4+) off in release builds.
9. **Add lint/SAST gates:** Android Lint checks such as `SetJavaScriptEnabled` and `JavascriptInterface`, plus Semgrep or MobSF rules for `proceed()` in SSL error handlers.

### Phase 3 — Roll out

- **Pilot:** fix WebViews reachable from deep links or notifications first; ship behind a remote flag that can relax the allowlist if a legitimate host was missed.
- **Broad:** apply the shared hardened WebView factory to all screens; migrate login flows to the system browser.
- **Enforce:** CI blocks new risky settings; security review required for new bridge methods.
- **Compatibility risks:** allowlists can break help-center links, payment 3-D Secure pages or embedded videos; removing file access breaks legacy `file://` bundles. **Rollback:** remote-config allowlist additions rather than disabling checks; keep the previous asset-loading path for one release.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| WebView inventory and risk rating | Mobile AppSec | S |
| Hardened WebView factory and allowlist | Mobile developers | M |
| Bridge refactor to origin-scoped messaging | Mobile developers | M |
| Login migration to system browser | Mobile + identity team | M |
| CSP for hybrid web content | Web developers | S |
| Lint/SAST rules and telemetry | AppSec / DevOps | S |

## 7. Verification and testing

- **Static:** MobSF or Semgrep report no `setAllowUniversalAccessFromFileURLs(true)`, no `proceed()` in SSL error handlers, and no `addJavascriptInterface` on WebViews that can load non-allowlisted origins.
- **Unit tests:** the navigation policy function rejects `http://`, unknown hosts, look-alike hosts (`app.example.com.evil.test`), `javascript:`, `file:` and `intent:` schemes.

```kotlin
@Test fun rejectsNonAllowlisted() {
    listOf("http://app.example.com", "https://app.example.com.attacker.test",
           "javascript:alert(1)", "file:///data/data/x").forEach {
        assertFalse(policy.isAllowed(Uri.parse(it)))
    }
    assertTrue(policy.isAllowed(Uri.parse("https://app.example.com/home")))
}
```

- **Dynamic (authorized, in scope):** following OWASP MASTG WebView test cases, confirm a deep link with a foreign URL opens externally or is dropped, an intercepting proxy with an untrusted certificate causes load failure, and bridge calls from a non-allowlisted test page are ignored.
- **Release build check:** confirm remote WebView debugging is not available on a release build.

## 8. Detection and monitoring

**Log sources:** app telemetry (blocked navigation events, bridge rejections), mobile backend API logs, crash reports, MobSF/CI reports.

**Key signals:**
- Spikes in blocked navigations to a specific external host, often from a malicious deep link campaign.
- Bridge calls rejected due to origin mismatch.
- Backend requests carrying app session tokens from unexpected user agents or IPs shortly after WebView use.

```kql
// Placeholder table: AppTelemetry_CL (custom app telemetry in Sentinel)
AppTelemetry_CL
| where EventName_s in ("webview_nav_blocked", "bridge_origin_rejected")
| summarize events = count(), users = dcount(UserId_s) by EventName_s, TargetHost_s, bin(TimeGenerated, 1h)
| where events > 50 or users > 10
| order by events desc
```

**Expected false positives:** legitimate partner pages not yet in the allowlist, marketing links, and QA builds pointing at staging hosts.

## 9. Incident response playbook

1. **Triage:** identify the WebView, the entry vector (deep link, push, XSS) and the host involved; confirm whether bridge calls or token access occurred.
2. **Contain:** tighten the remote allowlist, disable the affected screen or bridge via feature flag, and block the malicious host at the API/CDN level if it proxies your backend.
3. **Scope:** review backend logs for sessions used from new locations after the exposure window; check which users received the malicious link.
4. **Eradicate:** ship the hardened WebView configuration and bridge scoping; fix the underlying XSS or URL-taking deep link.
5. **Recover:** revoke and reissue affected session/refresh tokens; force app update via minimum-version gate if old builds remain exploitable.
6. **Lessons learned:** add the vector to unit tests and SAST rules; require security review for any WebView that receives external URLs.

## 10. Implementation checklist

- [ ] Inventory of all WebViews with URL source, origins and bridges
- [ ] Login and third-party content moved to Custom Tabs / ASWebAuthenticationSession
- [ ] HTTPS origin allowlist enforced on load and every navigation
- [ ] Bridges origin-scoped (`addWebMessageListener` / `frameInfo` checks), main frame only
- [ ] File, content and universal file access disabled; assets via `WebViewAssetLoader`
- [ ] SSL errors always cancelled; mixed content never allowed
- [ ] WebView debugging and `isInspectable` off in release builds
- [ ] CSP on hybrid web content
- [ ] Lint/SAST rules for risky WebView settings block CI
- [ ] Unit tests for the navigation policy
- [ ] Telemetry and alert on blocked navigations and bridge rejections
- [ ] Minimum-version gate available to retire vulnerable builds

## 11. References

- OWASP MASVS v2 — MASVS-PLATFORM-2 (WebViews)
- OWASP MASTG — Android and iOS WebView test cases
- OWASP Mobile Top 10 2024
- Android Developers — WebView security best practices; androidx.webkit `WebViewCompat` and `WebViewAssetLoader` documentation
- Apple Developer Documentation — WKWebView, WKScriptMessageHandler, App-Bound Domains
- IETF RFC 8252 — OAuth 2.0 for Native Apps
- MITRE CWE-749: Exposed Dangerous Method or Function
