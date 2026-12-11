# Insecure deep links and intents

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Exported Android components](05-exported-android-components.md), [WebView vulnerabilities](06-webview-vulnerabilities.md), [Open redirect](../08-web-application/17-open-redirect.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Smishing](../12-social-engineering/05-smishing.md)
> **Standards:** CWE-939 / CWE-927 / OWASP MASVS-PLATFORM-1, MASVS-CODE-4

## 1. Summary

Deep links (custom URL schemes, Android App Links, iOS Universal Links) and Android intents are entry points that let other apps and web pages open screens and pass data into an app. When the app trusts those inputs, a malicious link or app can trigger sensitive actions, load attacker URLs into WebViews, hijack OAuth redirects, or receive data sent via implicit intents. The control that matters most is treating every deep link and incoming intent as untrusted input: verify link ownership (App Links / Universal Links instead of custom schemes), validate parameters against allowlists, and require user confirmation and authentication for any state-changing action.

## 2. How the attack works

A deep link maps a URL to an in-app destination. Custom schemes (`myapp://`) can be registered by any app, so they offer no proof of who handles them. Verified links (Android App Links with `autoVerify`, iOS Universal Links with the `applinks` entitlement) bind an `https` domain to the app through a file hosted on that domain.

In depth:
- **Scheme hijacking.** A malicious app registers the same custom scheme. On Android the user may be shown a chooser or the wrong app may handle it; on iOS the behaviour for duplicate schemes is undefined. Any secret delivered via that link, such as an OAuth authorization code, can be captured.
- **Unvalidated parameters.** A link like a "open URL" or "navigate to page" handler passes a parameter straight into a WebView, file path, or internal router. This enables open redirects inside the app, loading attacker content into a privileged WebView, or reaching internal screens that were never meant to be externally reachable.
- **Action without confirmation.** Links that perform actions (transfer, follow, change settings, add payee) on open turn a single tapped link in an SMS or web page into a forced action, similar to CSRF.
- **Intent redirection.** An Android component receives an `Intent` extra containing another `Intent` and launches it, letting a caller reach the app's private, non-exported components with the app's own permissions.
- **Implicit intent leakage.** Sending sensitive data with an implicit intent (or broadcast) lets any app with a matching filter receive it. Mutable `PendingIntent`s handed to other apps can be modified and fired with the app's identity.

It matters because links arrive via SMS, email, QR codes and web pages that users tap without thinking, and because inter-app messaging crosses a trust boundary that developers often forget. The root cause is treating the router or `onCreate` intent handling as internal code rather than an external API.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malicious link or app sends deep link or intent"] --> B["OS routes it to a handler"]
    B --> C["App parses parameters"]
    C --> D["Sensitive screen, WebView or action reached"]
    D --> E["Forced action, data leak or code capture"]
    VL["Verified App Links and Universal Links"] -.blocks.-> B
    PK["OAuth PKCE and claimed https redirects"] -.blocks.-> E
    AL["Parameter allowlist and router policy"] -.blocks.-> C
    CF["User confirmation and re-auth for actions"] -.blocks.-> D
    EX["Explicit intents and immutable PendingIntents"] -.blocks.-> A
    IR["No forwarding of embedded intents"] -.blocks.-> D
    C --> DT["Detect: rejected deep link parameters telemetry"]
```

## 4. Threat model

- **Preconditions:** the app exposes a deep link or intent handler; the adversary can get the user to tap a link (SMS, web, QR) or has a malicious app installed; the handler trusts its inputs or performs actions without confirmation.
- **Assets at risk / impact:** account actions performed without consent, OAuth codes and magic-link tokens captured, internal components reached, sensitive data leaked to other apps, phishing content shown inside a trusted app.
- **Affected environments:** Android (activities with `intent-filter`, `PendingIntent`, broadcasts), iOS (`application(_:open:options:)`, `NSUserActivity` for Universal Links, SceneDelegate URL handling), React Native `Linking`, Flutter deep linking, and navigation libraries that map URLs to screens.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Platform | Use verified App Links / Universal Links instead of custom schemes | Prevent | P1 |
| Auth | OAuth with PKCE, claimed `https` redirect URIs, system browser | Prevent | P1 |
| Code | Central deep-link router with allowlisted routes and validated params | Prevent | P1 |
| Code | No state change on link open; user confirmation and re-auth | Prevent | P1 |
| Android | Explicit intents for internal and sensitive data; `FLAG_IMMUTABLE` PendingIntents | Prevent | P1 |
| Android | Never launch intents taken from extras without validation | Prevent | P1 |
| Code | WebView loads from deep links restricted to allowlisted origins | Prevent | P1 |
| SDLC | Lint and SAST rules for intent redirection and mutable PendingIntent | Detect | P2 |
| Monitoring | Telemetry on rejected link parameters and unusual link-triggered actions | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List every `intent-filter` with `VIEW`/`BROWSABLE` in `AndroidManifest.xml`, every `CFBundleURLSchemes` entry in `Info.plist`, and every associated domain in the entitlements.
- Enumerate routes the deep-link router can reach and the parameters each accepts; flag any that open WebViews, files or perform actions.
- Check the hosted `/.well-known/assetlinks.json` and `/.well-known/apple-app-site-association` files and verification status (`adb shell pm get-app-links <package>` on Android 12+).
- Search for `getParcelableExtra` of type `Intent` followed by `startActivity`, implicit intents carrying sensitive extras, and `PendingIntent.get*` without `FLAG_IMMUTABLE`.
- Review OAuth and magic-link flows for custom-scheme redirects.

### Phase 2 — Implement

1. **Prefer verified links.** Declare App Links with `android:autoVerify="true"` and host `assetlinks.json` listing your package and signing-certificate SHA-256; on iOS add `applinks:` associated domains and host the AASA file.

```xml
<activity android:name=".LinkActivity" android:exported="true">
    <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.com"
              android:pathPrefix="/open"/>
    </intent-filter>
</activity>
```

2. **Route through an allowlist.** One router maps known paths to screens; unknown paths go to a safe default; parameters are type-checked and length-limited.

```kotlin
private val allowedRoutes = setOf("/open/order", "/open/profile", "/open/help")

fun handleDeepLink(uri: Uri): Destination {
    if (uri.scheme != "https" || uri.host != "app.example.com") return Destination.Home
    if (uri.path !in allowedRoutes) return Destination.Home
    val id = uri.getQueryParameter("id")?.takeIf { it.matches(Regex("^[0-9]{1,12}$")) }
        ?: return Destination.Home
    return when (uri.path) {
        "/open/order" -> Destination.Order(id)   // screen re-checks auth and ownership
        else -> Destination.Home
    }
}
```

3. **No action on open.** A link may pre-fill or navigate, but any state change (payment, settings, adding a device) requires an explicit user tap, authenticated session, and step-up auth for high-risk actions.
4. **Lock WebView targets.** If a link carries a URL, load it only if its origin is on an allowlist; otherwise open the system browser.
5. **Secure OAuth redirects.** Use the system browser (Custom Tabs, `ASWebAuthenticationSession`) with PKCE (`code_challenge_method=S256`), and register claimed `https` redirect URIs rather than custom schemes where the IdP supports them.
6. **Use explicit intents** for internal navigation and whenever extras carry sensitive data; set the package with `setPackage()` when targeting a known app.
7. **Prevent intent redirection.** Do not launch an `Intent` taken from an extra. If forwarding is required, rebuild a new explicit intent to an allowlisted internal component and strip grant flags.

```kotlin
val forwarded = intent.getParcelableExtra("next", Intent::class.java)
val target = forwarded?.component
if (target != null && target.packageName == packageName &&
    target.className in setOf(OrderActivity::class.java.name)) {
    startActivity(Intent(this, OrderActivity::class.java))   // fresh, explicit, no flags copied
}
```

8. **Immutable PendingIntents.** Create PendingIntents with `PendingIntent.FLAG_IMMUTABLE` (mandatory to specify mutability when targeting Android 12+) and with explicit target components.
9. **iOS URL handling:** in `scene(_:openURLContexts:)` and `application(_:continue:restorationHandler:)` validate host and path; check `sourceApplication` only as a signal, never as authentication.

### Phase 3 — Roll out

- **Pilot:** introduce the router behind existing links, logging rejected inputs without blocking for one release.
- **Broad:** migrate marketing and email links to verified `https` links; keep custom schemes only as a fallback for non-sensitive navigation.
- **Enforce:** turn on rejection; add lint checks that fail on mutable PendingIntents and intent-redirection patterns.
- **Compatibility risks:** App Link verification fails if `assetlinks.json` lacks the Play App Signing certificate fingerprint; old links in the wild stop working when routes are removed; confirmation prompts change UX. **Rollback:** keep legacy routes mapped to the new safe destinations rather than reopening raw handling.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Deep link inventory and router | Mobile developers | M |
| Verified link setup and hosting files | Mobile + web platform | S |
| OAuth PKCE and redirect migration | Identity team / mobile | M |
| Intent and PendingIntent hardening | Android developers | S |
| Confirmation and step-up for link actions | Product + mobile | M |
| Lint/SAST rules | AppSec | S |

## 7. Verification and testing

- **Link verification status:** on Android 12+ test devices, `adb shell pm get-app-links com.example.app` shows the domain as verified; on iOS, confirm Universal Links open the app from Notes or Messages on a test device.
- **Router unit tests:** feed unknown hosts, unknown paths, overlong or non-numeric IDs and embedded URLs; assert the router returns the safe default.

```kotlin
@Test fun rejectsUnknownHost() {
    val dest = handleDeepLink(Uri.parse("https://evil.example.net/open/order?id=1"))
    assertEquals(Destination.Home, dest)
}
@Test fun rejectsNonNumericId() {
    val dest = handleDeepLink(Uri.parse("https://app.example.com/open/order?id=abc"))
    assertEquals(Destination.Home, dest)
}
```

- **Action tests:** UI tests confirm that link-initiated flows stop at a confirmation screen and require authentication.
- **Static analysis:** Android Lint and a MAST scanner report no mutable PendingIntents, no unvalidated intent forwarding, and no exported deep-link activities lacking validation.
- **Authorized dynamic test:** on a test device, send crafted (benign) intents and links with `adb shell am start` against debug builds to confirm validation behaviour.

## 8. Detection and monitoring

**Log sources:** app telemetry from the deep-link router (rejected link reasons, never full URLs with tokens), back-end logs of link-initiated actions, IdP logs for OAuth code redemption.

**Key signals:**
- Spikes in rejected deep links with the same unusual path or parameter.
- Account actions whose session originated from a deep link and completed unusually fast.
- OAuth authorization codes redeemed with failed PKCE verification.

```spl
index=mobile_telemetry event_name="deeplink_rejected"
| stats count dc(device_id) AS devices BY reason, path
| where devices > 20
| sort - devices
```

**Expected false positives:** stale marketing links, typos in shared URLs, link-preview crawlers, QA automation.

## 9. Incident response playbook

1. **Triage:** identify the link pattern or intent used, the affected route or component and app versions.
2. **Contain:** disable the affected route server-side (remote config routes to safe default) or block the link domain path; revoke OAuth codes/tokens that may have been captured.
3. **Scope:** review back-end logs for actions triggered via the vulnerable route; identify affected users.
4. **Eradicate:** ship router and intent fixes; add regression tests; force minimum version if exploitation is active.
5. **Recover:** reverse unauthorized actions; reset sessions; notify affected users.
6. **Lessons learned:** add the route to the threat model; require security review for new deep-link routes.

## 10. Implementation checklist

- [ ] Inventory of all URL schemes, App Links, Universal Links and intent filters
- [ ] Verified App Links / Universal Links for sensitive flows; hosting files correct
- [ ] Central router with allowlisted routes and validated parameters
- [ ] No state-changing action on link open; confirmation and step-up auth
- [ ] WebView loads from links restricted to allowlisted origins
- [ ] OAuth uses PKCE with system browser and claimed `https` redirects
- [ ] Explicit intents for sensitive data; no implicit broadcasts with secrets
- [ ] No launching of intents from extras without rebuild and allowlist
- [ ] All PendingIntents `FLAG_IMMUTABLE` with explicit components
- [ ] Router unit tests and lint rules in CI
- [ ] Telemetry on rejected links

## 11. References

- OWASP MASVS v2 — MASVS-PLATFORM-1 and MASVS-CODE-4
- OWASP MASTG — Testing Deep Links; Android Platform APIs; iOS Platform APIs
- Android Developers — Verify Android App Links; Intent redirection guidance; PendingIntent mutability
- Apple Developer documentation — Supporting universal links in your app; Defining a custom URL scheme
- IETF RFC 8252 — OAuth 2.0 for Native Apps; RFC 7636 — PKCE
- MITRE CWE-939: Improper Authorization in Handler for Custom URL Scheme; CWE-927: Use of Implicit Intent for Sensitive Communication
