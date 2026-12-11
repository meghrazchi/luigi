# Runtime tampering and hooking

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [App reverse engineering and repackaging](../20-mobile/03-app-reverse-engineering-and-repackaging.md), [Insecure biometric and local authentication](../20-mobile/08-insecure-biometric-and-local-authentication.md), [Insecure network communication and missing pinning](../20-mobile/02-insecure-network-communication-and-missing-pinning.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md)
> **Standards:** CWE-602 / CWE-693 / OWASP MASVS-RESILIENCE-1 to RESILIENCE-4 / OWASP Mobile Top 10 2024 M7 Insufficient Binary Protections

## 1. Summary

On a rooted, jailbroken or emulated device, anyone can attach instrumentation to a running app, hook its functions and change return values or memory: disabling certificate pinning, skipping license or jailbreak checks, unlocking premium features, forging game state, or automating fraud. Client-side protections can raise the cost but never make the device trustworthy. The control that matters most is keeping every security decision on the server and using platform attestation (Play Integrity, App Attest) as a server-verified signal; in-app resilience checks are a secondary, layered deterrent.

## 2. How the attack works

The app runs on hardware the attacker controls. With root or jailbreak, or a debuggable/repackaged build, instrumentation frameworks (Frida, Xposed/LSPosed, Cydia Substrate, and Magisk modules) can inject code into the app process.

In depth:
- **Function hooking.** Replacing the implementation of a method so a check such as `isPinningValid`, `isRooted`, `hasPremium` or a biometric callback always returns the attacker's chosen value.
- **Memory and state tampering.** Modifying in-memory variables (balance, score, flags) or the app's local storage between reads.
- **Bypassing client-side controls.** Pinning bypass to inspect and replay API traffic; disabling root/jailbreak detection; stripping in-app integrity checks.
- **Automation at scale.** Hooked or emulated apps drive APIs for bonus abuse, fake sign-ups, scraping, or ad and click fraud, presenting as genuine clients (CWE-602 when the server trusts them).
- **Hiding.** Root-hiding tools (e.g. Zygisk-based denylists) conceal the environment from naive detection, so purely local checks are an arms race.

Runtime tampering is often the enabling step for other mobile attacks rather than the goal itself. It matters most for apps where the client enforces business rules: games, fintech, loyalty, streaming DRM and apps with client-embedded secrets.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Rooted, jailbroken or emulated device"] --> B["Instrumentation attached to app process"]
    B --> C["Security checks hooked or memory altered"]
    C --> D["Tampered requests sent to API"]
    D --> E["Fraud, feature unlock or data access"]
    RA["In-app RASP: root, hook and debugger checks"] -.blocks.-> B
    OB["Obfuscation and integrity checks"] -.blocks.-> C
    AT["Play Integrity or App Attest verified server-side"] -.blocks.-> D
    SV["Server-side authorization and business rules"] -.blocks.-> E
    D --> D1["Detect: attestation failures and anomalous clients"]
    E --> D2["Detect: impossible values and velocity"]
```

## 4. Threat model

- **Preconditions:** attacker controls a device with root/jailbreak or runs the app in an emulator or as a repackaged debuggable build; the server trusts client-side decisions or client-reported values.
- **Assets at risk / impact:** revenue (premium unlock, promo abuse, in-app currency), fraud losses, integrity of competitive games, exposure of API internals and embedded secrets, bypass of other mobile controls (pinning, local auth), regulatory exposure for DRM or financial apps.
- **Affected environments:** Android and iOS native apps; cross-platform apps (React Native, Flutter, Unity, Xamarin) whose logic is especially easy to inspect; backends that trust client state.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Backend | All authorization, pricing and entitlement decisions server-side | Prevent | P1 |
| Backend | Verify Play Integrity / App Attest tokens server-side per sensitive request | Prevent/Detect | P1 |
| Backend | Server-side validation of client-reported values and rate limits | Prevent | P1 |
| App | Release builds non-debuggable; debug features stripped | Prevent | P1 |
| App | RASP checks: root/jailbreak, hooking frameworks, debugger, emulator | Detect | P2 |
| App | Code obfuscation (R8/ProGuard, commercial obfuscators) and integrity self-checks | Prevent | P2 |
| App | No secrets or authority embedded in the client | Prevent | P1 |
| Monitoring | Attestation verdict and anomaly dashboards | Detect | P2 |
| Response | Account and device-level enforcement actions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Threat-model which client-side checks currently enforce security or revenue (entitlements, price, score, limits, jailbreak checks, pinning).
- List API endpoints whose effect depends on client-supplied values.
- Confirm release builds have `android:debuggable` false and no `get-task-allow` entitlement on iOS distribution builds.
- Measure the share of traffic from rooted/emulated devices using existing telemetry, if any.
- Decide the business stance: block, degrade or only monitor tampered environments.

### Phase 2 — Implement

1. **Move trust to the server.** Recalculate prices, entitlements and game outcomes server-side; treat client values as hints; enforce rate limits and quotas per account and device.
2. **Android: request a Play Integrity token** bound to a server nonce for sensitive actions, and decode it on the server only.

```kotlin
val manager = IntegrityManagerFactory.createStandard(context)
manager.prepareIntegrityToken(
    PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(PROJECT_NUMBER).build()
).addOnSuccessListener { provider ->
    val requestHash = sha256Base64(serverNonce + requestBody)
    provider.request(StandardIntegrityTokenRequest.builder()
        .setRequestHash(requestHash).build())
        .addOnSuccessListener { resp -> api.sendWithIntegrity(resp.token()) }
}
```

3. **Server: enforce verdicts.** Decode via the Play Integrity API `decodeIntegrityToken` endpoint, check the request hash, package name, `appRecognitionVerdict == PLAY_RECOGNIZED`, and that `deviceRecognitionVerdict` contains `MEETS_DEVICE_INTEGRITY` (or `MEETS_STRONG_INTEGRITY` for highest-risk actions).

```python
def integrity_ok(verdict: dict, expected_hash: str) -> bool:
    req = verdict["requestDetails"]
    app = verdict["appIntegrity"]
    dev = verdict["deviceIntegrity"].get("deviceRecognitionVerdict", [])
    return (req["requestHash"] == expected_hash
            and req["requestPackageName"] == "com.example.app"
            and app["appRecognitionVerdict"] == "PLAY_RECOGNIZED"
            and "MEETS_DEVICE_INTEGRITY" in dev)
```

4. **iOS: use App Attest** (`DCAppAttestService`): generate a key, attest it once with a server challenge (`attestKey`), then send `generateAssertion` results with sensitive requests; validate attestation and assertion counters server-side per Apple's documentation. Fall back to DeviceCheck where App Attest is unsupported.
5. **Harden the build:** enable R8 full mode/obfuscation, strip logs and debug menus, keep `debuggable` false; consider a commercial RASP/obfuscator for high-value apps.
6. **Add layered in-app checks** reported to the server rather than only crashing locally: root/jailbreak indicators, known instrumentation artifacts, debugger attached, emulator characteristics, signature/installer source. Vary and spread checks so one hook does not disable all.
7. **Remove client authority:** no admin flags, feature toggles or API secrets that grant privileges if flipped (see API key leakage).
8. **Graduated response:** for failed attestation, require step-up, limit features, or block high-risk actions instead of blanket blocking all users.

### Phase 3 — Roll out

- **Pilot:** collect attestation verdicts in log-only mode for 2–4 weeks; measure failure rates by device model, OS and region.
- **Broad:** enforce on the highest-risk endpoints (payments, rewards, account changes) with clear user messaging.
- **Enforce:** extend to more endpoints; tune RASP reactions.
- **Compatibility risks:** custom ROMs, older devices without hardware attestation, devices without Google Play services (some regions), Play Integrity quota limits and outages. **Rollback:** server-side flags per endpoint to switch from enforce to monitor; fail-open policy defined in advance for attestation service outages on low-risk endpoints.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Move business rules server-side | Backend developers | L |
| Play Integrity / App Attest client integration | Mobile developers | M |
| Server verdict verification and policy | Backend / AppSec | M |
| Obfuscation and RASP | Mobile developers / AppSec | M |
| Dashboards and fraud rules | Fraud / SOC | S |

## 7. Verification and testing

- **Server unit tests:** verdict checker rejects wrong package, wrong request hash, missing `MEETS_DEVICE_INTEGRITY`, unrecognized app, and expired tokens.
- **Build checks:** CI asserts the release manifest is not debuggable and that iOS distribution builds lack `get-task-allow`.

```bash
# Android: confirm release APK is not debuggable
if aapt dump badging app-release.apk | grep -q "application-debuggable"; then exit 1; fi
# iOS: get-task-allow must be absent or false in distribution builds
codesign -d --entitlements :- Payload/App.app > ent.plist 2>/dev/null
[ "$(/usr/libexec/PlistBuddy -c 'Print :get-task-allow' ent.plist 2>/dev/null)" = "true" ] && exit 1
echo OK
```

- **Dynamic (authorized, in scope):** on a lab rooted/jailbroken test device, confirm per OWASP MASTG resilience tests that RASP signals reach the backend and that high-risk API calls are refused when attestation fails.
- **Business logic tests:** submitting manipulated prices, scores or entitlements via the API is rejected server-side regardless of client state.

## 8. Detection and monitoring

**Log sources:** backend attestation verification logs, API gateway logs, RASP telemetry, fraud engine, app store and payment provider reports.

**Key signals:**
- Rising rate of `UNRECOGNIZED_VERSION` or missing device integrity verdicts on sensitive endpoints.
- Same account or device ID with many attestation failures; reused integrity tokens.
- Client-reported values outside possible ranges; request patterns inconsistent with the app's UI flow.

```spl
index=api sourcetype=attestation endpoint IN ("/v1/payments*", "/v1/rewards*")
| eval failed=if(verdict_ok="false",1,0)
| stats sum(failed) AS failed count AS total dc(account_id) AS accounts BY app_version, device_model
| eval fail_rate=round(failed/total*100,1)
| where fail_rate > 5 AND total > 100
```

**Expected false positives:** custom ROM users, developers' test devices, unsupported regions without Play services, and transient attestation service errors.

## 9. Incident response playbook

1. **Triage:** identify what was bypassed (entitlement, pricing, pinning) and the affected endpoints and app versions.
2. **Contain:** switch affected endpoints to enforce attestation, tighten rate limits, and suspend clearly abusive accounts or devices.
3. **Scope:** quantify abuse via server records (illegitimate entitlements, payouts, scraped data).
4. **Eradicate:** move the abused decision server-side; rotate any secrets extracted from the client; ship hardened build and raise minimum version.
5. **Recover:** revoke illegitimate entitlements or balances; reconcile with payment providers; restore normal enforcement thresholds.
6. **Lessons learned:** add the abuse case to threat model and tests; review other client-side trust assumptions.

## 10. Implementation checklist

- [ ] Inventory of client-side security and revenue decisions
- [ ] Pricing, entitlement and authorization enforced server-side
- [ ] Play Integrity integrated with request hash binding; verdicts decoded server-side
- [ ] App Attest (or DeviceCheck fallback) integrated on iOS
- [ ] Graduated enforcement policy per endpoint with feature flags
- [ ] Release builds non-debuggable; debug code stripped
- [ ] Obfuscation enabled; RASP signals reported to backend
- [ ] No privileged secrets embedded in the app
- [ ] Unit tests for verdict validation and server-side business rules
- [ ] Dashboard and alerts on attestation failure rates
- [ ] Playbook for entitlement revocation and secret rotation

## 11. References

- OWASP MASVS v2 — MASVS-RESILIENCE-1 to MASVS-RESILIENCE-4
- OWASP MASTG — Android and iOS anti-reversing and resilience tests
- OWASP Mobile Top 10 2024 — M7 Insufficient Binary Protections
- Google Play Integrity API documentation (standard and classic requests, verdicts)
- Apple Developer Documentation — App Attest (`DCAppAttestService`) and DeviceCheck
- Android Developers — R8 code shrinking and obfuscation
- MITRE CWE-602: Client-Side Enforcement of Server-Side Security; CWE-693: Protection Mechanism Failure
