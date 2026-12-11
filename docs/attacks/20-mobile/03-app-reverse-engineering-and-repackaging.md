# App reverse engineering and repackaging

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Runtime tampering and hooking](09-runtime-tampering-and-hooking.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Trojan](../11-malware-endpoint/02-trojan.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md)
> **Standards:** OWASP MASVS-RESILIENCE-1, MASVS-RESILIENCE-2, MASVS-RESILIENCE-3 / OWASP Mobile Top 10 2024 M7 Insufficient Binary Protections

## 1. Summary

Mobile app packages are distributed to every user, so anyone can decompile them, study the logic, extract embedded secrets, and repackage a modified copy (with ads, malware, removed licence checks or altered API calls) signed with a different key. Obfuscation and tamper checks raise the cost but never make the client trustworthy. The control that matters most is designing so that the client holds no secrets and enforces no security decisions the server does not re-check, then adding server-verified app attestation (Play Integrity, App Attest) to reject modified or counterfeit clients.

## 2. How the attack works

Android APK/AAB contents are compiled to Dalvik bytecode that decompiles back to readable Java-like code; iOS binaries are native but can be disassembled, and their resources, plists and embedded frameworks are directly readable once decrypted from the App Store wrapper. Cross-platform apps often ship JavaScript bundles or Dart snapshots that are even easier to read.

In depth:
- **Secret extraction.** API keys, client secrets, encryption keys, internal endpoints and feature flags embedded in code or resources are recovered by static analysis.
- **Logic discovery.** Reviewing the code reveals client-side checks (premium unlocks, license checks, geofencing, fraud rules), undocumented API endpoints and weak cryptography, guiding further attacks on the back end.
- **Repackaging.** The app is modified, re-signed with a different key and redistributed via third-party stores, phishing sites or messaging links. Repackaged banking or popular apps are a common malware delivery vehicle; others strip ads, cheat in games, or bypass payments.
- **Counterfeit clients and bots.** Understanding the protocol lets an adversary build scripts that impersonate the app for credential stuffing, scraping or fraud.
- **IP theft.** Proprietary algorithms or models shipped in the app are copied.

It matters because the client is fully in the adversary's hands: any check implemented only on the device can be removed. The root cause is trusting the client, plus embedding secrets that should live on a server. Obfuscation and anti-tamper are valuable as cost-raising layers (MASVS-RESILIENCE), not as primary controls.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Adversary obtains app package"] --> B["Decompile and analyze code and resources"]
    B --> C["Extract secrets and learn API and client checks"]
    C --> D["Modify and re-sign app"]
    D --> E["Distribute repackaged app or bot client"]
    E --> F["Fraud, malware or abuse against back end"]
    NS["No secrets in client, server-side enforcement"] -.blocks.-> C
    OB["R8 or commercial obfuscation"] -.blocks.-> B
    TC["Signature and integrity self-checks"] -.blocks.-> D
    AT["Play Integrity or App Attest verified server-side"] -.blocks.-> F
    BM["Brand monitoring and store takedowns"] -.blocks.-> E
    F --> DT["Detect: attestation failures and unknown signer"]
```

## 4. Threat model

- **Preconditions:** the adversary can download the app (always true for public apps); the app contains secrets or client-only checks, or the back end accepts requests from any client that speaks the protocol.
- **Assets at risk / impact:** embedded API keys and credentials, business logic and IP, revenue (premium bypass, ad fraud), users who install trojanized copies, brand reputation, back-end abuse via bots.
- **Affected environments:** Android APK/AAB, iOS IPA, React Native bundles, Flutter, Xamarin/.NET MAUI assemblies, Unity games, and any SDK embedded in them.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | No long-lived secrets in the client; secrets stay server-side | Prevent | P1 |
| Design | Every security and business rule re-enforced on the server | Prevent | P1 |
| Back end | Server-verified attestation (Play Integrity API, App Attest / DeviceCheck) | Prevent/Detect | P1 |
| Build | Code shrinking and obfuscation (R8, commercial obfuscators) | Prevent | P2 |
| App | Signing-certificate and installer-source self-checks | Detect | P3 |
| Supply chain | Protected signing keys (Play App Signing, HSM-held keys) | Prevent | P1 |
| Brand | Monitoring third-party stores and takedown process | Detect/Respond | P2 |
| Monitoring | Alert on attestation failures and unknown client fingerprints | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Decompile your own release builds (authorized, in scope) and review what is exposed: run a secret scanner over decompiled output and resources; list endpoints and client-side checks.
- Inventory every API key in the app and classify it: public-by-design and restricted (for example a maps key with package/bundle restrictions) versus secret (must move server-side).
- Map business rules enforced only on the client (pricing, entitlement, rate limits, KYC steps).
- Check how signing keys are stored and who can access them.
- Search third-party app stores and web for copies of your app with different signers.

### Phase 2 — Implement

1. **Move secrets to the server.** Replace embedded API secrets with a backend proxy or short-lived tokens issued after user authentication. Restrict any unavoidable client keys by package name plus signing-certificate fingerprint or iOS bundle ID.
2. **Re-enforce rules server-side.** Entitlements, prices, limits and workflow state are computed and checked on the back end; the client only renders.
3. **Enable shrinking and obfuscation** for release builds.

```kotlin
// app/build.gradle.kts
android {
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}
```

4. **Adopt attestation.** On Android, request a Play Integrity token for sensitive actions and verify it on your server (decrypt/verify via Google's API, then check `appIntegrity.appRecognitionVerdict == PLAY_RECOGNIZED`, the package name, certificate digest and request nonce). On iOS, use App Attest (`DCAppAttestService`) to generate a key, attest it, and sign assertions your server validates.

```python
# Server-side policy after verifying a Play Integrity token (decoded payload)
def integrity_ok(payload: dict, expected_nonce: str) -> bool:
    req = payload["requestDetails"]
    app = payload["appIntegrity"]
    dev = payload["deviceIntegrity"]
    return (
        req.get("requestPackageName") == "com.example.app"
        and req.get("nonce") == expected_nonce
        and app.get("appRecognitionVerdict") == "PLAY_RECOGNIZED"
        and "MEETS_DEVICE_INTEGRITY" in dev.get("deviceRecognitionVerdict", [])
    )
```

5. **Add lightweight self-checks** as signals, not gates: compare the runtime signing-certificate digest against the expected value and report mismatches to the server; on Android, check the installer package (`PackageManager.getInstallSourceInfo`) for unexpected sources.
6. **Protect signing keys.** Use Play App Signing (Google holds the app signing key; you hold an upload key) and keep iOS distribution certificates in a restricted CI secret store; enable key rotation procedures.
7. **Protect cross-platform bundles:** enable Hermes bytecode for React Native, use `--obfuscate --split-debug-info` for Flutter release builds, and avoid shipping source maps.
8. **Brand protection:** register with third-party store monitoring and set up a takedown workflow with legal.

### Phase 3 — Roll out

- **Pilot:** turn on attestation in observe-only mode and log verdicts for a few weeks to learn the legitimate failure rate (custom ROMs, old devices, emulators used by QA).
- **Broad:** enforce attestation for high-risk actions first (login, payments, account changes), with a step-up path (CAPTCHA-free alternatives such as additional verification) rather than a hard block.
- **Enforce:** release pipeline fails if minification is off or a secret scanner finds credentials in the build artifact.
- **Compatibility risks:** obfuscation breaks reflection, serialization and crash symbolication (keep mapping files securely); attestation quotas and outages; rooted-device users being blocked. **Rollback:** server-side policy flags let you relax enforcement per action without an app release.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remove embedded secrets, backend proxy | Mobile + backend developers | M |
| Server-side rule enforcement review | Backend / product security | M |
| Obfuscation and build config | Mobile developers | S |
| Attestation integration and policy | Mobile + backend + fraud team | M |
| Signing key protection | DevOps / release engineering | S |
| Store monitoring and takedowns | Brand protection / legal | S |

## 7. Verification and testing

- **Artifact secret scan in CI:** unpack the release APK/IPA and scan for credentials.

```bash
# Scan unpacked release artifact for secrets (gitleaks supports directory scans)
unzip -q -o app-release.apk -d build/apk-unpacked
gitleaks detect --no-git --source build/apk-unpacked --exit-code 1
```

- **Obfuscation check:** confirm class and method names in the release build are obfuscated except for explicit keep rules.
- **Attestation tests:** integration tests that submit a missing, replayed (stale nonce) or wrong-package token are rejected by the server; a genuine token is accepted.
- **Re-sign test (authorized, in scope):** re-sign a copy of your release build with a test key and confirm the server flags it via attestation and that the self-check reports the signer mismatch.
- **Server-side rule tests:** API tests that send manipulated prices or entitlements receive authorization errors.

## 8. Detection and monitoring

**Log sources:** attestation verification logs on the back end, API gateway logs, app telemetry (signer and installer checks), third-party store monitoring feeds.

**Key signals:**
- Rising rate of `UNRECOGNIZED_VERSION` or `UNEVALUATED` app verdicts, or failed App Attest assertions.
- Requests from clients with unknown app versions, user agents or missing attestation on protected endpoints.
- Self-check events reporting an unexpected signing certificate.

```kql
// Placeholder table: AttestationLogs
AttestationLogs
| where TimeGenerated > ago(1d)
| where AppVerdict != "PLAY_RECOGNIZED" or AssertionValid == false
| summarize failures = count(), users = dcount(UserId) by AppVersion, Platform, bin(TimeGenerated, 1h)
| where failures > 50
```

**Expected false positives:** sideloaded internal test builds, users on custom ROMs, Play Integrity service outages, newly released versions not yet recognized.

## 9. Incident response playbook

1. **Triage:** obtain a sample of the repackaged or counterfeit app; identify what was changed and which signer was used.
2. **Contain:** rotate any secret found in the client; tighten attestation enforcement on affected endpoints; block identified bot fingerprints.
3. **Scope:** use attestation and API logs to count affected users and fraudulent transactions.
4. **Eradicate:** file takedowns with hosting stores and sites; ship an update that removes exposed secrets or logic.
5. **Recover:** reverse fraudulent transactions; warn users to uninstall copies from unofficial sources and to reset credentials if a trojanized copy harvested them.
6. **Lessons learned:** move any remaining client-trusted logic to the server; add the pattern to the artifact scan.

## 10. Implementation checklist

- [ ] No long-lived secrets in the app; remaining keys restricted by package/bundle and signer
- [ ] Security and business rules enforced server-side
- [ ] R8/ProGuard minification and obfuscation on release builds
- [ ] Cross-platform bundles obfuscated; no source maps shipped
- [ ] Play Integrity verified server-side for sensitive actions
- [ ] App Attest assertions verified server-side on iOS
- [ ] Signing keys protected (Play App Signing, restricted CI secrets)
- [ ] Artifact secret scan in CI
- [ ] Signer self-check telemetry
- [ ] Attestation failure alerts
- [ ] Third-party store monitoring and takedown workflow

## 11. References

- OWASP MASVS v2 — MASVS-RESILIENCE
- OWASP MASTG — Android and iOS Anti-Reversing Defenses
- OWASP Mobile Top 10 2024 — M7 Insufficient Binary Protections
- Android Developers — Shrink, obfuscate, and optimize your app (R8); Play Integrity API
- Apple Developer documentation — Establishing your app's integrity (App Attest, DeviceCheck)
- Google Play Console Help — Play App Signing
- NIST SP 800-163 Rev. 1 — Vetting the Security of Mobile Applications
