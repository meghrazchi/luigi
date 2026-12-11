# Insecure network communication and missing pinning

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md)
> **Standards:** CWE-319 / CWE-295 / OWASP MASVS-NETWORK-1, MASVS-NETWORK-2 / OWASP Mobile Top 10 2024 M5 Insecure Communication

## 1. Summary

Mobile apps routinely talk to back ends over hostile networks such as public Wi-Fi, so any cleartext traffic or broken certificate validation lets an on-path adversary read or alter API calls, steal tokens and inject content. Missing pinning additionally means a mis-issued certificate or a user-installed CA can intercept traffic. The control that matters most is TLS everywhere with the platform's default certificate validation left intact (no custom trust-all code), enforced by Android Network Security Configuration and iOS App Transport Security; pinning is a targeted extra for high-value apps.

## 2. How the attack works

An adversary positions themselves between the app and its server: a rogue or compromised Wi-Fi access point, a malicious proxy configured on the device, DNS manipulation, or a compromised network device. What they can then do depends on how the app protects its traffic.

In depth:
- **Cleartext HTTP.** Any request over plain HTTP (API calls, image or config fetches, analytics, update checks) can be read and modified. Modified config or script content can change app behaviour.
- **Disabled or weakened validation.** Developers sometimes add a `TrustManager` that accepts every certificate, a `HostnameVerifier` that always returns true, or an iOS `URLSession` delegate that accepts any server trust, often to work around a test certificate, and then ship it. Any certificate then works for interception.
- **Over-broad trust.** Trusting user-installed CAs in release builds or bundling extra CAs means a device-level proxy CA or an enterprise inspection CA can read traffic.
- **No pinning.** Without pinning, a certificate fraudulently or mistakenly issued by any public CA for the app's domain is accepted. Pinning restricts trust to specific keys, reducing this risk, but brings operational risk if keys rotate without an app update.
- **Downgrade and mixed content.** Old TLS versions, weak cipher suites, or an HTTPS page loading HTTP resources in a WebView all weaken the channel.
- **Non-HTTP channels.** WebSockets, MQTT, gRPC or custom sockets that skip TLS are often overlooked.

It matters because mobile tokens, PII and payment data cross these channels constantly, and mobile users join untrusted networks far more often than desktop users. Researchers have repeatedly found widely installed apps with trust-all certificate code. The root cause is usually debugging shortcuts left in release code and a lack of declarative network policy.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Adversary on path via rogue Wi-Fi or proxy"] --> B["App opens connection"]
    B --> C["Cleartext or weak TLS accepted"]
    C --> D["Traffic read or modified"]
    D --> E["Token theft or content injection"]
    NSC["Android NSC cleartextTrafficPermitted false"] -.blocks.-> C
    ATS["iOS ATS enabled with no global exceptions"] -.blocks.-> C
    V["Default platform cert and hostname validation"] -.blocks.-> C
    P["Public key pinning with backup pins"] -.blocks.-> D
    HSTS["Server HSTS and TLS 1.2 plus"] -.blocks.-> C
    TB["Short-lived and bound tokens"] -.blocks.-> E
    C --> DT1["Detect: pin validation failure reports"]
    E --> DT2["Detect: token use from unexpected network"]
```

## 4. Threat model

- **Preconditions:** the adversary can see or route the device's traffic; the app sends any traffic in cleartext, accepts invalid certificates, trusts user-added CAs, or the adversary holds a certificate that chains to a trusted CA.
- **Assets at risk / impact:** credentials and session tokens, PII, payment and health data in API calls; integrity of downloaded configuration, feature flags or content; user trust and regulatory standing.
- **Affected environments:** Android (OkHttp, `HttpURLConnection`, Volley, Retrofit), iOS (`URLSession`, Alamofire), cross-platform stacks (React Native, Flutter `dart:io`, Xamarin/.NET MAUI), embedded third-party SDKs that make their own connections.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Android | Network Security Configuration: no cleartext, no user CAs in release | Prevent | P1 |
| iOS | App Transport Security enabled, no `NSAllowsArbitraryLoads` | Prevent | P1 |
| Code | Ban custom trust-all `TrustManager` / `HostnameVerifier` / trust delegates | Prevent | P1 |
| Server | TLS 1.2+ only, strong ciphers, HSTS, valid public certs | Prevent | P1 |
| Code | Public key (SPKI) pinning with at least one backup pin for high-value apps | Prevent | P2 |
| Identity | Short-lived, sender-constrained tokens where supported | Prevent | P2 |
| SDLC | SAST/MAST rules for insecure TLS code and manifest flags | Detect | P1 |
| Monitoring | Pin-failure telemetry and Certificate Transparency monitoring | Detect | P2 |
| Response | Pin rotation runbook and forced-upgrade mechanism | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for `http://` URLs, `X509TrustManager` implementations, `HostnameVerifier`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `setHostnameVerifier`, `onReceivedSslError` with `handler.proceed()`, and on iOS `didReceive challenge` delegates, `NSAllowsArbitraryLoads`, `NSExceptionDomains`.
- Review `network_security_config.xml`, `android:usesCleartextTraffic`, and `Info.plist` `NSAppTransportSecurity` keys.
- Capture the app's traffic in an authorized test lab to inventory every host contacted, including third-party SDKs, and confirm each uses TLS.
- Scan server endpoints for protocol versions, ciphers and HSTS.
- Decide which apps need pinning (banking, health, enterprise admin) and who owns key rotation.

### Phase 2 — Implement

1. **Android: declare a strict Network Security Configuration** and reference it with `android:networkSecurityConfig` in the manifest. Since Android 9 cleartext is blocked by default for apps targeting API 28+, and since Android 7 user-added CAs are not trusted by default; make this explicit.

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system"/>
        </trust-anchors>
    </base-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2027-06-30">
            <pin digest="SHA-256">BASE64_PRIMARY_SPKI_HASH_PLACEHOLDER=</pin>
            <pin digest="SHA-256">BASE64_BACKUP_SPKI_HASH_PLACEHOLDER=</pin>
        </pin-set>
    </domain-config>
    <debug-overrides>
        <trust-anchors><certificates src="user"/></trust-anchors>
    </debug-overrides>
</network-security-config>
```

2. **iOS: keep ATS on** and remove `NSAllowsArbitraryLoads`. Where a legacy host truly needs an exception, scope it to that domain with an expiry plan. From iOS 14, pinning can be declared with the `NSPinnedDomains` key in `Info.plist`.

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSPinnedDomains</key>
    <dict>
        <key>api.example.com</key>
        <dict>
            <key>NSIncludesSubdomains</key><true/>
            <key>NSPinnedLeafIdentities</key>
            <array>
                <dict><key>SPKI-SHA256-BASE64</key><string>PRIMARY_PLACEHOLDER=</string></dict>
                <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_PLACEHOLDER=</string></dict>
            </array>
        </dict>
    </dict>
</dict>
```

3. **OkHttp pinning (alternative to NSC)** using `CertificatePinner`, always with a backup pin from a key not currently in use.

```kotlin
val pinner = CertificatePinner.Builder()
    .add("api.example.com", "sha256/PRIMARY_PLACEHOLDER=")
    .add("api.example.com", "sha256/BACKUP_PLACEHOLDER=")
    .build()
val client = OkHttpClient.Builder()
    .certificatePinner(pinner)
    .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
    .build()
```

4. **Remove trust-all code.** Never override `checkServerTrusted` to do nothing, never return `true` from a `HostnameVerifier`, never call `handler.proceed()` in `WebViewClient.onReceivedSslError`, and never complete an iOS challenge with `.useCredential` without evaluating trust (`SecTrustEvaluateWithError`).
5. **Harden the server side:** TLS 1.2 minimum (prefer 1.3), disable legacy ciphers, send `Strict-Transport-Security`, and use certificates from CAs you list in CAA records.
6. **Cover non-HTTP channels:** `wss://` for WebSockets, TLS for MQTT/gRPC, and the same pinning policy.
7. **Constrain tokens:** short access-token lifetimes; where supported, sender-constrained tokens (OAuth DPoP or mTLS-bound tokens) so intercepted tokens are harder to replay.
8. **Vet third-party SDKs** for their own transport settings; block SDK versions that send cleartext.

### Phase 3 — Roll out

- **Pilot:** ship the NSC/ATS hardening without pins first and watch crash and error telemetry for blocked hosts.
- **Broad:** add pinning to high-value apps with a long pin-set expiration aligned to the certificate rotation calendar and at least one offline backup key.
- **Enforce:** CI fails on cleartext flags, ATS global exceptions and trust-all code patterns.
- **Compatibility risks:** pinning breaks the app if keys rotate unexpectedly and in enterprise networks that perform TLS inspection; cleartext blocking breaks legacy hosts and some SDKs. **Rollback:** a remote-config kill switch cannot safely disable pinning (an attacker could flip it), so instead rely on backup pins, NSC `expiration`, and a forced-upgrade path.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| NSC and ATS hardening | Mobile developers | S |
| Remove insecure TLS code | Mobile developers | S |
| Pinning design and key rotation runbook | AppSec / platform PKI | M |
| Server TLS and HSTS hardening | Platform / SRE | S |
| SDK transport review | Mobile lead / AppSec | M |
| Pin-failure telemetry and CT monitoring | SOC / detection engineering | S |

## 7. Verification and testing

- **Static checks:** CI search for insecure patterns.

```bash
# Fail the build on common insecure-TLS patterns in app sources
if grep -RInE 'usesCleartextTraffic="true"|NSAllowsArbitraryLoads|ALLOW_ALL_HOSTNAME_VERIFIER|handler\.proceed\(\)' app/ ios/; then
  echo "Insecure transport configuration found"; exit 1
fi
```

- **Authorized interception test:** in a lab, route a test device through an intercepting proxy with its CA installed as a user CA; a release build must refuse to connect (no user-CA trust), and pinned hosts must refuse even when the proxy CA is trusted at system level on a test image.
- **Cleartext test:** point a test build at an `http://` endpoint and confirm the request is blocked by the platform.
- **Server scan:** confirm TLS 1.0/1.1 are disabled and HSTS is present with an approved TLS scanner.
- **Unit test:** instantiate the HTTP client used in release and assert it has a pinner configured and no custom trust manager.

## 8. Detection and monitoring

**Log sources:** client-side pin-failure telemetry (send a non-sensitive event when a pinned connection fails), API gateway logs, Certificate Transparency monitoring for your domains, identity provider token logs.

**Key signals:**
- Spikes in pin validation or TLS handshake failures from a network, region or ASN, suggesting interception attempts.
- New certificates for your domains in CT logs issued by unexpected CAs.
- The same token used from two very different networks in a short window.

```spl
index=mobile_telemetry event_name="tls_pin_failure"
| stats count dc(device_id) AS devices values(app_version) AS versions BY host, network_asn
| where devices > 5
| sort - devices
```

**Expected false positives:** corporate networks doing TLS inspection, captive portals, testers using proxies, and legitimate certificate rotation that outran the pin set.

## 9. Incident response playbook

1. **Triage:** determine whether the event is a code flaw (cleartext or trust-all shipped), a rogue certificate, or a localized interception (pin failures from one network).
2. **Contain:** for a rogue certificate, request revocation from the CA and rotate server keys; for a code flaw, block affected app versions via minimum-version enforcement and invalidate sessions.
3. **Scope:** identify which endpoints and data crossed the weak channel and for how long; check token use from unexpected networks.
4. **Eradicate:** ship the fixed transport configuration; remove insecure code paths and add regression checks.
5. **Recover:** rotate credentials and tokens that may have been intercepted; update pins with the new key and backup.
6. **Lessons learned:** add the pattern to CI rules; review pin-rotation calendar and SDK vetting.

## 10. Implementation checklist

- [ ] All app and SDK traffic uses TLS (HTTPS, WSS, TLS for other protocols)
- [ ] Android NSC with `cleartextTrafficPermitted="false"` and system-only trust anchors in release
- [ ] iOS ATS enabled with no `NSAllowsArbitraryLoads`
- [ ] No trust-all `TrustManager`, `HostnameVerifier`, or `onReceivedSslError` proceed
- [ ] Server enforces TLS 1.2+ and HSTS; CAA records set
- [ ] Pinning with a backup pin for high-value apps, with expiration aligned to rotation
- [ ] Pin rotation runbook and forced-upgrade path documented
- [ ] CI blocks insecure transport patterns
- [ ] Authorized interception test in release QA
- [ ] Pin-failure telemetry and CT monitoring alerts
- [ ] Short-lived or sender-constrained tokens

## 11. References

- OWASP MASVS v2 — MASVS-NETWORK
- OWASP MASTG — Android Network Communication and iOS Network Communication
- OWASP Mobile Top 10 2024 — M5 Insecure Communication
- OWASP Certificate and Public Key Pinning guidance; OWASP Transport Layer Security Cheat Sheet
- Android Developers — Network security configuration
- Apple Developer documentation — App Transport Security and NSPinnedDomains
- MITRE CWE-319: Cleartext Transmission of Sensitive Information; CWE-295: Improper Certificate Validation
- NIST SP 800-52 Rev. 2 — Guidelines for TLS Implementations
