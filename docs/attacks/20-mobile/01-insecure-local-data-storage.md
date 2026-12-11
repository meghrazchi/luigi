# Insecure local data storage

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Lost or stolen devices](../27-physical-security/05-lost-or-stolen-devices.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Runtime tampering and hooking](09-runtime-tampering-and-hooking.md), [App reverse engineering and repackaging](03-app-reverse-engineering-and-repackaging.md)
> **Standards:** CWE-312 / CWE-922 / OWASP MASVS-STORAGE-1, MASVS-STORAGE-2, MASVS-CRYPTO-2 / OWASP Mobile Top 10 2024 M9 Insecure Data Storage

## 1. Summary

Insecure local data storage happens when a mobile app writes tokens, credentials, personal data or keys to places on the device that other apps, backups, logs or anyone holding the device can read. It turns a lost phone, a malicious app, a forensic extraction or a cloud backup into a data breach. The control that matters most is storing as little as possible on the device and keeping what must stay there in hardware-backed storage: the iOS Keychain with a strict accessibility class, and Android Keystore-protected encryption.

## 2. How the attack works

Mobile apps often treat the device as a trusted place to cache data. In reality, data at rest on a phone can be reached through several paths: physical access to an unlocked or rooted/jailbroken device, malware with elevated privileges, unencrypted device or cloud backups, shared storage that any app can read, and system-wide channels such as logs, the clipboard and keyboard caches.

In depth:
- **Plaintext preferences and databases.** Session tokens, refresh tokens, passwords or PII saved in Android `SharedPreferences`, iOS `UserDefaults`, plist files, or unencrypted SQLite/Realm databases sit in the app sandbox as plain files. The sandbox protects them from other apps on a healthy device, but not from root, a jailbreak, backup extraction or forensic tools.
- **Shared and external storage.** Files written to Android external storage (or to shared media collections) are readable by other apps with storage access. Documents exported to shared iOS containers or the Files app leave the sandbox.
- **Backups.** Android `allowBackup` and iOS iCloud/iTunes backups copy app data off the device. An unencrypted local backup or a compromised cloud account exposes everything the app stored.
- **Unintended leakage channels.** Debug logs (`Log.d`, `NSLog`, `print`) shipped to production, crash reports, web view caches, HTTP response caches, screenshots taken when the app goes to the background (the iOS app switcher snapshot and Android recents thumbnail), keyboard autocorrect dictionaries and the clipboard.
- **Weak or misplaced encryption.** Data "encrypted" with a key hardcoded in the binary, derived from a device identifier, or stored next to the ciphertext is effectively plaintext once the app is reverse engineered.

It matters because mobile devices are lost or stolen often, many users never update or protect them well, and the same token in storage frequently grants full account access to back-end APIs. Real-world assessments routinely find long-lived OAuth refresh tokens and PII in plaintext preference files. The root cause is usually treating the sandbox as an encryption boundary and not classifying what is sensitive.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["App writes sensitive data to device"] --> B["Data lands in prefs, DB, files, logs or cache"]
    B --> C["Adversary gains access path"]
    C --> C1["Lost or stolen device"]
    C --> C2["Backup extraction"]
    C --> C3["Malware or rooted device"]
    C1 --> D["Data read from storage"]
    C2 --> D
    C3 --> D
    D --> E["Token replay or PII exposure"]
    M["Data minimization and server-side state"] -.blocks.-> A
    K["Keychain and Keystore backed encryption"] -.blocks.-> B
    L["Log scrubbing and no-cache flags"] -.blocks.-> B
    BK["Backup exclusion rules"] -.blocks.-> C2
    PC["Device passcode and MDM compliance"] -.blocks.-> C1
    T["Short-lived tokens and revocation"] -.blocks.-> E
    E --> DT["Detect: anomalous token reuse from new device"]
```

## 4. Threat model

- **Preconditions:** the app persists sensitive data outside protected storage or with a weak key; the adversary obtains the device, a backup, or code execution with access to the app's files (root, jailbreak, malicious app abusing shared storage).
- **Assets at risk / impact:** session and refresh tokens (account takeover), credentials, PII and health or financial records (privacy breach and regulatory exposure), cryptographic keys, and business data cached for offline use.
- **Affected environments:** native Android (Kotlin/Java) and iOS (Swift/Objective-C) apps; cross-platform frameworks (React Native `AsyncStorage`, Flutter `shared_preferences`, Cordova/Capacitor local storage) which often default to plaintext storage; enterprise apps holding offline data.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Data classification and minimization; keep secrets server-side | Prevent | P1 |
| iOS | Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` or stricter | Prevent | P1 |
| iOS | File Data Protection class `NSFileProtectionComplete` for sensitive files | Prevent | P1 |
| Android | Android Keystore-backed encryption (Jetpack Security / Tink) | Prevent | P1 |
| Android | Disable or scope backups (`allowBackup`, `dataExtractionRules`) | Prevent | P1 |
| Code | No sensitive data in logs, crash reports, clipboard, or caches | Prevent | P1 |
| UI | Hide sensitive screens in app switcher; `FLAG_SECURE` | Prevent | P2 |
| Identity | Short-lived access tokens, rotating refresh tokens, server revocation | Prevent/Respond | P1 |
| SDLC | MAST scanning and MASTG storage test cases in CI | Detect | P2 |
| Monitoring | Token reuse from new device or geography alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a data inventory per app: every value written to prefs, databases, files, caches and logs. Classify each as public, internal or sensitive.
- Grep source for storage APIs: `SharedPreferences`, `getExternalStorage`, `openFileOutput`, `SQLiteDatabase`, `UserDefaults`, `NSKeyedArchiver`, `write(to:`, `AsyncStorage`, `localStorage`, and logging calls (`Log.`, `NSLog`, `print(`, `console.log`).
- Inspect the app sandbox of a debug build on a test device or emulator and list files with sensitive content (authorized test devices only).
- Review `AndroidManifest.xml` for `android:allowBackup`, `android:fullBackupContent`, `android:dataExtractionRules`; review iOS files for missing protection classes and backup exclusion.
- Check token lifetimes and whether the backend can revoke a single device's session.

### Phase 2 — Implement

1. **Minimize.** Do not persist passwords. Keep only tokens needed for session continuity; fetch sensitive records on demand rather than caching them.
2. **iOS: store secrets in the Keychain** with a device-bound accessibility class so they are not migrated to other devices via backups.

```swift
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "com.example.app.auth",
    kSecAttrAccount as String: "refresh_token",
    kSecValueData as String: tokenData,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
]
SecItemDelete(query as CFDictionary)          // replace any existing item
let status = SecItemAdd(query as CFDictionary, nil)
guard status == errSecSuccess else { throw KeychainError.write(status) }
```

3. **iOS: apply file protection** to sensitive files and exclude caches from backup.

```swift
try data.write(to: fileURL, options: [.completeFileProtection])
var values = URLResourceValues()
values.isExcludedFromBackup = true
var url = fileURL
try url.setResourceValues(values)
```

4. **Android: encrypt with a Keystore-held key.** Generate a non-exportable AES key in `AndroidKeyStore` and use it for AES-GCM, or use a vetted wrapper (Google Tink with an Android Keystore master key). Note that Jetpack `security-crypto` (`EncryptedSharedPreferences`) has been deprecated by Google; prefer Tink or DataStore with your own Keystore-backed encryption for new code.

```kotlin
val spec = KeyGenParameterSpec.Builder(
    "app_data_key",
    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setKeySize(256)
    .build()
val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
kg.init(spec)
val key = kg.generateKey()   // key material never leaves secure hardware where available
```

5. **Android: control backups.** For Android 12+ use `dataExtractionRules`; for older versions use `fullBackupContent`; or set `android:allowBackup="false"` if the app needs no backup.

```xml
<!-- res/xml/data_extraction_rules.xml -->
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="sharedpref" path="auth_prefs.xml"/>
        <exclude domain="database" path="cache.db"/>
    </cloud-backup>
    <device-transfer>
        <exclude domain="sharedpref" path="auth_prefs.xml"/>
    </device-transfer>
</data-extraction-rules>
```

6. **Never write sensitive data to external or shared storage**; use app-specific internal storage (`Context.getFilesDir()`) and scoped storage.
7. **Strip logging in release builds** (R8/ProGuard `-assumenosideeffects` for `android.util.Log`, or a logging wrapper compiled out in release; `os_log` with `privacy: .private` on iOS) and scrub crash-report payloads.
8. **Block UI leakage:** set `WindowManager.LayoutParams.FLAG_SECURE` on sensitive Android activities; on iOS, overlay a privacy view in `sceneWillResignActive`. Mark password and OTP fields as secure text entry and disable autocorrect on sensitive inputs.
9. **Disable HTTP response caching for sensitive endpoints** (`Cache-Control: no-store` from the server; `URLCache` / OkHttp cache scoped to non-sensitive content).
10. **Shorten token lifetime** and rotate refresh tokens on every use so an extracted token has limited value.

### Phase 3 — Roll out

- **Pilot:** migrate storage in one app release behind a one-time migration routine that reads legacy plaintext values, writes them to protected storage, then deletes the originals.
- **Broad:** apply to all apps and cross-platform modules (replace `AsyncStorage`/`shared_preferences` for secrets with Keychain/Keystore-backed plugins).
- **Enforce:** add MAST checks and a lint rule that fails builds on new `Log.d` with sensitive tags or new plaintext pref keys.
- **Compatibility risks:** `ThisDeviceOnly` and backup exclusion mean users must sign in again after restoring to a new device; `NSFileProtectionComplete` blocks file access while locked, breaking background tasks; Keystore keys can be invalidated by lock-screen changes on some devices. **Rollback:** keep the migration idempotent and fall back to forcing a re-login rather than to plaintext storage.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Data inventory and classification | Mobile lead / privacy | M |
| Keychain and Keystore migration | Mobile developers | M |
| Backup rules and file protection | Mobile developers | S |
| Logging and cache scrubbing | Mobile developers | S |
| Token lifetime and revocation | Backend / identity team | M |
| MAST in CI | AppSec / DevOps | S |

## 7. Verification and testing

- **Sandbox inspection:** on an authorized test device, after login and normal use, inspect the app's data directory and confirm no tokens, passwords or PII appear in plaintext (MASTG storage test cases).
- **Backup test:** create a device backup of a test device and confirm excluded files and Keychain items with `ThisDeviceOnly` classes are absent.
- **Manifest check in CI:**

```bash
# Fail if release manifest allows unrestricted backup
apkanalyzer manifest print app-release.apk \
  | grep -E 'allowBackup="true"' && { echo "allowBackup enabled"; exit 1; } || true
```

- **Unit tests:** assert that the storage layer encrypts (stored bytes differ from plaintext and decrypt only via the Keystore key); assert the release logger drops messages.
- **Log check:** run the release build while capturing device logs (`adb logcat`, Console.app) and confirm no tokens or PII are printed.
- **MAST:** run a mobile static/dynamic scanner (for example MobSF) against release builds and review storage findings.

## 8. Detection and monitoring

**Log sources:** identity provider and API gateway logs (token issuance and use), device and app attestation results, MDM compliance reports, mobile crash-reporting pipelines.

**Key signals:**
- A refresh token used from a different device identifier, attestation result, IP range or geography than the one it was issued to.
- Concurrent use of the same session from two devices.
- Crash reports or analytics events containing token-like strings (pipeline-side secret scanning).

```kql
// Placeholder table: ApiAuthLogs
ApiAuthLogs
| where EventType == "refresh_token_used"
| summarize devices = dcount(DeviceId), ips = dcount(ClientIp) by TokenFamilyId, bin(TimeGenerated, 1h)
| where devices > 1
```

**Expected false positives:** legitimate device migration, app reinstall generating a new device ID, carrier NAT and VPN changing IPs.

## 9. Incident response playbook

1. **Triage:** confirm which data and token types were exposed (lost device, malicious app report, or a vulnerability found in a release) and which app versions are affected.
2. **Contain:** revoke sessions and refresh tokens for affected users or devices; remotely wipe managed devices via MDM if lost.
3. **Scope:** review API logs for use of the exposed tokens; determine whether PII stored on the device was accessed.
4. **Eradicate:** ship a fixed app version that migrates data to protected storage; set a minimum supported version to force the update.
5. **Recover:** require re-authentication; rotate any keys or API credentials that were stored on device; notify users and regulators if personal data was exposed.
6. **Lessons learned:** add the storage location to the inventory and the MAST rule set; review the classification process.

## 10. Implementation checklist

- [ ] Data inventory with sensitivity classification for every stored value
- [ ] No passwords stored on device
- [ ] iOS secrets in Keychain with `WhenUnlockedThisDeviceOnly` or stricter
- [ ] iOS sensitive files use `NSFileProtectionComplete` and backup exclusion
- [ ] Android secrets encrypted with an Android Keystore-held key
- [ ] `allowBackup` disabled or `dataExtractionRules` exclude sensitive data
- [ ] No sensitive data on external or shared storage
- [ ] Release builds strip debug logging; crash reports scrubbed
- [ ] `FLAG_SECURE` / privacy overlay on sensitive screens
- [ ] Short-lived access tokens and rotating refresh tokens with revocation
- [ ] MAST scan and manifest checks in CI
- [ ] Alert on refresh token reuse across devices

## 11. References

- OWASP MASVS v2 — MASVS-STORAGE and MASVS-CRYPTO
- OWASP Mobile Application Security Testing Guide (MASTG) — Data Storage on Android and iOS
- OWASP Mobile Top 10 2024 — M9 Insecure Data Storage
- Android Developers — Android Keystore system; Back up user data with Auto Backup
- Apple Platform Security Guide — Data Protection and Keychain data protection
- MITRE CWE-312: Cleartext Storage of Sensitive Information; CWE-922: Insecure Storage of Sensitive Information
- NIST SP 800-163 Rev. 1 — Vetting the Security of Mobile Applications
