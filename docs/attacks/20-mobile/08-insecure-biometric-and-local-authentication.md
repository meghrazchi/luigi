# Insecure biometric and local authentication

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Insecure local data storage](../20-mobile/01-insecure-local-data-storage.md), [Runtime tampering and hooking](../20-mobile/09-runtime-tampering-and-hooking.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Remember-me and persistent token weaknesses](../09-authentication-session/18-remember-me-and-persistent-token-weaknesses.md), [Lost or stolen devices](../27-physical-security/05-lost-or-stolen-devices.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md)
> **Standards:** CWE-287 / CWE-603 / OWASP MASVS-AUTH-2 / OWASP Mobile Top 10 2024 M3 Insecure Authentication/Authorization

## 1. Summary

Many apps gate access with Face ID, Touch ID or Android biometrics, but implement it as a simple yes/no callback: if the OS says "success", the app unlocks. Anyone who can hook that callback on a compromised device, or who holds an unlocked phone where a new fingerprint can be enrolled, bypasses the check, and the long-lived token behind it is often stored without hardware protection. The control that matters most is crypto-bound local authentication: a hardware-backed key that the OS only releases after a successful biometric or device-credential check, used to unlock a secret or sign a server challenge.

## 2. How the attack works

Local authentication protects a session that already exists on the device; it is a convenience layer on top of the real login. It fails when the result of the check is not tied to anything cryptographic.

In depth:
- **Event-bound checks.** On iOS, calling `LAContext.evaluatePolicy` and trusting the boolean in the reply block, or on Android, calling `BiometricPrompt.authenticate` without a `CryptoObject` and trusting `onAuthenticationSucceeded`, is a client-side decision (CWE-603). Runtime hooking on a rooted or jailbroken device can force the success path.
- **Secrets not bound to authentication.** The refresh token or PIN-derived key sits in `SharedPreferences`, `UserDefaults` or a Keychain item without an access-control flag, so it can be read without any biometric at all.
- **Enrolment changes not detected.** If the key is not invalidated when biometrics change, a person who knows the device passcode can enrol their own fingerprint or face and then pass the app's check.
- **Weak modalities and fallbacks.** Accepting Class 2 (weak) biometrics or unconstrained fallback to a short app PIN with no rate limiting enables guessing; some apps fall back to "skip".
- **Long validity windows.** Keys usable for minutes after any unlock let a thief or coworker use an unlocked phone without re-authenticating.

These weaknesses matter most for banking, health, password manager and corporate apps where possession of the unlocked device is a realistic threat (theft, coercion, shared devices).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains device or runtime control"] --> B["App shows biometric prompt"]
    B --> C["Success result forced or new biometric enrolled"]
    C --> D["App releases stored token"]
    D --> E["Account access as victim"]
    K["Hardware-backed key requiring user auth"] -.blocks.-> C
    I["Key invalidated on biometric enrolment change"] -.blocks.-> C
    S["Token stored only encrypted under that key"] -.blocks.-> D
    CH["Server challenge signed by auth-bound key"] -.blocks.-> E
    R["Root and jailbreak risk signals"] -.blocks.-> A
    D --> D1["Detect: refresh from new device or invalid signature"]
```

## 4. Threat model

- **Preconditions:** the app uses biometric or device-credential checks as a gate; the check is event-based or the protected secret is not stored under an authentication-bound key; attacker has a jailbroken/rooted or instrumented device, or physical access to an unlocked device or its passcode.
- **Assets at risk / impact:** account takeover through long-lived tokens, transaction signing, access to sensitive in-app data (health, finance, password vaults), corporate data in managed apps.
- **Affected environments:** iOS (LocalAuthentication, Keychain, Secure Enclave), Android (BiometricPrompt, Android Keystore, StrongBox), cross-platform plugins (Flutter `local_auth`, React Native biometrics libraries) that may default to event-bound checks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Crypto | Auth-bound hardware key (Keystore/StrongBox, Secure Enclave) unlocks secrets | Prevent | P1 |
| Crypto | Key invalidated on new biometric enrolment | Prevent | P1 |
| Storage | Tokens encrypted under that key; Keychain access-control flags | Prevent | P1 |
| Backend | Server challenge-response signed by the auth-bound key for sensitive actions | Prevent | P1 |
| Policy | Only Class 3 / strong biometrics or device credential; no "skip" | Prevent | P1 |
| Policy | Short auth validity or per-use authentication for high-risk operations | Prevent | P2 |
| App | Rate-limited app PIN fallback, server-verified | Prevent | P2 |
| Integrity | Play Integrity / App Attest signals in risk scoring | Detect | P2 |
| Monitoring | Alerts on signature failures and token use from new devices | Detect | P2 |
| Response | Remote session revocation and key re-enrolment flow | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find all local-auth code: `LAContext`, `evaluatePolicy`, `canEvaluatePolicy`, `BiometricPrompt`, `FingerprintManager` (deprecated), `KeyguardManager`, third-party plugin calls.
- For each, determine whether a `CryptoObject` (Android) or Keychain access-control item (iOS) is used, or only the callback.
- Identify what the gate protects and where that secret is stored and how.
- Check allowed authenticators (`BIOMETRIC_STRONG` vs `BIOMETRIC_WEAK`), fallback behaviour, and validity durations.

### Phase 2 — Implement

1. **Android: generate an auth-bound key** in the Android Keystore, preferring StrongBox where available.

```kotlin
val spec = KeyGenParameterSpec.Builder("session_key",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) // per-use
    .setInvalidatedByBiometricEnrollment(true)
    .setIsStrongBoxBacked(hasStrongBox)
    .build()
KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    .apply { init(spec) }.generateKey()
```

2. **Android: authenticate with a `CryptoObject`** and use the unlocked cipher to decrypt the token. Treat `KeyPermanentlyInvalidatedException` as "re-login required".

```kotlin
val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
    init(Cipher.DECRYPT_MODE, keyStore.getKey("session_key", null), GCMParameterSpec(128, iv))
}
val info = BiometricPrompt.PromptInfo.Builder()
    .setTitle("Unlock")
    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    .setNegativeButtonText("Use password")
    .build()
prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
// onAuthenticationSucceeded: result.cryptoObject!!.cipher!!.doFinal(encryptedToken)
```

3. **iOS: store the secret in the Keychain with access control** so the Secure Enclave enforces biometry; do not rely on the `evaluatePolicy` boolean.

```swift
let access = SecAccessControlCreateWithFlags(nil,
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    .biometryCurrentSet, nil)!          // invalidated if enrolment changes
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccount as String: "refresh_token",
    kSecAttrAccessControl as String: access,
    kSecValueData as String: tokenData
]
let status = SecItemAdd(query as CFDictionary, nil)
```

4. **Bind sensitive operations to the server.** For transaction approval, use an auth-bound asymmetric key (Android Keystore EC key with user authentication; iOS Secure Enclave key with `.biometryCurrentSet`), register its public key at enrolment, and sign a server nonce per operation. The server verifies the signature; a hooked callback cannot produce one. Passkeys (FIDO2) provide this pattern out of the box.
5. **Restrict authenticators and fallback:** `BIOMETRIC_STRONG` or `DEVICE_CREDENTIAL` only; app PIN fallback verified server-side with attempt limits; no bypass button.
6. **Short validity:** per-use authentication (timeout 0) for payments and secret reveal; a short timeout for viewing low-risk data.
7. **Session hygiene:** refresh tokens rotated and bound to the device key; the server revokes them on logout, password change or "lost device".
8. **Integrity signals:** include Play Integrity or App Attest results in server risk decisions for sensitive operations (see runtime tampering).

### Phase 3 — Roll out

- **Pilot:** ship the crypto-bound flow to a beta cohort; existing users migrate on next successful login (create key, re-encrypt token).
- **Broad:** enable for all users; server begins requiring signed challenges for high-risk operations in monitor mode.
- **Enforce:** reject unsigned high-risk requests; remove legacy event-bound code paths.
- **Compatibility risks:** devices without Class 3 biometrics, enrolment changes forcing re-login, and Keystore bugs on some older OEM builds. **Rollback:** feature flag to fall back to password login (not to event-bound biometrics); monitor `KeyPermanentlyInvalidatedException` and Keychain error rates.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Local-auth inventory | Mobile AppSec | S |
| Android Keystore and BiometricPrompt refactor | Android developers | M |
| iOS Keychain / Secure Enclave refactor | iOS developers | M |
| Server challenge-signature verification | Backend / identity team | M |
| Token binding and revocation | Identity team | M |
| Detection rules | SOC / fraud | S |

## 7. Verification and testing

- **Code review:** every biometric prompt on Android passes a `CryptoObject`; iOS secrets are read via `SecItemCopyMatching` on access-controlled items, not gated by `evaluatePolicy` alone.
- **Unit/instrumentation tests:** assert keys are created with `isUserAuthenticationRequired == true` and `isInvalidatedByBiometricEnrollment == true` via `KeyInfo`.

```kotlin
val key = keyStore.getKey("session_key", null) as SecretKey
val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
    .getKeySpec(key, KeyInfo::class.java) as KeyInfo
assertTrue(info.isUserAuthenticationRequired)
assertTrue(info.isInvalidatedByBiometricEnrollment)
```

- **Enrolment change test:** add a new fingerprint/face on a test device; the app must require full login.
- **Dynamic (authorized, in scope):** following OWASP MASTG local authentication tests, confirm that forcing the success callback on an instrumented test device does not release the token or produce a valid server signature.
- **Server tests:** requests with missing, replayed or invalid signatures are rejected.

## 8. Detection and monitoring

**Log sources:** identity provider/token service logs, backend audit logs for signed operations, app telemetry (key invalidation events), fraud engine.

**Key signals:**
- Signature verification failures or replayed nonces for high-risk operations.
- Refresh token used from a different device key or attestation than it was bound to.
- Burst of app PIN failures followed by success.
- Integrity verdict failures on accounts performing sensitive operations.

```kql
// Placeholder table: AuthApi_CL (backend auth audit logs)
AuthApi_CL
| where Event_s in ("challenge_sig_invalid", "nonce_replay", "pin_failed")
| summarize failures = count() by UserId_s, DeviceId_s, bin(TimeGenerated, 15m)
| where failures >= 5
```

**Expected false positives:** clock skew causing nonce expiry, app upgrades during key migration, and users with damaged fingerprint sensors retrying.

## 9. Incident response playbook

1. **Triage:** confirm whether unauthorized local unlock occurred (device reported lost, signature anomalies, sensitive actions not recognized by user).
2. **Contain:** revoke the account's refresh tokens and device key registrations; block pending sensitive operations.
3. **Scope:** list actions performed with the affected session; check other accounts with the same device or attestation characteristics.
4. **Eradicate:** if a code flaw (event-bound check) enabled it, ship the crypto-bound fix and force update via minimum-version gate.
5. **Recover:** user re-authenticates with full credentials and MFA, then re-enrols biometrics; reverse fraudulent transactions where possible.
6. **Lessons learned:** add tests for the bypass condition; review other apps and plugins for event-bound checks.

## 10. Implementation checklist

- [ ] All biometric gates use `CryptoObject` (Android) or access-controlled Keychain items (iOS)
- [ ] Keys hardware-backed, user-auth-required, invalidated on enrolment change
- [ ] Tokens stored only encrypted under the auth-bound key
- [ ] `BIOMETRIC_STRONG` or device credential only; no skip option
- [ ] App PIN fallback rate-limited and server-verified
- [ ] High-risk operations require server-verified signed challenge
- [ ] Per-use authentication for payments and secret reveal
- [ ] Refresh tokens device-bound and revocable
- [ ] Integrity signals feed sensitive-operation risk decisions
- [ ] Enrolment-change and bypass tests in QA
- [ ] Alerts for signature failures and PIN brute force
- [ ] Lost-device revocation flow available to users and support

## 11. References

- OWASP MASVS v2 — MASVS-AUTH-2 (local authentication), MASVS-STORAGE-1, MASVS-CRYPTO-2
- OWASP MASTG — Android and iOS local authentication tests
- Android Developers — Show a biometric authentication dialog; Android Keystore system; `KeyGenParameterSpec`
- Android Compatibility Definition Document — biometric classes (Class 1/2/3)
- Apple Developer Documentation — LocalAuthentication, Keychain access control, Secure Enclave
- FIDO Alliance — passkeys / FIDO2 specifications
- MITRE CWE-287: Improper Authentication; CWE-603: Use of Client-Side Authentication
