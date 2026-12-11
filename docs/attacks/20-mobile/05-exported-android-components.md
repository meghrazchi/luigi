# Exported Android components

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Insecure deep links and intents](04-insecure-deep-links-and-intents.md), [Insecure local data storage](01-insecure-local-data-storage.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Path traversal](../08-web-application/10-path-traversal.md), [SQL injection](../08-web-application/01-sql-injection.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-926 / CWE-925 / OWASP MASVS-PLATFORM-1 / OWASP Mobile Top 10 2024 M8 Security Misconfiguration

## 1. Summary

Android apps are built from activities, services, broadcast receivers and content providers; any of these marked as exported can be invoked by every other app on the device. An unintentionally exported or unprotected component lets a malicious app open internal screens, trigger privileged actions, read or write private data through a content provider, or send spoofed broadcasts. The control that matters most is exporting nothing by default (`android:exported="false"`), and protecting each component that must be exported with a signature-level permission and strict input validation.

## 2. How the attack works

Each component declared in `AndroidManifest.xml` has an `android:exported` attribute. Historically, a component with an `intent-filter` was exported implicitly; since Android 12 (API 31), apps must declare `android:exported` explicitly for any component with an intent filter, but many apps simply set `true` to make the build pass, and older apps targeting lower API levels keep the implicit behaviour.

In depth:
- **Exported activities.** Another app can start an internal screen directly, skipping login or PIN screens if the activity does not re-check session state itself, or pass extras that drive its behaviour (URLs to load, file paths, account IDs).
- **Exported services.** Bound or started services expose actions (sync, upload, change settings, run a command) to any caller. AIDL interfaces without caller checks are an especially broad surface.
- **Broadcast receivers.** Exported receivers accept spoofed broadcasts (for example a fake "payment completed" or "config changed" event). Conversely, apps that send broadcasts without a permission leak data to any registered receiver. Dynamically registered receivers (`registerReceiver`) are exported unless registered with `RECEIVER_NOT_EXPORTED` (required to specify on Android 14+ for non-system broadcasts).
- **Content providers.** An exported provider without read/write permissions exposes its tables or files. Providers that build SQL from the `selection` argument or file paths from the URI add SQL injection and path traversal. Overly broad `grantUriPermissions` or `FileProvider` paths that cover the whole data directory leak private files.
- **Weak permissions.** A custom permission with `normal` or `dangerous` protection level can be requested by any app; only `signature` restricts callers to apps signed by the same key.

It matters because Android's sandbox relies on these declarations to separate apps: once a component is exported without protection, any installed app, including a seemingly harmless one, can reach inside. The root cause is manifest defaults and copy-pasted `exported="true"`, plus treating component entry points as trusted.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malicious app installed on device"] --> B["Enumerates exported components"]
    B --> C["Sends intent, binds service or queries provider"]
    C --> D["Component runs with victim app privileges"]
    D --> E["Data read, actions triggered or screens bypassed"]
    EX["exported false by default"] -.blocks.-> B
    SP["signature protectionLevel permission"] -.blocks.-> C
    CC["Caller and input validation in component"] -.blocks.-> D
    PP["Provider permissions and parameterized queries"] -.blocks.-> E
    FP["Narrow FileProvider paths and per-URI grants"] -.blocks.-> E
    RN["RECEIVER_NOT_EXPORTED for dynamic receivers"] -.blocks.-> C
    B --> DT["Detect: CI manifest diff on exported components"]
```

## 4. Threat model

- **Preconditions:** the target app has an exported component without a signature permission; a malicious or compromised app is installed on the same device (or ADB access on a debug device); the component trusts its caller or inputs.
- **Assets at risk / impact:** private app data (via providers and file URIs), authenticated actions performed as the user, bypass of in-app authentication screens, tampering with app state through spoofed broadcasts.
- **Affected environments:** all Android apps, including those built with React Native, Flutter, Xamarin/.NET MAUI and Unity (which generate or merge manifests), plus third-party SDKs whose manifest entries are merged into the final app.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Manifest | `android:exported="false"` for every component not meant for other apps | Prevent | P1 |
| Manifest | `signature`-level custom permissions on components shared with own apps | Prevent | P1 |
| Manifest | Providers: `exported="false"` or `readPermission`/`writePermission` | Prevent | P1 |
| Code | Validate all intent extras and URIs; re-check session in every entry activity | Prevent | P1 |
| Code | Parameterized provider queries; canonicalized file paths | Prevent | P1 |
| Code | `RECEIVER_NOT_EXPORTED` for dynamic receivers; permissions on sent broadcasts | Prevent | P1 |
| Code | Narrow `FileProvider` paths; temporary per-URI grants | Prevent | P2 |
| SDLC | Merged-manifest review and Android Lint in CI | Detect | P1 |
| Supply chain | Review SDK manifest entries merged into the app | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Review the **merged** manifest (Android Studio Merged Manifest view or `build/intermediates/merged_manifests/`) rather than the source manifest; SDKs add components.
- List every component with `exported="true"` or an intent filter, and the permission protecting it.
- For each exported component, document why it is exported, which callers are expected (system, launcher, own apps, any app), and what inputs it accepts.
- Search for `registerReceiver(` calls without export flags, `sendBroadcast(` without a permission, `FileProvider` path XML using `path="."` or `root-path`, and provider `query()` implementations that concatenate `selection`.
- Note the app's `targetSdkVersion`; older targets keep implicit export behaviour.

### Phase 2 — Implement

1. **Default to not exported.** Set `android:exported="false"` explicitly on every component; leave `true` only for the launcher activity, verified link handlers and deliberate integration points.

```xml
<activity android:name=".MainActivity" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
    </intent-filter>
</activity>
<activity android:name=".SettingsActivity" android:exported="false"/>
<service android:name=".SyncService" android:exported="false"/>
<receiver android:name=".InternalEventsReceiver" android:exported="false"/>
```

2. **Protect intentional integration points with a signature permission** so only apps signed with your key can call them.

```xml
<permission android:name="com.example.permission.PARTNER_SYNC"
            android:protectionLevel="signature"/>
<service android:name=".PartnerSyncService"
         android:exported="true"
         android:permission="com.example.permission.PARTNER_SYNC"/>
<provider android:name=".SharedDataProvider"
          android:authorities="com.example.shared"
          android:exported="true"
          android:readPermission="com.example.permission.PARTNER_SYNC"
          android:writePermission="com.example.permission.PARTNER_SYNC"/>
```

3. **Validate callers and inputs.** For bound services, check `Binder.getCallingUid()` against expected packages and signatures where needed; for activities, re-verify the session in `onCreate`/`onResume` instead of assuming the login screen ran.
4. **Safe providers.** Use `SQLiteQueryBuilder` with `setStrict(true)` and `setProjectionMap`, pass `selectionArgs` instead of concatenation, and canonicalize file paths in `openFile()` to stay inside the intended directory.

```kotlin
override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
    val base = File(context!!.filesDir, "shared").canonicalFile
    val requested = File(base, uri.lastPathSegment ?: return null).canonicalFile
    require(requested.path.startsWith(base.path + File.separator)) { "Invalid path" }
    require(mode == "r") { "Read-only" }
    return ParcelFileDescriptor.open(requested, ParcelFileDescriptor.MODE_READ_ONLY)
}
```

5. **Use FileProvider with narrow paths** (a dedicated subdirectory, never `root-path` or `.`), keep the provider `exported="false"` with `grantUriPermissions="true"`, and grant per-URI read access via `FLAG_GRANT_READ_URI_PERMISSION` only to the intended recipient.
6. **Receivers.** Register dynamic receivers with `ContextCompat.RECEIVER_NOT_EXPORTED` unless they must receive from other apps; send internal broadcasts with `setPackage(packageName)` or a signature permission argument to `sendBroadcast`.
7. **Raise `targetSdkVersion`** to a current level so platform defaults (explicit exported requirement, receiver flags, PendingIntent mutability) apply.
8. **Override SDK entries** you do not need using manifest merger rules (`tools:node="remove"` or `tools:replace="android:exported"`).

### Phase 3 — Roll out

- **Pilot:** flip unexpected exports to `false` in a beta channel and watch for crashes in integrations (widgets, share targets, notification actions, partner apps).
- **Broad:** apply signature permissions to remaining shared components and coordinate with partner apps signed by other keys (they need an alternative such as an authenticated API).
- **Enforce:** CI blocks new exported components without an approved justification and permission.
- **Compatibility risks:** app widgets, share sheets, account authenticators, sync adapters and notification receivers may legitimately need export; partner integrations break if they used unprotected components. **Rollback:** revert the single component's attribute while a protected alternative is built, keeping the change narrow.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Merged-manifest inventory and justification | Android developers / AppSec | S |
| Export flags and signature permissions | Android developers | S |
| Provider and service input hardening | Android developers | M |
| SDK manifest review and overrides | Mobile lead | S |
| CI manifest gate | DevOps / AppSec | S |
| Partner integration migration | Product / partner engineering | M |

## 7. Verification and testing

- **Manifest gate in CI:** extract exported components from the release build and compare against an approved allowlist.

```bash
# List exported components in the release APK and diff against an approved list
apkanalyzer manifest print app-release.apk > build/manifest.xml
xmllint --xpath '//*[@*[local-name()="exported"]="true"]/@*[local-name()="name"]' \
  build/manifest.xml | tr ' ' '\n' | sed -n 's/.*name="\(.*\)"/\1/p' | sort > build/exported.txt
diff -u security/exported-allowlist.txt build/exported.txt
```

- **Android Lint:** enable checks such as `ExportedService`, `ExportedReceiver`, `ExportedContentProvider` and `UnprotectedSMSBroadcastReceiver`, and treat them as errors for release.
- **Authorized device testing:** on a test device with a debug build, use `adb shell am start -n`, `am startservice` and `content query` against each exported component to confirm unauthorized callers are denied (`SecurityException`) and invalid inputs are rejected.
- **Unit tests:** provider tests confirm path traversal attempts (`../`) and malformed selections are rejected; activity tests confirm unauthenticated launch redirects to login.
- **MAST:** run a mobile scanner (for example MobSF) and review component findings.

## 8. Detection and monitoring

On-device detection of inter-app calls is limited, so most detection is pre-release and in back-end telemetry.

**Log sources:** CI manifest diff results, app telemetry (security exceptions caught in components, rejected inputs), back-end logs for actions originating from exported entry points, Play Console pre-launch and security reports.

**Key signals:**
- A build introduces a new exported component or removes a permission (CI alert).
- Repeated `SecurityException` or validation rejections from an entry point in production telemetry.
- Back-end actions triggered by a component path that should only be used by the user directly.

```spl
index=mobile_telemetry event_name="component_input_rejected"
| stats count dc(device_id) AS devices values(caller_package) AS callers BY component, reason
| where devices > 10
```

**Expected false positives:** launchers, accessibility tools and OEM utilities probing components; legitimate partner apps with outdated integrations.

## 9. Incident response playbook

1. **Triage:** identify the exposed component, what it can reach, affected app versions and whether a known malicious package targets it.
2. **Contain:** if a back-end action is involved, add server-side checks or disable the feature via remote config; flag the malicious app to Google Play Protect.
3. **Scope:** use telemetry and back-end logs to identify affected users and data accessed.
4. **Eradicate:** ship the fixed manifest and validation; set minimum supported version to retire vulnerable builds.
5. **Recover:** reset sessions or tokens accessible through the component; notify users if data was exposed.
6. **Lessons learned:** add the component to the CI allowlist process; require threat review for new exported components and SDKs.

## 10. Implementation checklist

- [ ] Merged manifest reviewed; each exported component justified
- [ ] `android:exported="false"` explicit on all internal components
- [ ] Signature-level permissions on intentional integration points
- [ ] Content providers protected by permissions or not exported
- [ ] Provider queries parameterized; file paths canonicalized
- [ ] FileProvider limited to narrow directories with per-URI grants
- [ ] Dynamic receivers use `RECEIVER_NOT_EXPORTED`; broadcasts scoped
- [ ] Entry activities re-check authentication
- [ ] Unneeded SDK components removed via manifest merger rules
- [ ] CI gate compares exported components to an allowlist
- [ ] Lint export checks treated as errors

## 11. References

- OWASP MASVS v2 — MASVS-PLATFORM-1
- OWASP MASTG — Android Platform APIs (testing for app permissions, IPC and content providers)
- OWASP Mobile Top 10 2024 — M8 Security Misconfiguration
- Android Developers — App manifest `<activity>`, `<service>`, `<receiver>`, `<provider>` elements and `android:exported`
- Android Developers — Security tips; Behavior changes for apps targeting Android 12 and Android 14
- MITRE CWE-926: Improper Export of Android Application Components; CWE-925: Improper Verification of Intent by Broadcast Receiver
