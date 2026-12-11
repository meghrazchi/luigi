# Session cookie theft by infostealers

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Infostealer](../11-malware-endpoint/13-infostealer.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md), [Malicious browser extensions](../24-browser-client-side/02-malicious-browser-extensions.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md)
> **Standards:** MITRE ATT&CK T1539 Steal Web Session Cookie, T1555.003 Credentials from Web Browsers, T1550.004 Web Session Cookie / CWE-613 Insufficient Session Expiration

## 1. Summary

Infostealer malware (commodity families sold as a service) harvests browser cookie stores, saved passwords and tokens from infected endpoints, and the stolen session cookies are replayed by attackers to enter SaaS, cloud consoles and email without needing the password or MFA. Logs from millions of infected machines are traded on criminal markets, and many large breaches of SaaS tenants started with a single stolen cookie from an unmanaged or personal device. The control that matters most is making stolen cookies useless — device-bound sessions or token protection plus conditional access on managed devices and short session lifetimes — combined with endpoint controls that stop stealers from running and block personal-browser access to corporate apps.

## 2. How the attack works

The user runs a malicious file — a cracked application, fake installer, malicious ad download, game cheat, or a lure delivered via chat or email. The stealer runs once, collects data and exits, often within seconds.

In depth:
- **Collection.** Stealers read browser profile databases (cookies, login data, autofill, history), cryptocurrency wallets, chat app tokens, VPN and FTP configs, and screenshots, then send an archive to the operator.
- **Decryption.** Browsers encrypt cookie stores with OS facilities (DPAPI on Windows, Keychain on macOS). Code running as the same user can often request decryption; Chrome's app-bound encryption on Windows raises the bar by tying the key to Chrome's identity, but stealers have adapted with techniques such as remote debugging or injection, so it is a speed bump, not a fix.
- **Replay.** The attacker imports cookies into their own browser (pass-the-cookie). Because the session was established after MFA, the replayed session is already authenticated.
- **Monetization.** Logs are sold in marketplaces or private channels; initial access brokers filter for corporate SaaS, cloud and VPN sessions.
- **Personal device gap.** Many infections happen on personal or contractor machines where the user also signed in to work accounts, outside corporate EDR visibility.

It matters because it bypasses MFA entirely and is now one of the most common initial access paths for SaaS data theft and ransomware.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User runs trojanized download"] --> B["Stealer executes on endpoint"]
    B --> C["Browser cookie and password stores read"]
    C --> D["Archive exfiltrated and sold"]
    D --> E["Attacker replays session cookie"]
    E --> F["SaaS or cloud access without MFA"]
    P1["App control, EDR, no local admin"] -.blocks.-> B
    P2["App-bound encryption and no saved passwords"] -.blocks.-> C
    P3["Egress filtering of stealer C2"] -.blocks.-> D
    P4["Device-bound sessions and token protection"] -.blocks.-> E
    P5["Conditional access on compliant devices, short sessions"] -.blocks.-> F
    C --> D1["EDR alert on non-browser access to cookie DB"]
    E --> D2["Session from new IP or ASN without re-auth"]
    D --> D3["Threat intel stealer-log monitoring"]
```

## 4. Threat model

- **Preconditions:** the user can run untrusted executables; browser sessions for corporate apps live on the device; the IdP and SaaS accept a replayed session from another device or network; long session lifetimes.
- **Assets at risk / impact:** SaaS and email data, source code, cloud consoles, CRM and support tooling; saved passwords; crypto wallets; access later sold to ransomware affiliates.
- **Affected environments:** Windows and macOS endpoints (managed and BYOD), Chromium and Firefox browsers, Electron chat apps, IdPs such as Microsoft Entra ID, Okta and Google Workspace, and every SaaS app relying on bearer session cookies.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Conditional access: managed/compliant devices only for corporate apps | Prevent | P1 |
| Identity | Token protection / device-bound session credentials where supported | Prevent | P1 |
| Identity | Short session lifetimes, continuous access evaluation, sign-in frequency | Prevent | P1 |
| Endpoint | EDR with stealer behavior detection; application control (WDAC/AppLocker, Santa on macOS) | Prevent/Detect | P1 |
| Endpoint | Remove local admin; block unsigned executables from user-writable paths | Prevent | P2 |
| Browser | Disable built-in password saving; use enterprise password manager | Prevent | P2 |
| Browser | Block personal profile sign-in in managed browser | Prevent | P2 |
| Monitoring | Session anomaly detection (IP/ASN/device change mid-session) | Detect | P1 |
| Intel | Monitor stealer-log feeds for corporate domains | Detect | P2 |
| Response | Rapid session revocation and credential reset playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify which devices can reach corporate SaaS: compare IdP sign-in device IDs with the MDM inventory to find unmanaged devices.
- Review session lifetimes and sign-in frequency per app in the IdP and in major SaaS apps.
- Check browser policy: is password saving enabled, can users sign in to personal browser profiles?
- Confirm EDR coverage and application control mode on all endpoints.
- Subscribe to or review a stealer-log intelligence source for your domains to gauge current exposure.

### Phase 2 — Implement

1. **Require managed devices.** Create conditional access policies requiring compliant or hybrid-joined devices for all cloud apps; block or restrict (browser-only, no download) for unmanaged devices.
2. **Bind tokens to devices.** Enable token protection for sign-in sessions in Microsoft Entra conditional access for supported apps and clients; track browser support for Device Bound Session Credentials (DBSC) and adopt it when your IdP supports it.
3. **Shorten and re-evaluate sessions.** Set sign-in frequency for sensitive apps, enable continuous access evaluation so revocation takes effect quickly, and reduce SaaS idle timeouts.
4. **Harden the browser** via policy.

```json
{
  "PasswordManagerEnabled": false,
  "BrowserSignin": 0,
  "SyncDisabled": true,
  "RestrictSigninToPattern": ".*@example\\.com",
  "ExtensionInstallBlocklist": ["*"]
}
```

`BrowserSignin` 0 disables browser sign-in; if you use managed Chrome profiles, set it to 1 or 2 with `RestrictSigninToPattern` instead. Adjust to your environment.

5. **Stop stealers executing.** Enforce application control in user-writable paths, remove local admin, enable Microsoft Defender Attack Surface Reduction rules such as "Block executable files from running unless they meet a prevalence, age, or trusted list criterion".

```powershell
# ASR: block executables unless prevalence/age/trusted list criteria are met (enable in audit first)
Add-MpPreference -AttackSurfaceReductionRules_Ids 01443614-cd74-433a-b99e-2ecdc07bfc25 `
  -AttackSurfaceReductionRules_Actions AuditMode
```

6. **Protect cookie stores** by monitoring access: configure EDR custom detection or SACL auditing on browser profile `Cookies` and `Login Data` files for non-browser processes.
7. **Server-side session binding.** For your own apps, record client characteristics at login (IP range, device ID from a managed certificate) and require step-up when they change.

### Phase 3 — Roll out

- **Pilot:** conditional access in report-only mode; ASR in audit mode for IT.
- **Broad:** enforce device compliance for email and admin portals first, then all apps.
- **Enforce:** block unmanaged devices except browser-only access with session controls.
- **Compatibility risks:** contractors and BYOD users, legacy clients without token protection support, developer tools blocked by application control. **Rollback:** conditional access exclusions by group, ASR back to audit.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Conditional access and token protection | Identity team | M |
| Session lifetime tuning across SaaS | Identity / SaaS owners | M |
| Browser policy hardening | Endpoint engineering | S |
| Application control and ASR | Endpoint engineering / security | L |
| Stealer-log monitoring and alerts | Threat intelligence / SOC | S |

## 7. Verification and testing

- **Conditional access:** from an unmanaged test device, sign in to a protected app and confirm block or restricted session.
- **Replay test (authorized lab):** copy a test account's session to a second, non-compliant test device and confirm the IdP or app rejects it where token protection is enforced.
- **Browser policy:** `chrome://policy` shows `PasswordManagerEnabled` false and `BrowserSignin` as configured.
- **ASR:** `Get-MpPreference` lists the rule ID in the expected mode; Defender audit events 1121/1122 appear for test executions.
- **Revocation:** revoke a test user's sessions and measure time until access fails in each critical SaaS app.

## 8. Detection and monitoring

**Log sources:** EDR process and file telemetry, Windows Security 4663 (object access, with SACL on cookie files), IdP sign-in logs, SaaS audit logs, threat-intel stealer-log alerts.

**Key signals:**
- A non-browser process reading Chromium `Cookies`/`Login Data` or Firefox `cookies.sqlite`.
- A session token used from a new IP/ASN or country without a new interactive sign-in.
- Corporate credentials or domains appearing in stealer-log intelligence.

```yaml
title: Non-Browser Process Accessing Browser Cookie Store
logsource:
  product: windows
  category: file_access
detection:
  selection:
    TargetFilename|endswith:
      - '\User Data\Default\Network\Cookies'
      - '\User Data\Default\Login Data'
      - '\cookies.sqlite'
  filter_browsers:
    Image|endswith:
      - '\chrome.exe'
      - '\msedge.exe'
      - '\firefox.exe'
      - '\brave.exe'
  condition: selection and not filter_browsers
level: high
```

**Expected false positives:** backup and sync agents, antivirus scanners, browser updaters and profile migration tools.

## 9. Incident response playbook

1. **Triage:** confirm the infection (EDR alert, stealer-log hit) and identify the user, device and time; assume every browser session and saved credential on the device is compromised.
2. **Contain:** isolate the device, revoke all sessions and refresh tokens for the user in the IdP and directly in critical SaaS apps, and disable the account temporarily if replay is observed.
3. **Scope:** review IdP and SaaS logs for sessions from attacker infrastructure; check for new OAuth grants, API tokens, mailbox rules, MFA method changes and data exports.
4. **Eradicate:** reimage the device; reset passwords for every account stored or used in the browser, including personal accounts the user chose to report; rotate any API keys and secrets found on the device.
5. **Recover:** restore access from a clean, compliant device; re-register MFA if methods were altered.
6. **Lessons learned:** close the delivery vector (blocked download category, ad filtering), tighten device requirements, and add the stealer family's indicators to detections.

## 10. Implementation checklist

- [ ] Conditional access requires compliant devices for corporate apps
- [ ] Token protection or device-bound sessions enabled where supported
- [ ] Sign-in frequency and continuous access evaluation configured
- [ ] Browser password saving disabled; enterprise password manager deployed
- [ ] Personal profile sign-in and sync restricted in managed browsers
- [ ] Application control and ASR rules enforced on endpoints
- [ ] Local admin rights removed for standard users
- [ ] EDR detection for non-browser access to cookie stores
- [ ] Alerts on session reuse from new IP/ASN without re-authentication
- [ ] Stealer-log intelligence monitored for corporate domains
- [ ] Playbook revokes sessions in IdP and each critical SaaS app

## 11. References

- MITRE ATT&CK T1539 Steal Web Session Cookie and T1550.004 Web Session Cookie
- Microsoft Entra Conditional Access documentation — token protection, sign-in frequency, continuous access evaluation
- Chromium documentation — app-bound encryption and Device Bound Session Credentials
- Microsoft Defender for Endpoint — Attack surface reduction rules reference
- CISA and partner advisories on infostealer malware
- NIST SP 800-63B — session management and reauthentication
- OWASP Session Management Cheat Sheet
