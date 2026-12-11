# Malicious browser extensions

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Session cookie theft by infostealers](../24-browser-client-side/07-session-cookie-theft-by-infostealers.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md), [Spyware](../11-malware-endpoint/06-spyware.md), [Adware and potentially unwanted programs](../11-malware-endpoint/19-adware-and-potentially-unwanted-programs.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md)
> **Standards:** MITRE ATT&CK T1176 Browser Extensions / CWE-829

## 1. Summary

Browser extensions run with powerful, user-granted permissions — reading and changing every page, accessing cookies, intercepting requests — so a malicious or compromised extension sees everything the user does in the browser, including SaaS sessions and credentials. Threats include extensions built to be malicious, legitimate extensions sold to new owners or hijacked through a developer account compromise and then updated with malicious code, and sideloaded extensions installed by malware. The control that matters most is managed browser policy that blocks all extensions by default and allows only a reviewed list, enforced on every corporate browser profile.

## 2. How the attack works

A user (or malware) installs an extension that requests broad permissions; once installed, it can read page content, capture form input, steal cookies and tokens, inject scripts or ads, and redirect traffic, all while appearing as normal browser activity.

In depth:
- **Born-malicious extensions.** Fake productivity tools, AI assistants, PDF converters or "video downloaders" publish to official stores, then fetch configuration or code later to evade review.
- **Supply-chain takeover.** A popular, trusted extension is purchased by a new owner, or the developer's store account is phished, and an automatic update pushes malicious code to every existing user. Several large incidents have followed this pattern, including compromises of developer accounts through OAuth consent phishing.
- **Dangerous permissions.** Host permissions for all sites (`<all_urls>`), `cookies`, `webRequest`, `scripting`, `debugger`, `nativeMessaging` and `management` let an extension read sessions, alter responses, or disable other extensions.
- **Sideloading and policy abuse.** Malware on the endpoint can force-install an extension via registry or managed-preference keys, or load an unpacked extension in developer mode.
- **Impact pattern.** Stolen session cookies bypass MFA; injected scripts can alter what the user sees (for example payee details) or harvest data from internal apps.

Extensions matter because they sit inside the trust boundary of every web app the user touches, and endpoint security tools often treat them as ordinary browser behavior.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Malicious or hijacked extension published"] --> B["User or malware installs extension"]
    B --> C["Broad permissions granted"]
    C --> D["Silent update adds malicious logic"]
    D --> E["Reads pages, cookies, form input"]
    E --> F["Session hijack and data theft"]
    P1["Allowlist-only extension policy"] -.blocks.-> B
    P2["Blocked permissions and runtime host restrictions"] -.blocks.-> C
    P3["Pinned versions and re-review on permission change"] -.blocks.-> D
    P4["Device-bound sessions and short token lifetime"] -.blocks.-> F
    B --> D1["Extension inventory diff alerts"]
    E --> D2["Token reuse from new device or IP"]
```

## 4. Threat model

- **Preconditions:** users can install extensions freely, or an already allowed extension is compromised; the extension holds permissions to the sites or APIs that matter; sessions are not bound to the device.
- **Assets at risk / impact:** SaaS session cookies and tokens, credentials typed in the browser, confidential page content (email, CRM, source code), financial transactions altered in-page, browsing history.
- **Affected environments:** Chromium-based browsers (Chrome, Edge, Brave), Firefox, Safari; managed and unmanaged endpoints; BYOD devices accessing corporate SaaS; VDI.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Browser policy | Block all extensions by default, allow reviewed IDs only | Prevent | P1 |
| Browser policy | Block dangerous permissions and restrict host access to sensitive domains | Prevent | P1 |
| Browser policy | Disable developer mode and unpacked/sideloaded extensions | Prevent | P1 |
| Governance | Extension review process with risk scoring and owner | Prevent | P2 |
| Identity | Conditional access requiring managed browser for SaaS | Prevent | P2 |
| Identity | Short session lifetime, token binding where available | Prevent | P2 |
| Monitoring | Extension inventory via browser management or EDR | Detect | P1 |
| Monitoring | Alert on new extension IDs, permission changes, forced installs | Detect | P2 |
| Response | Remote extension removal and session revocation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Pull the current extension inventory from Chrome Browser Cloud Management, Microsoft Edge management service, Intune/Jamf, or EDR telemetry; include ID, version, install source and permissions.
- Rank extensions by permissions (`<all_urls>`, `cookies`, `webRequest`, `debugger`, `nativeMessaging`) and install count.
- Identify unmanaged browsers and profiles (personal Chrome profiles, Firefox installs) used to access corporate SaaS.
- Check whether developer mode is allowed and whether users can install from outside the store.

### Phase 2 — Implement

1. **Default-deny with an allowlist.** For Chrome and Edge, set `ExtensionInstallBlocklist` to `*` and list approved IDs in `ExtensionInstallAllowlist`; use `ExtensionSettings` for finer control.

```json
{
  "ExtensionSettings": {
    "*": {
      "installation_mode": "blocked",
      "blocked_permissions": ["debugger", "nativeMessaging", "proxy"],
      "runtime_blocked_hosts": ["*://*.corp.example.com", "*://login.microsoftonline.com"]
    },
    "aaaabbbbccccddddeeeeffffgggghhhh": {
      "installation_mode": "allowed",
      "runtime_allowed_hosts": ["*://*.corp.example.com"]
    }
  }
}
```

2. **Deploy via GPO/registry on Windows** (the ID above and below is a placeholder).

```powershell
$base = "HKLM:\SOFTWARE\Policies\Google\Chrome"
New-Item -Path "$base\ExtensionInstallBlocklist" -Force | Out-Null
Set-ItemProperty -Path "$base\ExtensionInstallBlocklist" -Name "1" -Value "*"
New-Item -Path "$base\ExtensionInstallAllowlist" -Force | Out-Null
Set-ItemProperty -Path "$base\ExtensionInstallAllowlist" -Name "1" -Value "aaaabbbbccccddddeeeeffffgggghhhh"
# Disallow extension developer mode (1 = not allowed)
Set-ItemProperty -Path $base -Name "ExtensionDeveloperModeSettings" -Value 1 -Type DWord
```

Edge uses the same policy names under `HKLM:\SOFTWARE\Policies\Microsoft\Edge`. For macOS, push the same keys in a configuration profile for `com.google.Chrome`. `ExtensionDeveloperModeSettings` is available in recent Chrome and Edge releases; on older versions `DeveloperToolsAvailability` = 2 also disables developer mode but blocks DevTools entirely, so scope it to non-developer groups.

3. **Firefox:** use `policies.json` `ExtensionSettings` with `"*": {"installation_mode": "blocked"}` and allowed add-on IDs.
4. **Review process.** Require a request form: publisher, permissions, data handling, update history, and an owner; re-review when an extension's permissions change (Chromium disables an extension pending user approval on permission increases, but managed force-installs may auto-accept).
5. **Require a managed browser for SaaS.** Use conditional access (for example Microsoft Entra Conditional Access with compliant device, or a secure enterprise browser) so unmanaged profiles cannot reach corporate apps.
6. **Limit session value.** Shorten SaaS session lifetimes, enable continuous access evaluation where supported, and adopt device-bound session credentials when your IdP and browser support them.

### Phase 3 — Roll out

- **Pilot:** publish the allowlist in audit mode (collect inventory, notify users) for an IT pilot group.
- **Broad:** enforce blocklist `*` per department after adding their reviewed extensions.
- **Enforce:** remove non-allowlisted extensions automatically; block unmanaged browsers through conditional access.
- **Compatibility risks:** password managers, meeting add-ins and developer tools; publish a fast-track review. **Rollback:** remove the blocklist entry via GPO; extensions reinstall from user sync.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Extension inventory and risk ranking | Endpoint engineering / security | S |
| Browser policy design and deployment | Endpoint engineering | M |
| Review and approval workflow | AppSec / IT governance | S |
| Conditional access for managed browsers | Identity team | M |
| Monitoring and alerts | SOC | S |

## 7. Verification and testing

- **Policy applied:** open `chrome://policy` or `edge://policy` on a test device and confirm `ExtensionInstallBlocklist`, `ExtensionSettings` show status OK and source Platform/Cloud.
- **Enforcement test:** attempt to install a non-allowlisted extension from the store on a test device; installation must be blocked.
- **Developer mode:** confirm "Load unpacked" is unavailable.
- **Inventory reconciliation:** scheduled report of installed IDs compared with the allowlist must show zero exceptions.
- **Conditional access:** sign in to a SaaS app from an unmanaged browser on a test device and confirm access is denied.

```powershell
# Verify policy keys on an endpoint
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist"
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist"
```

## 8. Detection and monitoring

**Log sources:** browser management console reports, EDR file and registry telemetry, Windows registry auditing on browser policy keys, IdP sign-in logs, SaaS audit logs.

**Key signals:**
- New extension IDs not on the allowlist, or a version update that adds permissions.
- Writes to browser policy registry keys (for example `ExtensionInstallForcelist`) by non-management processes.
- The same session token used from a new IP, ASN or device shortly after a user's normal activity.

```yaml
title: Browser Extension Force-Install Policy Modified Outside Management
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains:
      - '\Policies\Google\Chrome\ExtensionInstallForcelist'
      - '\Policies\Microsoft\Edge\ExtensionInstallForcelist'
  filter_mgmt:
    Image|endswith:
      - '\gpupdate.exe'
      - '\svchost.exe'
      - '\omadmclient.exe'
  condition: selection and not filter_mgmt
level: high
```

**Expected false positives:** legitimate software installers that register companion extensions, endpoint management agents not covered by the filter, and browser updates.

## 9. Incident response playbook

1. **Triage:** identify the extension ID, version and affected users; obtain the extension package for analysis from a test device.
2. **Contain:** add the ID to the blocklist via policy (removes it on next policy refresh), revoke sessions for affected users, and block exfiltration domains at the proxy.
3. **Scope:** review SaaS and IdP logs for session reuse, data access and mailbox changes during the exposure window.
4. **Eradicate:** remove sideloaded copies and any malware that forced the install; reset credentials typed while it was active.
5. **Recover:** reissue sessions on clean devices; report the extension to the store vendor.
6. **Lessons learned:** tighten blocked permissions, review the approval that allowed it, and add update-pinning for high-risk extensions.

## 10. Implementation checklist

- [ ] Extension inventory collected for all managed browsers
- [ ] `ExtensionInstallBlocklist` set to `*` with reviewed allowlist
- [ ] Dangerous permissions blocked via `ExtensionSettings`
- [ ] Sensitive domains in `runtime_blocked_hosts` for non-essential extensions
- [ ] Developer mode and unpacked extensions disabled for standard users
- [ ] Firefox `policies.json` equivalent deployed
- [ ] Review workflow with owner and re-review on permission change
- [ ] Conditional access requires a managed browser for SaaS
- [ ] Alerts for new extension IDs and policy registry tampering
- [ ] Session revocation step in the incident playbook

## 11. References

- Chrome Enterprise policy list: ExtensionSettings, ExtensionInstallBlocklist, ExtensionInstallAllowlist
- Microsoft Edge Browser Policy documentation — extension management
- Mozilla Firefox Enterprise Policies — ExtensionSettings
- MITRE ATT&CK T1176 Browser Extensions
- CIS Google Chrome Benchmark and CIS Microsoft Edge Benchmark
- NIST SP 800-53 Rev. 5 — CM-7 Least Functionality, CM-11 User-Installed Software
