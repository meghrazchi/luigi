# Mobile device management gaps

> **Category:** Mobile applications · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Lost or stolen devices](../27-physical-security/05-lost-or-stolen-devices.md), [Overlay and accessibility-service malware](../20-mobile/07-overlay-and-accessibility-service-malware.md), [Insecure local data storage](../20-mobile/01-insecure-local-data-storage.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** OWASP Mobile Top 10 2024 M8 Security Misconfiguration / NIST SP 800-124 Rev. 2

## 1. Summary

Phones and tablets now hold corporate email, chat, files and MFA, yet many organizations let unmanaged or loosely managed devices reach that data. Gaps include BYOD devices with no app protection, enrolled devices that never check in, missing passcode and encryption requirements, outdated OS versions, jailbroken or rooted devices, and no way to wipe corporate data when a device is lost or an employee leaves. The control that matters most is conditional access: corporate resources are reachable only from devices or apps that meet a compliance policy enforced by MDM or app protection, with selective wipe on loss or offboarding.

## 2. How the attack works

This is a control gap rather than a single exploit: attackers benefit when mobile endpoints sit outside the visibility and enforcement applied to laptops.

In depth:
- **Unmanaged access.** Users add corporate accounts to personal phones with native mail clients or browsers; data is synced, cached, backed up to personal cloud and shared with personal apps, and the organization cannot see or wipe it.
- **Weak device posture.** No passcode or a 4-digit PIN, no encryption on older Android, OS versions without security updates, and unknown-sources installs allow malware and physical access attacks.
- **Compromised devices.** Rooted or jailbroken phones defeat sandboxing, so corporate tokens and files can be extracted by malware.
- **Stale enrolment.** Devices that have not checked in for months remain "compliant"; leavers keep corporate data on personal devices; lost devices are never wiped.
- **Policy drift and exceptions.** Broad exclusions for executives, service accounts or "temporary" groups leave the highest-value users unenforced.
- **Token theft.** Tokens cached on unmanaged devices can be stolen and replayed if access policies do not require compliant devices or token protection.

NIST SP 800-124 Rev. 2 treats mobile device management as a core enterprise control; breach investigations frequently find that the initial foothold or data loss involved a personal or unmanaged device used for corporate access.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Unmanaged, outdated or rooted device"] --> B["Corporate account added"]
    B --> C["Corporate data cached on device"]
    C --> D["Device lost, malware infected or employee leaves"]
    D --> E["Corporate data and tokens exposed"]
    CA["Conditional access requires compliant device or protected app"] -.blocks.-> B
    COMP["Compliance policy: passcode, encryption, OS version, root check"] -.blocks.-> A
    MAM["App protection: no copy to personal apps, encrypted container"] -.blocks.-> C
    WIPE["Remote and selective wipe, offboarding automation"] -.blocks.-> E
    MTD["Mobile threat defense integration"] -.blocks.-> D
    B --> D1["Detect: sign-ins from non-compliant devices"]
    D --> D2["Detect: device not checked in beyond threshold"]
```

## 4. Threat model

- **Preconditions:** corporate services reachable from any device with valid credentials; MDM or app protection absent, optional, or with broad exclusions; no automated offboarding or loss workflow.
- **Assets at risk / impact:** email, files, chat history, customer data, MFA factors on the device, session and refresh tokens, VPN profiles and certificates; regulatory exposure for personal data on lost devices.
- **Affected environments:** iOS/iPadOS and Android corporate-owned and BYOD devices; MDM/UEM platforms (Microsoft Intune, Jamf, VMware Workspace ONE, Google endpoint management); identity providers enforcing conditional access (Microsoft Entra ID, Okta, Google Workspace).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Conditional access: require compliant device or approved app with app protection | Prevent | P1 |
| Enrolment | Automated enrolment: Apple Automated Device Enrollment (supervised), Android Enterprise zero-touch / work profile | Prevent | P1 |
| Compliance | Passcode, encryption, minimum OS/patch level, jailbreak/root detection | Prevent | P1 |
| App | App protection (MAM) for BYOD: no copy/paste or save to personal apps, PIN, selective wipe | Prevent | P1 |
| Device | Block unknown sources, restrict personal-app data sharing (work profile boundary) | Prevent | P2 |
| Threat | Mobile Threat Defense integrated with compliance | Detect | P2 |
| Lifecycle | Stale-device cleanup, offboarding selective wipe, lost-device process | Respond | P1 |
| Governance | Minimal, time-bound policy exclusions reviewed quarterly | Prevent | P2 |
| Monitoring | Alerts on non-compliant sign-ins and policy changes | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export sign-in logs for 30 days and break down mobile sign-ins by managed/compliant state, OS and client app; this is the exposure baseline.
- Inventory enrolled devices: ownership type, OS version distribution, last check-in, compliance state, encryption and passcode status.
- Review conditional access policies and every exclusion group.
- Identify mobile apps used for corporate data (mail, chat, storage, line-of-business) and whether they support app protection SDKs.
- Document offboarding and lost-device processes and test how long a wipe takes today.

### Phase 2 — Implement

1. **Define ownership models:** corporate-owned devices enrolled via Apple Business Manager Automated Device Enrollment (supervised) and Android Enterprise zero-touch / fully managed; BYOD via Android work profile, iOS User Enrollment, or app protection without enrolment.
2. **Create compliance policies** per platform (example values; align with your standard).

```json
{
  "platform": "iOS",
  "passcodeRequired": true,
  "passcodeMinimumLength": 6,
  "passcodeBlockSimple": true,
  "osMinimumVersion": "17.0",
  "securityBlockJailbrokenDevices": true,
  "deviceThreatProtectionRequiredSecurityLevel": "low",
  "noncomplianceGracePeriodHours": 72
}
```

3. **Enforce conditional access** requiring compliant devices or approved apps with app protection for mobile platforms; block legacy authentication (which bypasses device checks). Example using Microsoft Graph PowerShell:

```powershell
$policy = @{
  displayName = "Mobile - require compliant device or app protection"
  state       = "enabledForReportingButNotEnforced"   # report-only first
  conditions  = @{
    users        = @{ includeUsers = @("All"); excludeGroups = @("<breakglass-group-id>") }
    applications = @{ includeApplications = @("All") }
    platforms    = @{ includePlatforms = @("iOS","android") }
  }
  grantControls = @{ operator = "OR"
    builtInControls = @("compliantDevice","compliantApplication") }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $policy
```

4. **App protection for BYOD:** require app PIN, encrypt app data, block backup to personal cloud, restrict cut/copy/paste and "save as" to managed apps, and block access on jailbroken/rooted devices; set offline wipe thresholds.
5. **Android hardening:** use work profile or fully managed mode, disallow unknown sources in the work profile, enforce Play Protect, and require a minimum security patch level.
6. **iOS hardening:** supervised mode for corporate devices, managed open-in restrictions, Activation Lock management through MDM, and Lost Mode availability.
7. **Mobile Threat Defense:** integrate an MTD product with MDM so detected malware, risky networks or OS compromise flips compliance state.
8. **Lifecycle automation:** retire devices not checked in for 30–90 days; trigger selective wipe (MAM) or retire/wipe (MDM) from HR offboarding; publish a lost-device self-service flow and SLA.
9. **Exclusions governance:** only break-glass accounts excluded; any other exception time-bound with owner and expiry.

### Phase 3 — Roll out

- **Pilot:** IT and security staff first; conditional access in report-only mode to quantify impact.
- **Broad:** communicate timelines, provide enrolment guides and helpdesk capacity; enforce per department with grace periods.
- **Enforce:** switch policies to on; block legacy and unmanaged access; lower grace periods.
- **Compatibility risks:** users with unsupported old devices, native mail apps losing access, privacy concerns over BYOD enrolment (prefer app protection or work profile), and lock-outs during travel. **Rollback:** keep report-only versions of policies and a documented exception process; break-glass accounts monitored.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Device and sign-in baseline | Endpoint / mobility team | S |
| Compliance and app protection policies | Endpoint / mobility team | M |
| Conditional access design and rollout | Identity team | M |
| MTD integration | Security engineering | M |
| Offboarding and lost-device automation | IT operations / HR systems | M |
| User communication and helpdesk | IT service desk / comms | M |

## 7. Verification and testing

- **Policy test:** a test account on an unenrolled phone with a native mail client is blocked; the same account in an approved app with app protection succeeds.
- **Report-only analysis:** review conditional access insights for the policy and confirm expected success/failure counts before enforcing.
- **Compliance checks:** a test device below minimum OS or without a passcode becomes non-compliant within the grace period and loses access.
- **Data boundary test:** copying text from a managed app to a personal app and saving attachments to personal storage are blocked.
- **Wipe test:** selective wipe removes corporate data from a BYOD test device within the target SLA; full wipe works on a corporate test device.
- **Audit:** quarterly export confirms no stale devices beyond threshold and no expired exclusions.

## 8. Detection and monitoring

**Log sources:** identity provider sign-in logs (device details, compliance flag), MDM audit and compliance logs, MTD alerts, HR offboarding events.

**Key signals:**
- Successful sign-ins from mobile platforms where the device is neither managed nor compliant.
- Spikes in jailbreak/root or MTD high-risk detections.
- Changes to compliance or conditional access policies and exclusion groups.
- Devices of departed employees still checking in or accessing data.

```kql
// Microsoft Sentinel / Entra ID sign-in logs
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == 0
| extend os = tostring(DeviceDetail.operatingSystem),
         compliant = tostring(DeviceDetail.isCompliant),
         managed = tostring(DeviceDetail.isManaged)
| where os has_any ("iOS", "Android") and compliant != "true" and managed != "true"
| summarize signins = count(), apps = make_set(AppDisplayName) by UserPrincipalName, os, ClientAppUsed
| order by signins desc
```

**Expected false positives:** approved-app access under app protection (device not managed by design), newly enrolled devices before first compliance evaluation, and break-glass accounts.

## 9. Incident response playbook

1. **Triage:** identify the device (user, ownership, compliance state, last check-in) and the trigger (loss report, MTD alert, departed employee, suspicious sign-in).
2. **Contain:** revoke the user's sessions and refresh tokens; mark device non-compliant or block it; enable Lost Mode on supervised iOS devices.
3. **Scope:** review sign-in and data-access logs (mail, file downloads) from that device since the suspected compromise.
4. **Eradicate:** issue selective wipe (BYOD) or full wipe (corporate); remove device certificates and VPN profiles; reset credentials if exposure is likely.
5. **Recover:** re-enrol a clean or replacement device; restore access after compliance passes.
6. **Lessons learned:** close the policy gap (exclusion, missing platform, stale-device threshold); update loss and offboarding procedures; evaluate breach-notification duties if personal data was on the device.

## 10. Implementation checklist

- [ ] Mobile sign-in baseline by managed/compliant state completed
- [ ] Ownership models defined (corporate supervised/fully managed, BYOD work profile or MAM)
- [ ] Compliance policies: passcode, encryption, minimum OS/patch, root/jailbreak block
- [ ] Conditional access requires compliant device or protected app on iOS and Android
- [ ] Legacy authentication blocked
- [ ] App protection prevents data leakage to personal apps and cloud
- [ ] Unknown sources blocked in work profile; Play Protect enforced
- [ ] MTD integrated with compliance state
- [ ] Stale-device cleanup and offboarding wipe automated
- [ ] Lost-device process with SLA published and tested
- [ ] Exclusions limited to break-glass, others time-bound and reviewed
- [ ] Alerts on non-compliant mobile sign-ins and policy changes

## 11. References

- NIST SP 800-124 Rev. 2 — Guidelines for Managing the Security of Mobile Devices in the Enterprise
- NIST SP 1800-21 — Mobile Device Security: Corporate-Owned Personally-Enabled (COPE)
- NIST SP 1800-22 — Mobile Device Security: Bring Your Own Device (BYOD)
- CIS Benchmarks for Apple iOS/iPadOS and Google Android
- Microsoft Intune documentation — compliance policies and app protection policies; Microsoft Entra Conditional Access documentation
- Apple Platform Deployment guide — Automated Device Enrollment, supervision, User Enrollment
- Android Enterprise documentation — work profile, fully managed devices, zero-touch enrollment
- OWASP Mobile Top 10 2024
