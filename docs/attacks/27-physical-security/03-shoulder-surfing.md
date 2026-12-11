# Shoulder surfing

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Unattended unlocked workstations](08-unattended-unlocked-workstations.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Weak password policy](../09-authentication-session/19-weak-password-policy.md), [Keylogger](../11-malware-endpoint/05-keylogger.md), [Insecure biometric and local authentication](../20-mobile/08-insecure-biometric-and-local-authentication.md)
> **Standards:** CAPEC-508 Shoulder Surfing / NIST SP 800-53 PE-5 / ISO/IEC 27001:2022 A.7.7, A.6.7

## 1. Summary

Shoulder surfing is observing someone's screen, keyboard, phone or paperwork to capture passwords, PINs, one-time codes or sensitive data, either in person or through cameras and video calls. It is low-tech and hard to detect, and is most damaging when a single observed secret, such as a password or device PIN, is enough to sign in. The control that matters most is making observed secrets insufficient: phishing-resistant MFA and device-bound authentication (FIDO2/passkeys, Windows Hello, smart cards), backed by privacy screens, screen-lock and clear-screen habits in public and shared spaces.

## 2. How the attack works

Whenever a secret is entered or displayed where others can see it, it can be captured. The observer may be next to the victim, behind them in a queue or open-plan office, across a train carriage, or remote: a camera with zoom, CCTV footage, a video-conference screen share, or a photo posted online that shows a monitor or whiteboard.

Common variants:
- **Credential observation.** Watching a password or device PIN being typed. Phone PINs and unlock patterns are especially exposed in public, and an observed phone PIN combined with theft of the phone can unlock the device and its stored accounts.
- **Screen content observation.** Reading customer data, financial information, emails or chat on laptops in cafés, airports and trains.
- **One-time code capture.** Reading an SMS or authenticator code from a lock-screen notification.
- **Recorded observation.** CCTV or a hidden camera pointed at keypads (door PIN pads, ATMs, payment terminals) or reception desks.
- **Virtual shoulder surfing.** Screen sharing that reveals password managers, notifications, or internal tabs; photos and videos taken in offices that show screens and whiteboards.

Why it matters: knowledge factors (passwords, PINs) are the weakest link because they can be copied by sight; when MFA relies on codes that are also visible, it can be observed too. The root causes are reliance on reusable knowledge-based secrets, work in public spaces without privacy measures, and notification settings that show secrets on locked screens.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Observer near user or via camera or screen share"] --> B["Secret or data entered or displayed"]
    B --> C["Secret captured"]
    C --> D["Device stolen or remote sign-in attempted"]
    D --> E["Account or device access"]
    E --> F["Data theft or fraud"]
    PS["Privacy screens and seating guidance"] -.blocks.-> A
    LS["Hide lock-screen notification content"] -.blocks.-> B
    MK["Input masking and keypad shields"] -.blocks.-> B
    PR["Phishing-resistant MFA and passkeys"] -.blocks.-> D
    DB["Device-bound credentials and strong device unlock"] -.blocks.-> E
    D --> D1["Detect: sign-in from unfamiliar device or location"]
    E --> D2["Detect: lost device report soon after access"]
```

## 4. Threat model

- **Preconditions:** a reusable secret or sensitive data is visible to an observer; that secret alone grants access, or is combined with an obtainable item such as a stolen device.
- **Assets at risk / impact:** account passwords, device PINs, door PINs, payment PINs, OTPs, customer data and confidential business information visible on screen.
- **Affected environments:** remote and hybrid workers in public places, open-plan offices, reception and call-center desks, retail and banking counters, conference rooms with displays, video calls.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Phishing-resistant MFA (FIDO2/passkeys, smart cards, Windows Hello for Business) | Prevent | P1 |
| Device | Biometric or long PIN unlock; hide sensitive notification content on lock screen | Prevent | P1 |
| Endpoint | Privacy filters for mobile workers and exposed desks | Prevent | P2 |
| Endpoint | Short screen-lock timeout and lock-on-leave habit | Prevent | P1 |
| App | Mask secrets, avoid displaying full PAN/SSN, reveal-on-demand | Prevent | P2 |
| Facility | Desk and screen orientation away from windows and walkways; keypad shields | Prevent | P3 |
| Collaboration | Share a window not the whole screen; enable do-not-disturb when presenting | Prevent | P2 |
| User | Awareness training on public working and travel | Prevent | P2 |
| Monitoring | Risk-based sign-in alerts for unfamiliar devices | Detect | P2 |
| Response | Credential reset and device lock playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify roles that regularly work in public or handle sensitive data on screen (sales, executives, support, finance, travelling engineers).
- Check which accounts still rely on password-only or SMS/OTP MFA.
- Review mobile and desktop notification policies: do lock screens show message previews and codes?
- Walk office floors and reception areas to find screens visible from windows, corridors or public areas.
- Review collaboration-tool defaults for screen sharing and notifications.

### Phase 2 — Implement

1. **Make observed passwords useless.** Roll out phishing-resistant MFA and passkeys, and Windows Hello for Business or platform SSO so sign-in uses a device-bound key unlocked locally. Prioritize mobile and travelling staff.
2. **Harden lock-screen content.** Through MDM, hide notification content on locked devices. For Windows, hide notification content on the lock screen via the policy "Turn off toast notifications on the lock screen":

```powershell
# Per-user policy equivalent of the GPO setting (User Configuration >
# Administrative Templates > Start Menu and Taskbar > Notifications)
$path = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'
New-Item -Path $path -Force | Out-Null
Set-ItemProperty -Path $path -Name 'NoToastApplicationNotificationOnLockScreen' -Value 1 -Type DWord
```

3. **Strong device unlock.** Require at least a 6-digit PIN or alphanumeric passcode with biometric unlock on phones, so the PIN is typed less often in public.
4. **Privacy filters.** Issue privacy filters or laptops with built-in privacy screens to mobile workers and to staff in exposed seats.
5. **Mask in applications.** Mask passwords and PINs by default, show only the last digits of card or ID numbers, and require an explicit reveal action that is logged for highly sensitive fields:

```html
<!-- Masked by default; reveal is a deliberate user action -->
<label for="pin">PIN</label>
<input id="pin" type="password" inputmode="numeric" autocomplete="one-time-code">
<span class="pan">Card ending 4821</span>
```

6. **Facility layout.** Orient screens away from windows and corridors; add keypad shrouds to door PIN pads and payment terminals; check CCTV fields of view do not capture keypads or screens.
7. **Collaboration hygiene.** Train staff to share a single window, enable focus or do-not-disturb mode when presenting, and close password managers before sharing.
8. **Training.** Brief travellers: sit with back to a wall, avoid sensitive calls in public, lock the screen whenever away.

### Phase 3 — Roll out

- **Pilot:** executives and sales teams with passkeys, privacy filters and notification policies.
- **Broad:** all staff MDM notification policy and screen-lock settings; passkeys for all.
- **Enforce:** conditional access requiring phishing-resistant MFA for sensitive apps.
- **Compatibility risks:** hidden notifications reduce convenience; privacy filters reduce viewing angles for legitimate collaboration. **Rollback:** notification policy can be scoped per group; keep privacy filters optional at desks not exposed to public view.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Phishing-resistant MFA rollout | IAM team | L |
| MDM notification and unlock policies | Endpoint / mobility team | S |
| Privacy filters procurement | IT procurement | S |
| App masking changes | Application developers | M |
| Facility layout review | Facilities / physical security | S |
| Awareness content | Security awareness team | S |

## 7. Verification and testing

- **Policy compliance:** MDM reports show the lock-screen notification restriction and passcode policy applied to all managed devices.
- **Authentication:** sign-in logs show the share of sign-ins using phishing-resistant methods; target 100 percent for privileged and sensitive apps.
- **Application tests:** UI tests assert sensitive fields render masked and reveal actions are logged.
- **Walkthrough:** an authorized office walkthrough confirms no sensitive screens are visible from public areas and keypads are shielded.
- **Awareness:** spot checks during travel-heavy periods or simulated scenarios in training.

## 8. Detection and monitoring

**Log sources:** identity provider sign-in logs, MDM device inventory, lost-device reports, door PIN-pad access logs.

**Key signals:**
- Successful password authentication from a device or location never seen for the user, especially soon after travel.
- Door PIN used without the associated badge pattern, or at unusual hours.
- A lost or stolen device report shortly after unusual account activity.

```kql
// Microsoft Entra ID sign-in logs: successful password-only sign-ins from unmanaged devices
SigninLogs
| where ResultType == 0
| where AuthenticationRequirement == "singleFactorAuthentication"
| where tostring(DeviceDetail.isManaged) != "true"
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName
```

**Expected false positives:** new devices during legitimate refresh, travel, personal devices allowed by policy for low-risk apps.

## 9. Incident response playbook

1. **Triage:** take the report (user suspects observation, or anomalous sign-in), identify which secret or data was exposed.
2. **Contain:** reset the password or PIN, revoke sessions and refresh tokens, and lock or wipe the device if it was also stolen.
3. **Scope:** review sign-ins and activity for the account since the suspected exposure.
4. **Eradicate:** remove any attacker-registered MFA methods or devices.
5. **Recover:** move the user to phishing-resistant MFA if not already; reissue door PINs if exposed.
6. **Lessons learned:** update travel and public-working guidance, and add the location type to awareness training.

## 10. Implementation checklist

- [ ] Phishing-resistant MFA or passkeys for all users, enforced for sensitive apps
- [ ] Lock-screen notification content hidden on managed phones and PCs
- [ ] Device unlock requires a strong PIN or passcode plus biometric
- [ ] Privacy filters issued to mobile and exposed-seat staff
- [ ] Applications mask secrets and partial identifiers by default
- [ ] Screens oriented away from public view; keypads shielded
- [ ] Screen-sharing and presenting guidance published
- [ ] Sign-in anomaly alerts for unfamiliar devices
- [ ] Credential reset and device lock playbook in place
- [ ] Travel and public-working awareness training delivered

## 11. References

- MITRE CAPEC-508 Shoulder Surfing
- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management
- NIST SP 800-53 Rev. 5 — PE-5 Access Control for Output Devices, AC-11 Device Lock
- ISO/IEC 27001:2022 Annex A 7.7 Clear desk and clear screen, 6.7 Remote working
- CISA guidance on implementing phishing-resistant MFA
- Microsoft documentation — Windows Hello for Business and notification Group Policy settings
