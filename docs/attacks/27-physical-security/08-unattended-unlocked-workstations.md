# Unattended unlocked workstations

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Shoulder surfing](03-shoulder-surfing.md), [BadUSB malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md), [Insider threat](../17-other/03-insider-threat.md), [DMA attacks](../04-firmware-hardware/05-dma-attacks.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Lost or stolen devices](05-lost-or-stolen-devices.md)
> **Standards:** CWE-1263 / NIST SP 800-53 AC-11, AC-12 / ISO/IEC 27001:2022 A.7.7, A.8.1 / CIS Benchmarks screen-lock settings

## 1. Summary

An unattended unlocked workstation is a computer left signed in and unlocked while its user is away, giving anyone nearby the user's full access: email, files, internal apps, saved browser sessions and any admin rights. It takes seconds to exploit, for example by sending a message as the user, copying files, or plugging in a malicious USB device, and the resulting actions are logged under the legitimate user's name. The control that matters most is enforced automatic locking (a short inactivity timeout set by policy) combined with fast, low-friction unlock such as Windows Hello, smart cards or security keys, so users accept locking and lock by habit when they stand up.

## 2. How the attack works

Operating systems keep a signed-in session fully usable until it is locked. If no one locks it and the inactivity timer is long or disabled, anyone who reaches the keyboard acts as the user. In shared offices, hospitals, labs, retail counters and home offices with family members, this is a common and low-skill route to misuse.

What a passer-by or insider can do in a short window:
- **Act as the user.** Send email or chat messages, approve requests, change settings, or access sensitive records, all attributed to the user.
- **Exfiltrate data.** Copy files to removable media or cloud storage, photograph the screen, or export data from open applications.
- **Steal sessions.** Browsers hold signed-in sessions to SaaS apps; tokens and cookies can be exported or the session used directly.
- **Plant persistence.** Run a command, install software (especially if the user is a local admin), or connect a malicious USB device that types commands while the session is unlocked.
- **Privileged consoles.** Admin workstations, jump hosts and remote desktop sessions left open provide high-value access.

Why it matters: the access is authenticated, so MFA and perimeter controls do not help, and logs show the legitimate user. The root causes are long or disabled screen-lock timeouts, friction at unlock that leads users to disable locking, shared logins on kiosks, and missing awareness.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User leaves workstation unlocked"] --> B["Another person reaches the keyboard"]
    B --> C["Actions as the user"]
    C --> D["Data copied or messages sent"]
    C --> E["USB device or software introduced"]
    D --> F["Data loss and misattributed actions"]
    E --> F
    TO["Policy inactivity timeout"] -.blocks.-> B
    PL["Proximity lock and smart card removal lock"] -.blocks.-> B
    FU["Fast unlock with Hello, smart card or key"] -.blocks.-> A
    USB["Device control for USB storage and HID"] -.blocks.-> E
    LA["No local admin rights"] -.blocks.-> E
    C --> D1["Detect: activity during user's badge-out time"]
    E --> D2["Detect: new USB device events"]
```

## 4. Threat model

- **Preconditions:** a signed-in session left unlocked; long or user-controllable inactivity timeout; physical proximity of another person; optionally local admin rights and permissive USB policy.
- **Assets at risk / impact:** everything the user can access; integrity of audit trails (actions attributed to the user); endpoint integrity if software or devices are introduced.
- **Affected environments:** Windows, macOS and Linux desktops and laptops; shared clinical and retail workstations; admin and jump hosts; remote desktop and VDI sessions left open on client machines.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint policy | Inactivity lock at 15 minutes or less (5 for sensitive roles), not user-changeable | Prevent | P1 |
| Endpoint policy | Lock on smart card removal; Dynamic Lock or proximity badge tap-out | Prevent | P2 |
| Identity | Fast unlock: Windows Hello for Business, Touch ID, smart cards, FIDO2 keys | Prevent | P1 |
| Shared stations | Fast user switching or tap-in/tap-out for clinical and retail kiosks | Prevent | P2 |
| Endpoint | No local admin; device control for USB storage and new HID devices | Prevent | P1 |
| Remote sessions | RDP/VDI idle and disconnect timeouts | Prevent | P2 |
| User | Lock-on-leave habit (Win+L, Ctrl+Cmd+Q) and awareness | Prevent | P2 |
| Monitoring | Audit lock/unlock events; correlate with badge-out | Detect | P3 |
| Response | Misuse investigation playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Report current screen-lock settings per platform from MDM or Group Policy results; identify devices where the timeout is disabled or user-controlled.
- Identify shared or kiosk workstations and how users sign in and out.
- Check local admin rights and removable-device policy coverage.
- Run an authorized clean-desk and screen-lock walkthrough after hours and count unlocked screens per area.

### Phase 2 — Implement

1. **Windows inactivity lock.** Set "Interactive logon: Machine inactivity limit" (Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options) to 900 seconds or less. Registry equivalent:

```powershell
$p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty -Path $p -Name 'InactivityTimeoutSecs' -Value 900 -Type DWord
# Lock on smart card removal: 1 = lock workstation, 2 = force logoff
$w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $w -Name 'ScRemoveOption' -Value '1' -Type String
Set-Service -Name SCPolicySvc -StartupType Automatic
Start-Service -Name SCPolicySvc
```

2. **macOS.** Deploy a configuration profile with the screensaver idle time (`idleTime` in `com.apple.screensaver`) and require a password immediately (`askForPassword` true, `askForPasswordDelay` 0). Example payload excerpt:

```xml
<dict>
  <key>PayloadType</key><string>com.apple.screensaver</string>
  <key>idleTime</key><integer>600</integer>
  <key>askForPassword</key><true/>
  <key>askForPasswordDelay</key><integer>0</integer>
</dict>
```

3. **Linux (GNOME).** Set and lock the values with dconf:

```ini
# /etc/dconf/db/local.d/00-screensaver
[org/gnome/desktop/session]
idle-delay=uint32 600
[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
# /etc/dconf/db/local.d/locks/screensaver lists these keys, then run: dconf update
```

4. **Fast unlock.** Deploy Windows Hello for Business, Touch ID, smart cards or FIDO2 keys so unlocking takes a second; this is what makes short timeouts acceptable.
5. **Proximity locking.** Use Windows Dynamic Lock (paired phone) or badge tap-out readers on shared stations where supported; for clinical environments use tap-in/tap-out single sign-on solutions with short idle timeouts.
6. **Remote sessions.** Set RDP/VDI idle limits (for example the Group Policy "Set time limit for active but idle Remote Desktop Services sessions") and lock the local client too.
7. **Reduce blast radius.** Remove local admin rights; block unapproved USB storage and alert on new keyboard-class devices via EDR or device control.
8. **Habit.** Teach Win+L and Ctrl+Cmd+Q; use friendly peer reminders rather than punitive "pranks" on unlocked machines.

### Phase 3 — Roll out

- **Pilot:** one department with 10-minute lock and fast unlock; collect feedback.
- **Broad:** apply policy to all managed endpoints by platform.
- **Enforce:** settings locked against user changes; compliance policy marks devices non-compliant if the lock setting is missing.
- **Compatibility risks:** presentation and monitoring displays, lab instruments and control-room screens; handle with dedicated, locked-down kiosk accounts rather than disabling locks broadly. **Rollback:** scoped exception groups with expiry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Screen-lock policies per platform | Endpoint team | S |
| Fast unlock rollout | IAM / endpoint team | M |
| Shared workstation sign-in model | Endpoint team / business owners | M |
| Local admin removal and device control | Endpoint security team | M |
| Awareness and walkthroughs | Security awareness team | S |

## 7. Verification and testing

- **Windows:** `Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' InactivityTimeoutSecs` returns 900 or less; `gpresult /h` confirms the source GPO.
- **macOS:** `profiles show -type configuration` lists the screensaver payload; verify idle locking on a test device.
- **Linux:** `gsettings get org.gnome.desktop.session idle-delay` returns the configured value and the key is not writable by the user (`gsettings writable` returns false).
- **Compliance:** MDM compliance report shows 100 percent of devices with the lock policy applied.
- **Walkthrough:** repeat the after-hours walkthrough; unlocked screens should trend to zero.
- **USB control:** connecting an unapproved test storage device is blocked and logged.

## 8. Detection and monitoring

**Log sources:** Windows Security log with "Audit Other Logon/Logoff Events" enabled (event IDs 4800 workstation locked, 4801 workstation unlocked, 4802 and 4803 screen saver invoked and dismissed), EDR process and device telemetry, PACS badge events, DLP logs.

**Key signals:**
- Interactive activity on a workstation while the user has badged out of the building.
- Long periods with no 4800 lock events on a device during the working day (lock habit not happening).
- New USB storage or HID devices connected followed by bulk file copy.

```kql
// Defender for Endpoint: new USB HID/keyboard or storage devices on endpoints
DeviceEvents
| where ActionType in ("PnpDeviceConnected", "UsbDriveMounted")
| extend Info = parse_json(AdditionalFields)
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType,
          ClassName = tostring(Info.ClassName), DeviceDescription = tostring(Info.DeviceDescription)
| where ActionType == "UsbDriveMounted" or ClassName in ("Keyboard", "HIDClass")
```

**Expected false positives:** users working remotely on the same device via VPN while badged out, new peripherals at desk moves, docking stations enumerating keyboards.

## 9. Incident response playbook

1. **Triage:** gather the report or alert; identify the device, user and time window; check badge records and CCTV for who was at the desk.
2. **Contain:** lock the session remotely or disable the account temporarily if misuse is ongoing; isolate the device with EDR if a device or software was introduced.
3. **Scope:** review email sent, files accessed or copied, approvals made and processes run during the window.
4. **Eradicate:** remove any installed software or persistence; reset credentials and revoke sessions if tokens may have been exported.
5. **Recover:** reverse unauthorized actions (recall or correct messages, revert approvals) and inform affected parties.
6. **Lessons learned:** tighten timeouts for that group, deploy proximity lock, and reinforce awareness; treat as an insider case if intentional misuse is confirmed.

## 10. Implementation checklist

- [ ] Windows `InactivityTimeoutSecs` set to 900 or less via GPO or MDM
- [ ] macOS screensaver profile with immediate password requirement
- [ ] Linux dconf idle-delay and lock-enabled settings locked
- [ ] Smart card removal locks the workstation where smart cards are used
- [ ] Fast unlock (Hello, Touch ID, smart card, FIDO2) deployed
- [ ] Shared stations use tap-in/tap-out or fast user switching
- [ ] RDP/VDI idle timeouts configured
- [ ] Local admin rights removed; USB storage and new HID devices controlled
- [ ] Audit of 4800/4801 events enabled and forwarded
- [ ] Periodic screen-lock walkthroughs with tracked results

## 11. References

- NIST SP 800-53 Rev. 5 — AC-11 Device Lock, AC-12 Session Termination
- ISO/IEC 27001:2022 Annex A 7.7 Clear desk and clear screen, 8.1 User endpoint devices
- CIS Benchmarks for Microsoft Windows, Apple macOS and Linux distributions (screen lock and inactivity sections)
- Microsoft documentation — Interactive logon: Machine inactivity limit; Interactive logon: Smart card removal behavior
- Microsoft documentation — Audit Other Logon/Logoff Events (events 4800–4803)
- Apple Platform Deployment — Screen Saver payload settings
- GNOME System Administration Guide — locking down screen settings
