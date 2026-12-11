# Lost or stolen devices

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Mobile device management gaps](../20-mobile/10-mobile-device-management-gaps.md), [Insecure local data storage](../20-mobile/01-insecure-local-data-storage.md), [Evil maid attack](../04-firmware-hardware/09-evil-maid-attack.md), [Cold boot attacks](../04-firmware-hardware/06-cold-boot-attacks.md), [Pass-the-cookie](../09-authentication-session/17-pass-the-cookie.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md)
> **Standards:** CAPEC-507 Physical Theft / CWE-311 / NIST SP 800-111 / NIST SP 800-53 SC-28, MP-5 / ISO/IEC 27001:2022 A.8.1, A.7.9

## 1. Summary

Laptops, phones, tablets, USB drives and backup media are regularly lost in transit or stolen from cars, homes and offices. Whoever ends up holding the device may be able to read stored data, reuse cached credentials and signed-in sessions, or reach the corporate network. Most losses are opportunistic, but each one can become a reportable breach if the data was readable. The control that matters most is full-disk encryption with pre-boot or hardware-bound protection on every device, combined with central management so the device can be located, locked, wiped and have its tokens and certificates revoked quickly.

## 2. How the attack works

A device leaves the organization's control. The thief may be after the hardware or after the data. Either way, what they can get depends on how the device is protected at rest and which credentials it holds.

Exposure paths:
- **Unencrypted storage.** If the disk is not encrypted, removing it and attaching it to another computer exposes all files, browser profiles, email caches and stored secrets.
- **Weakly protected encryption.** Encryption that unlocks automatically at boot without user input (for example TPM-only BitLocker) relies on the operating system login screen and on hardware security; specialized attacks against memory or the TPM bus, or a device stolen while asleep, can lower that barrier.
- **Awake or sleeping devices.** A laptop stolen while unlocked or in sleep has encryption keys in memory; a phone with a weak passcode can be unlocked by guessing or observation.
- **Cached sessions and tokens.** Browsers, email clients, chat apps and cloud sync clients keep refresh tokens and cookies that grant access without a password, often bypassing MFA.
- **Device trust.** A managed, compliant device may itself satisfy conditional-access rules, VPN machine certificates and Wi-Fi certificates, so the device is a key to the network.
- **Removable media.** Unencrypted USB drives and backup disks carry bulk data with no protection at all.

Why it matters: device loss is one of the most frequent causes of reported data breaches, and regulators often treat encryption as the factor that decides whether a loss must be notified. The root causes are unmanaged or partly managed devices, encryption gaps, slow reporting, and identity systems that keep trusting a device after it is reported lost.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Device lost or stolen"] --> B["Holder attempts access"]
    B --> C["Disk or memory data read"]
    B --> D["Cached sessions and device trust reused"]
    C --> E["Data breach"]
    D --> F["Account and network access"]
    FDE["Full-disk encryption with pre-boot PIN or strong passcode"] -.blocks.-> C
    HIB["Hibernate instead of sleep and lock on lid close"] -.blocks.-> C
    MDM["MDM remote lock and wipe"] -.blocks.-> C
    REV["Revoke tokens, certificates and device object"] -.blocks.-> D
    USB["Encrypted removable media only"] -.blocks.-> E
    A --> D1["Detect: user report or device not seen"]
    D --> D2["Detect: activity from device after loss report"]
```

## 4. Threat model

- **Preconditions:** a device holding corporate data or credentials leaves controlled custody; storage is unencrypted or weakly protected, or the device is unlocked or asleep; sessions and device certificates remain valid after the loss.
- **Assets at risk / impact:** locally stored documents, email and chat caches, source code, credentials and tokens, VPN and Wi-Fi certificates; regulatory notification and fines; follow-on account compromise.
- **Affected environments:** Windows, macOS and Linux laptops; iOS and Android phones and tablets; USB drives and external disks; field devices and point-of-sale terminals.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Device | Full-disk encryption (BitLocker, FileVault, LUKS, native mobile encryption) | Prevent | P1 |
| Device | Pre-boot authentication (BitLocker TPM+PIN) for high-risk roles | Prevent | P2 |
| Device | Strong passcode, auto-lock and wipe after failed attempts | Prevent | P1 |
| Device | Hibernate or shut down when travelling; disable sleep with keys resident where feasible | Prevent | P3 |
| Management | MDM enrollment with remote lock, locate and wipe | Respond | P1 |
| Management | Recovery keys escrowed centrally | Respond | P1 |
| Identity | Revoke refresh tokens and sessions; disable the device object | Respond | P1 |
| Identity | Token protection / device-bound sessions where supported | Prevent | P2 |
| Media | Block or encrypt removable storage (BitLocker To Go) | Prevent | P2 |
| Process | 24x7 loss reporting channel with SLA | Respond | P1 |
| Monitoring | Alerts on activity from devices reported lost | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Reconcile asset inventory with MDM enrollment; list devices that are unmanaged or not reporting.
- Report encryption status per device: BitLocker protection status, FileVault status, Android and iOS encryption compliance, LUKS on Linux.
- Check that recovery keys are escrowed for every encrypted device.
- Review the lost-device process: how users report, who acts, and how long revocation takes end to end.
- Identify roles carrying the most sensitive data (executives, engineers with source, HR, finance) for stronger controls.

### Phase 2 — Implement

1. **Enforce encryption by policy.** Use MDM compliance policies requiring encryption, and block access to corporate resources from non-compliant devices through conditional access.
2. **BitLocker with escrow and optional PIN.** Example to enable BitLocker with a TPM+PIN protector and back up the recovery password to Microsoft Entra ID:

```powershell
$pin = Read-Host -AsSecureString "Startup PIN"
Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 `
  -TpmAndPinProtector -Pin $pin -UsedSpaceOnly
Add-BitLockerKeyProtector -MountPoint 'C:' -RecoveryPasswordProtector
$kp = (Get-BitLockerVolume -MountPoint 'C:').KeyProtector |
      Where-Object KeyProtectorType -eq 'RecoveryPassword'
BackupToAAD-BitLockerKeyProtector -MountPoint 'C:' -KeyProtectorId $kp.KeyProtectorId
```

   Allowing a startup PIN requires the Group Policy "Require additional authentication at startup" to be enabled.
3. **FileVault on macOS** via an MDM configuration profile (FileVault payload) with the personal recovery key escrowed to the MDM. Verify with `fdesetup status`.
4. **Mobile devices.** Require a 6-digit or longer passcode, auto-lock at 5 minutes or less, and wipe after a set number of failed attempts; for BYOD, use app protection policies so corporate data can be selectively wiped.
5. **Removable media.** Block write access to unencrypted removable drives (BitLocker policy "Deny write access to removable drives not protected by BitLocker") or block removable storage for roles that do not need it.
6. **Revocation runbook.** Script the steps the service desk runs on a loss report: revoke sessions, disable the device object, remote lock/wipe, and revoke device certificates.

```powershell
# Microsoft Graph PowerShell; requires appropriate admin scopes
Connect-MgGraph -Scopes 'User.RevokeSessions.All','Directory.AccessAsUser.All'
Revoke-MgUserSignInSession -UserId $upn
$dev = Get-MgDevice -Filter "displayName eq '$deviceName'"
Update-MgDevice -DeviceId $dev.Id -BodyParameter @{ accountEnabled = $false }
# Then issue remote lock or wipe from the MDM console or its API,
# and revoke the device's VPN and Wi-Fi certificates in the CA.
```

7. **Reduce standing data.** Prefer cloud storage with sync limits over large local copies; enable browser and app session timeouts for sensitive apps.
8. **Travel guidance.** Shut down or hibernate laptops before travel, never leave devices visible in cars, use loaner devices for high-risk destinations.

### Phase 3 — Roll out

- **Pilot:** encryption enforcement and PIN for one high-risk group; measure helpdesk recovery-key requests.
- **Broad:** compliance policies for all platforms with a grace period and user notifications.
- **Enforce:** conditional access blocks non-compliant devices; quarterly reports on encryption and escrow coverage.
- **Compatibility risks:** pre-boot PIN breaks unattended remote reboots and some patch workflows; removable-media blocks affect field teams. **Rollback:** scope policies by group and keep exception groups with expiry dates.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| MDM enrollment coverage | Endpoint / mobility team | M |
| Encryption and escrow policies | Endpoint team | M |
| Conditional access compliance gate | IAM team | S |
| Loss reporting and revocation runbook | Service desk / IAM | S |
| Removable media policy | Endpoint team | S |
| Breach assessment process | Privacy / legal | S |

## 7. Verification and testing

- **Encryption coverage:** MDM and `manage-bde -status` / `Get-BitLockerVolume` (Windows), `fdesetup status` (macOS) and `lsblk -f` or `cryptsetup status` (Linux) show encryption on all fixed drives; compliance reports show 100 percent of active devices.
- **Escrow:** sample devices and confirm their recovery key can be retrieved by authorized staff.
- **Runbook drill:** report a test device as lost; time the steps until sessions are revoked, the device is locked or wiped, and access from it is refused.
- **Conditional access:** confirm an unencrypted test device is blocked from corporate apps.
- **Removable media:** confirm writes to an unencrypted test USB drive are blocked where policy applies.

## 8. Detection and monitoring

**Log sources:** MDM device inventory and last check-in, identity provider sign-in logs, VPN logs, service desk loss tickets, EDR telemetry.

**Key signals:**
- Sign-ins or VPN connections from a device after it was reported lost.
- Devices not checked in for an extended period (possible unreported loss).
- Encryption status changing to off, or recovery key retrievals not tied to a ticket.

```kql
// Placeholder watchlist "LostDevices" with columns DeviceId, ReportedTime
let lost = _GetWatchlist('LostDevices') | project DeviceId = tostring(DeviceId), ReportedTime = todatetime(ReportedTime);
SigninLogs
| extend DeviceId = tostring(DeviceDetail.deviceId)
| join kind=inner lost on DeviceId
| where TimeGenerated > ReportedTime
| project TimeGenerated, UserPrincipalName, DeviceId, IPAddress, AppDisplayName, ResultType
```

**Expected false positives:** devices found shortly after reporting, delayed log ingestion, sign-ins by the user from a replacement device that reused the name.

## 9. Incident response playbook

1. **Triage:** record when and where the device was lost, whether it was on, asleep or off, and what data and access it held.
2. **Contain:** run the revocation runbook immediately: revoke sessions, disable the device object, remote lock or wipe, revoke certificates, reset the user's password if credentials may have been stored.
3. **Assess encryption:** confirm from MDM the encryption status at last check-in; this drives the breach decision.
4. **Scope:** review account and network activity from the device after the loss time.
5. **Recover:** provide a replacement device from a standard image; restore data from cloud storage.
6. **Notify and learn:** involve privacy and legal for notification decisions if data was readable; file a police report where required; feed recurring loss patterns into travel guidance.

## 10. Implementation checklist

- [ ] All corporate devices enrolled in MDM
- [ ] Full-disk encryption enforced on every laptop, phone and tablet
- [ ] Recovery keys escrowed and retrieval audited
- [ ] Pre-boot PIN for high-risk roles
- [ ] Strong passcode, auto-lock and failed-attempt wipe on mobiles
- [ ] Conditional access blocks non-compliant devices
- [ ] Removable media blocked or encryption required
- [ ] 24x7 loss reporting channel and revocation runbook
- [ ] Alerts on activity from devices reported lost
- [ ] Quarterly loss-drill and encryption coverage report
- [ ] Breach assessment step tied to encryption status

## 11. References

- NIST SP 800-111 — Guide to Storage Encryption Technologies for End User Devices
- NIST SP 800-124 Rev. 2 — Guidelines for Managing the Security of Mobile Devices in the Enterprise
- NIST SP 800-53 Rev. 5 — SC-28 Protection of Information at Rest, MP-5 Media Transport, AC-19 Access Control for Mobile Devices
- ISO/IEC 27001:2022 Annex A 8.1 User endpoint devices, 7.9 Security of assets off-premises
- CIS Benchmarks for Microsoft Windows, Apple macOS, Apple iOS and Google Android
- Microsoft BitLocker documentation and Apple Platform Deployment guide (FileVault)
- MITRE CAPEC-507 Physical Theft
