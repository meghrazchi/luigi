# Root and console account takeover

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [Long-lived access key compromise](../14-cloud-container/19-long-lived-access-key-compromise.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md)
> **Standards:** CWE-308 / CWE-287 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1556.006 (Modify Authentication Process: Multi-Factor Authentication) / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Every cloud estate has a handful of identities that sit above normal IAM: the AWS account root user, Microsoft Entra Global Administrators and billing account owners, and Google Cloud Identity or Workspace super administrators. They can override or bypass most guardrails, change billing and contact details, and close or recover the account, so taking one over is effectively owning the environment, often with the ability to lock the rightful owner out. Console sessions for any administrator are a second, closely related target, because a hijacked browser session skips the login entirely. The control that matters most is phishing-resistant MFA (FIDO2 security keys or passkeys) on every top-level and admin identity, combined with removing day-to-day use of those identities and protecting their recovery channels, above all the email inbox and domain behind them.

## 2. How the attack works

Top-level identities are authenticated differently from ordinary workload principals: by an email address and password with MFA, and recoverable through email or support processes. Attackers target whichever link is weakest.

In depth:
- **Recovery-channel takeover.** The AWS root user's password can be reset through its email address. If that mailbox is a personal account, a shared inbox without MFA, or on a domain that lapses and can be re-registered, the attacker resets the password. Similar risks exist for Workspace super admin self-recovery via phone or secondary email, and for help-desk-driven MFA resets.
- **Credential phishing and AiTM.** Adversary-in-the-middle phishing kits proxy the real console login, capturing the password and the resulting session cookie; one-time codes and push approvals do not stop this, phishing-resistant methods do.
- **Session theft.** Infostealers lift console session cookies from browser profiles; replaying them grants the session without re-authentication until it expires or is revoked.
- **MFA manipulation.** After initial access, attackers register their own MFA device or passkey on the account, or remove the victim's, to keep access and lock out the owner.
- **Misuse of standing admin.** Administrators who browse email and the web with a permanently privileged identity expose it to every phishing and malware event.
- **Root-only powers.** In AWS some actions need root (changing account settings, closing the account, restoring access to an S3 bucket or SQS queue policy that denies everyone); SCPs do not restrict the management account at all. In Azure, Global Administrators can elevate to User Access Administrator over all subscriptions. In GCP, super admins control the organization resource and every identity in the directory.

Real-world cloud ransomware and extortion cases frequently begin with console access to a highly privileged identity, followed by deletion of backups and changes to account contact details so that the provider's notifications go to the attacker.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Phish, stolen cookie or recovery-email takeover"] --> A2["Sign in as root, Global Admin or super admin"]
    A2 --> A3["Register attacker MFA and change contacts"]
    A3 --> A4["Disable guardrails, delete backups, create persistence"]
    A4 --> A5["Owner locked out, extortion or destruction"]
    C1["FIDO2 or passkey MFA only"] -.blocks.-> A2
    C2["Org-owned recovery mailbox and domain with MFA"] -.blocks.-> A1
    C3["AWS centralized root access - no member root credentials"] -.blocks.-> A2
    C4["Token protection and short admin sessions"] -.blocks.-> A1
    C5["PIM and break-glass with alerting"] -.blocks.-> A4
    D1["Root or break-glass sign-in alert"] -.detects.-> A2
    D2["MFA method and contact change alert"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** a top-level or admin identity authenticates with a phishable factor or has a weak recovery channel; or an admin's browser session can be stolen; or administrators use privileged identities for everyday activity.
- **Assets at risk / impact:** the entire account, tenant or organization, including billing, backups, logs and every resource; possible permanent loss of control and data.
- **Affected environments:** AWS root users of management and member accounts and administrators using the console; Entra Global Administrators, Privileged Role Administrators and Azure billing account owners; Google Cloud Identity / Workspace super admins and Organization Administrators.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | Phishing-resistant MFA (FIDO2/passkey) on root, Global Admin, super admin and all cloud admins | Prevent | P1 |
| AWS | Centralized root access management: remove member-account root credentials | Prevent | P1 |
| Recovery | Root and admin recovery emails on an org-owned, MFA-protected mailbox and a domain with auto-renew and registrar lock | Prevent | P1 |
| Access model | No daily use of top-level identities; PIM / JIT for admin roles | Prevent | P1 |
| Break-glass | Two emergency accounts with FIDO2, sealed credentials, monitored sign-in | Respond | P1 |
| Session | Short admin session lifetime; Conditional Access sign-in frequency; token protection | Prevent | P2 |
| Endpoint | Privileged access workstations or hardened browser profiles for admins | Prevent | P2 |
| Monitoring | Alerts on any root or break-glass sign-in, MFA changes, contact changes | Detect | P1 |
| Help desk | Strong identity verification before admin MFA reset | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: for every account, check `AccountMFAEnabled` and `AccountAccessKeysPresent` (`aws iam get-account-summary`); list root email addresses and who controls each mailbox; check alternate contacts.
- Azure: list permanent and eligible Global Administrators, Privileged Role Administrators and billing account owners; check which authentication methods each has registered; identify emergency access accounts and their exclusions.
- GCP: list super admins in the Admin console and holders of `roles/resourcemanager.organizationAdmin`; check 2-Step Verification enforcement and super admin recovery settings.
- Check domain expiry and registrar lock for every domain used in root or admin email addresses.

```bash
aws iam get-account-summary \
  --query 'SummaryMap.{RootMFA:AccountMFAEnabled,RootKeys:AccountAccessKeysPresent}'
aws organizations list-accounts --query 'Accounts[].[Id,Email,Status]' --output table
aws account get-alternate-contact --alternate-contact-type SECURITY
```

### Phase 2 — Implement

1. **AWS: centralize root access.** Enable centralized root access management from the management account, then delete root credentials in member accounts and use `sts:AssumeRoot` task sessions for the rare root-only actions.

```bash
aws organizations enable-aws-service-access \
  --service-principal iam.amazonaws.com
aws iam enable-organizations-root-credentials-management
aws iam enable-organizations-root-sessions
```

2. **AWS management account root:** register at least two FIDO2 security keys or passkeys (AWS supports multiple MFA devices on root), delete any root access keys, store credentials in a sealed process with dual control, and use an org-owned distribution list as the root email.
3. **Deny root activity in member accounts** with an SCP as defence in depth (does not apply to the management account):

```json
{
  "Sid": "DenyMemberRoot",
  "Effect": "Deny",
  "Action": "*",
  "Resource": "*",
  "Condition": { "StringLike": { "aws:PrincipalArn": "arn:aws:iam::*:root" } }
}
```

4. **Azure: phishing-resistant MFA for admins.** Create a Conditional Access policy targeting directory roles (Global Administrator, Privileged Role Administrator, Security Administrator, and others) requiring the built-in "Phishing-resistant MFA" authentication strength; Microsoft also enforces MFA for Azure portal and admin center sign-ins.
5. **Azure: PIM and break-glass.** Make admin roles eligible-only with approval for Global Administrator; keep two cloud-only emergency access accounts with FIDO2 keys, excluded only from policies that could lock them out, and alert on every sign-in.
6. **GCP: protect super admins.** Use dedicated super admin accounts not used for daily work, enforce 2-Step Verification with security keys only for the super admin group, disable super admin self-recovery where it does not fit your process, and grant day-to-day organization administration through Cloud IAM roles instead.
7. **Session controls.** Set admin sign-in frequency to a few hours in Conditional Access; enable token protection where supported; shorten AWS Identity Center session duration for admin permission sets; use privileged access workstations or dedicated browser profiles without extensions for admin consoles.
8. **Protect recovery channels.** Put root and admin recovery addresses on an org-owned mailbox with phishing-resistant MFA; enable auto-renew and registrar lock on the domain; require manager plus identity verification in help-desk MFA resets for admins.

### Phase 3 — Roll out

- **Pilot:** issue security keys to the cloud platform team; move their admin roles to PIM / Identity Center; enable AWS centralized root management in a test organization.
- **Broad:** extend phishing-resistant MFA to every admin role and billing owner; remove member-account root credentials in waves.
- **Enforce:** Conditional Access in enforce mode after a report-only period; quarterly break-glass test.
- **Compatibility risks:** admins without key-capable devices, scripts relying on interactive admin sign-in, lockout of break-glass accounts. **Rollback:** Conditional Access policies return to report-only; root credentials can be recovered in member accounts via the centralized `AssumeRoot` password-recovery task.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Security key procurement and enrollment | Identity team | M |
| AWS centralized root access and SCP | Cloud platform team | S |
| Conditional Access and PIM configuration | Identity team | M |
| Break-glass procedure and quarterly test | Security operations | S |
| Recovery mailbox and domain hardening | IT operations | S |
| Detections for root, break-glass and MFA changes | Detection engineering | S |

## 7. Verification and testing

- `aws iam get-account-summary` in each member account shows no root access keys; the IAM console's root access management view lists no member accounts with root credentials present.
- AWS Security Hub / CIS controls for root MFA, hardware MFA and root key absence are passing.
- Entra: Conditional Access "What If" for a Global Administrator without a FIDO2 method returns block; sign-in logs show authentication strength satisfied for admin sign-ins.
- GCP: Admin console reports show 100% security-key 2SV for super admins.
- Quarterly break-glass test: sign in with an emergency account, confirm the alert fires within minutes, then reseal.
- Domain check: registrar shows lock and auto-renew on every recovery-email domain.

## 8. Detection and monitoring

- **Log sources:** CloudTrail (`ConsoleLogin`, root activity, `PutAlternateContact`, IAM MFA device events), GuardDuty `Policy:IAMUser/RootCredentialUsage`; Entra `SigninLogs` and `AuditLogs`; Google Workspace login and admin audit logs.
- **Signals:** any root sign-in; any emergency-account sign-in; new MFA device or method on an admin; alternate contact or billing contact changes; admin sign-in from a new device or ASN; session cookie replayed from a different IP and user agent than the one that authenticated.

```kql
// Sentinel: emergency-access and Global Admin sign-ins, plus MFA method changes
let breakGlass = dynamic(["bg-admin-01@contoso.onmicrosoft.com","bg-admin-02@contoso.onmicrosoft.com"]);
union
 (SigninLogs
  | where UserPrincipalName in~ (breakGlass)
  | project TimeGenerated, Kind="BreakGlassSignIn", UserPrincipalName, IPAddress, ResultType),
 (AuditLogs
  | where OperationName in ("User registered security info","User deleted security info",
                            "Admin registered security info")
  | extend UserPrincipalName = tostring(TargetResources[0].userPrincipalName)
  | project TimeGenerated, Kind=OperationName, UserPrincipalName, IPAddress="", ResultType=Result)
```

- **Expected false positives:** planned break-glass tests, legitimate admin key replacements, account-vending changes to contacts; pre-announce tests to the SOC.

## 9. Incident response playbook

1. **Triage:** confirm which top-level identity signed in, from where, with which factor, and what it changed (MFA devices, contacts, billing, IAM, logging, backups).
2. **Contain:** reset the password and remove unknown MFA devices; revoke sessions (Entra "Revoke sessions", Workspace sign-out, AWS deactivate/reset root and revoke role sessions); if locked out, open a provider account-recovery case immediately.
3. **Eradicate:** remove users, roles, keys, apps and federation trusts created during the session; restore alternate contacts and billing details.
4. **Recover:** restore logging and guardrails, verify backups and recover deleted resources; re-enroll legitimate MFA with security keys.
5. **Lessons learned:** identify the entry point (phish, cookie, recovery email, help desk) and close it; review whether the identity needed standing privilege at all.

## 10. Implementation checklist

- [ ] All root, Global Admin, super admin and billing-owner identities inventoried
- [ ] Phishing-resistant MFA enforced on every top-level and admin identity
- [ ] AWS centralized root access enabled; member root credentials removed
- [ ] No root access keys anywhere; management root has two FIDO2 keys
- [ ] SCP denies member-account root actions
- [ ] Admin roles eligible-only via PIM / Identity Center
- [ ] Two monitored emergency access accounts with sealed procedure
- [ ] Recovery mailboxes org-owned with MFA; domains locked and auto-renewing
- [ ] Short admin session lifetime and token protection where supported
- [ ] Alerts on root, break-glass, MFA-method and contact changes
- [ ] Help-desk admin MFA reset requires strong verification
- [ ] Quarterly break-glass test completed

## 11. References

- AWS IAM User Guide — Root user best practices; Centrally manage root access for member accounts
- AWS Organizations — Best practices for the management account
- Microsoft Learn — Manage emergency access accounts in Microsoft Entra ID; Conditional Access authentication strengths; Planning for mandatory Azure MFA
- Microsoft Learn — Securing privileged access (Enterprise access model)
- Google Cloud — Super administrator account best practices
- CIS AWS, Azure and GCP Foundations Benchmarks — root / administrative account sections
- NIST SP 800-63B — authenticator assurance levels (phishing resistance)
- MITRE ATT&CK T1078.004, T1556.006
