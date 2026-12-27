# OAuth device code phishing

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Insufficient session expiration and revocation](../09-authentication-session/24-insufficient-session-expiration-and-revocation.md)
> **Standards:** MITRE ATT&CK T1566 Phishing, T1528 Steal Application Access Token, T1550.001 Use Alternate Authentication Material: Application Access Token / CWE-287 Improper Authentication / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

The OAuth 2.0 device authorization grant (RFC 8628) lets input-constrained devices, such as TVs and command-line tools, sign in by showing a short user code that the user types on a second device. Device code phishing turns this around: the attacker starts the flow, sends the victim the code with a believable pretext, and the victim signs in, including MFA, on the real identity provider page, so the attacker's polling client receives the access and refresh tokens. No credentials are stolen and no fake page is needed, which is why it bypasses phishing training and most MFA. The control that matters most is blocking the device code flow for everyone who does not need it, and binding the rest to compliant devices and named applications.

## 2. How the attack works

In the legitimate flow, a client asks the authorization server for a `device_code` and a short `user_code`, shows the user code and a verification URL, and polls the token endpoint until the user approves. The user authenticates on the provider's real verification page. The token is delivered to whichever client holds the `device_code`, not to the device where the user signed in.

In depth:
- **Attacker-initiated flow.** The attacker requests a device code for a well-known public client (for example a first-party office or CLI client ID that is pre-consented in the tenant), then delivers the user code to the victim by email, chat or a meeting invitation. The victim sees a genuine provider domain and completes sign-in and MFA.
- **Why MFA does not help.** The victim performs MFA on the real page, so password-based and push or OTP MFA are satisfied. Phishing-resistant methods such as passkeys also complete, because the origin is genuine; only policies that look at the device or the flow itself stop it.
- **Token value.** The attacker receives a refresh token. With some providers, refresh tokens from first-party public clients can be exchanged for tokens for other resources (mail, files, directory), and in Microsoft Entra ID can be used to register a device and obtain a primary refresh token (see [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md)).
- **Time pressure.** User codes expire, commonly after about 15 minutes, so campaigns generate codes on demand when the victim clicks a link, or use live chat lures ("join this meeting, enter this code").
- **Builder-side weaknesses.** Applications that implement their own device flow sometimes use long-lived user codes, low-entropy codes without rate limiting, or verification pages that do not say which application and which device is asking, so users cannot spot the mismatch.

Real-world context: in February 2025 Microsoft published reporting on a campaign it tracks as Storm-2372 that used device code phishing through fake meeting invitations to obtain tokens for messaging and mail. Security vendors reported further campaigns through 2025 aimed at Microsoft 365 tenants.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker requests device and user code for a public client"] --> B["Lure delivers user code to victim"]
    B --> C["Victim signs in and completes MFA on real provider page"]
    C --> D["Attacker client polls and receives tokens"]
    D --> E["Mail, files and directory access, device registration"]
    P1["Conditional Access blocks device code flow"] -.blocks.-> C
    P2["Compliant or managed device required"] -.blocks.-> D
    P3["Verification page names app and warns user"] -.blocks.-> C
    P4["Token protection and short refresh token lifetime"] -.blocks.-> E
    D1["Sign-in log alert on device code protocol"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** the identity provider allows the device code grant for the targeted client and user; the user can be persuaded to enter a code; no policy requires a managed device or blocks the flow; tokens are not bound to a device.
- **Assets at risk / impact:** mailbox and file access, directory reads for further phishing, chat history, registration of attacker devices, and persistence through refresh tokens that survive password changes unless revoked.
- **Affected environments:** Microsoft Entra ID and Microsoft 365, Google Workspace and other identity providers that support RFC 8628, developer CLIs (cloud CLIs, Git hosting CLIs) that use device flow, and in-house applications that implement it.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity provider | Block device code flow for all users except a documented exception group | Prevent | P1 |
| Identity provider | Require compliant or hybrid-joined device for exception group sign-ins | Prevent | P1 |
| Identity provider | Restrict which client applications may use device code | Prevent | P2 |
| Tokens | Token protection, continuous access evaluation and short refresh lifetimes | Prevent | P2 |
| Application | Short user-code lifetime, high-entropy codes and rate limits | Prevent | P2 |
| Application | Verification page shows app, requesting device location and a warning | Prevent | P2 |
| Users | Awareness: never enter a code you did not request on your own device | Prevent | P3 |
| Monitoring | Alert on device code sign-ins outside the exception group | Detect | P1 |
| Response | Revoke sessions and refresh tokens, remove registered devices | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Query sign-in logs for the past 30–90 days for authentications using the device code protocol; list the users, applications and locations. Most tenants find only a handful of legitimate uses (meeting-room devices, some CLIs).
- List in-house or vendor applications that implement RFC 8628 and record code length, lifetime, polling interval and what the verification page displays.
- Check whether Conditional Access or equivalent policies can target authentication flows and whether a device-compliance signal exists.

### Phase 2 — Implement

1. **Block the flow by default.** In Microsoft Entra ID, create a Conditional Access policy with the **Authentication flows** condition set to **Device code flow**, targeting all users and all resources, with grant **Block**, excluding a named exception group and break-glass accounts. Start in report-only.
2. **Constrain the exception group.** For users who need device code (for example conference-room accounts), add a second policy requiring a compliant device or a trusted named location, and review membership quarterly with an expiry on each entry.
3. **Shorten token value.** Enable continuous access evaluation, token protection where supported, and sign-in frequency controls so a stolen refresh token is revoked quickly on risk events.
4. **For applications you build**, follow RFC 8628 security considerations:

```yaml
# device-flow settings for an in-house authorization server (illustrative keys)
device_authorization:
  user_code_charset: "BCDFGHJKLMNPQRSTVWXZ"   # no vowels, avoids look-alike characters
  user_code_length: 8
  user_code_ttl_seconds: 300                  # short window limits remote lures
  polling_interval_seconds: 5
  max_user_code_attempts_per_ip_per_hour: 20  # brute-force protection on verification page
  verification_page:
    show_client_name: true
    show_request_origin_country: true
    warning_text: "Only continue if you started this sign-in on a device you are holding."
  allowed_clients: ["tv-app", "cli-internal"]  # device grant only for these client IDs
```

5. **Do not enable device flow for clients that have a browser.** Use the authorization code flow with PKCE instead.

### Phase 3 — Roll out

- **Pilot:** run the block policy in report-only for two weeks and compare hits with the Phase 1 inventory.
- **Broad:** enforce for all users; handle exceptions through the managed group.
- **Enforce:** add the policy to the identity baseline and alert on any change to it.
- **Compatibility risks:** meeting-room devices, some cloud CLIs and older developer tools break; provide alternatives (browser-based sign-in, managed service principals). **Rollback:** add the affected user to the exception group with an expiry instead of disabling the policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Sign-in log review for device code usage | Identity team | S |
| Conditional Access block and exception policies | Identity team | S |
| Token protection and continuous access evaluation | Identity team | M |
| Device-flow hardening in in-house authorization servers | Application developers | M |
| Detection rules and playbook | SOC / detection engineering | S |
| User awareness message | Security awareness | S |

## 7. Verification and testing

- With a test account outside the exception group, start a device code sign-in from a lab client and confirm it fails with a Conditional Access block recorded in the sign-in log.
- With an exception-group test account on an unmanaged device, confirm the compliant-device policy blocks it.
- For in-house servers, write integration tests that confirm a user code expires after the configured lifetime, repeated wrong codes are rate limited, and clients not on the allowlist get `unauthorized_client`.
- Confirm the policy is present and enabled with a read-only configuration export in CI (policy-as-code drift check).

## 8. Detection and monitoring

**Log sources:** identity provider sign-in logs (authentication protocol field), non-interactive sign-in logs for later token use, device registration audit logs, mailbox and file access logs.

**Key signals:** a device code sign-in for a user outside the exception group; the device code sign-in IP or country differs from the user's usual location; device registration shortly after a device code sign-in; refresh token use from a new ASN.

```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| join kind=leftanti (
    IdentityInfo | where GroupMembership has "DeviceCodeAllowed" | project UserPrincipalName = AccountUPN
  ) on UserPrincipalName
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, LocationDetails
```

**Expected false positives:** conference-room and kiosk accounts not yet in the exception group, and developers using CLIs during migration.

## 9. Incident response playbook

1. **Triage:** confirm the device code sign-in, the client application, the IP and what the resulting tokens accessed (mail, files, directory).
2. **Contain:** revoke all refresh tokens and sessions for the user, disable any device registered after the sign-in, and block the source IPs.
3. **Eradicate:** remove mailbox rules, OAuth grants and authentication methods added during the window; enforce the device code block policy if it was not active.
4. **Recover:** reset the user's credentials if any were also exposed, review the user's sent mail for internal phishing, and notify contacts who were targeted.
5. **Lessons learned:** move the user's group out of any broad exceptions and add the lure pattern to awareness material.

## 10. Implementation checklist

- [ ] Device code usage inventoried from sign-in logs
- [ ] Device code flow blocked for all users except a named exception group
- [ ] Exception group requires compliant device or trusted location and has expiring entries
- [ ] Break-glass accounts excluded and monitored separately
- [ ] Continuous access evaluation and token protection enabled where supported
- [ ] In-house device flows use short-lived, high-entropy, rate-limited user codes
- [ ] Verification pages name the requesting application and warn the user
- [ ] Device flow disabled for clients that can use authorization code with PKCE
- [ ] Alert on device code sign-ins outside the exception group
- [ ] Playbook covers token revocation and device removal

## 11. References

- IETF RFC 8628 — OAuth 2.0 Device Authorization Grant (Section 5, Security Considerations)
- IETF RFC 9700 — Best Current Practice for OAuth 2.0 Security
- Microsoft Learn — Block authentication flows with Conditional Access policy
- Microsoft Threat Intelligence — Storm-2372 conducts device code phishing campaign (February 2025)
- CISA — Implementing Phishing-Resistant MFA fact sheet
- OWASP Authentication Cheat Sheet
