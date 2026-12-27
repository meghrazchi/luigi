# Authentication & session

[← All categories](../README.md) · Part II — Common attacks · 24 attacks

Authentication attacks either obtain valid credentials, steal an existing session, or abuse
weaknesses in the login/token flow. The common defensive thread is phishing-resistant MFA,
strong token handling, and detection of abnormal attempts.

```mermaid
flowchart LR
  A["Attacker"] --> C1["Leaked / guessed credentials"]
  C1 --> L{"Login defenses?"}
  L -->|"No MFA, no rate limit"| T["Account takeover"]
  L -->|"MFA + rate limiting"| B["Blocked / detected"]
  T --> E["Session / token theft and reuse"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Credential stuffing](01-credential-stuffing.md) | High | Credential stuffing replays username/password pairs leaked from other breaches against your login, exploiting password reuse. |
| [Password brute force](02-password-brute-force.md) | High | Password brute force is automated guessing of one account's password until it succeeds — online against a login service, or offline against stolen hashes. |
| [Password spraying](03-password-spraying.md) | High | Password spraying tries a few common passwords across many accounts so that no single account crosses its lockout threshold. |
| [Session hijacking](04-session-hijacking.md) | High | Session hijacking is theft and replay of a valid session token (cookie or bearer token), letting an attacker act as the user without knowing the password or passing MFA. |
| [Session fixation](05-session-fixation.md) | Medium | Session fixation occurs when an application keeps the same session identifier across login, so an attacker who planted a known ID before authentication shares the victim's authenticated session. |
| [Broken authentication](06-broken-authentication.md) | Critical | Broken authentication covers flaws in login, password reset, "remember me" and account-recovery flows that let an attacker take over accounts without valid credentials. |
| [JWT attacks](07-jwt-attacks.md) | Critical | JWT attacks forge or tamper with JSON Web Tokens so a server trusts attacker-chosen claims (user ID, role, tenant). |
| [OAuth misconfiguration](08-oauth-misconfiguration.md) | High | OAuth misconfiguration lets attackers steal authorization codes or tokens, or bind victims to attacker accounts, through loose redirect URIs, missing `state`/PKCE, the implicit grant, or over-broad consent. |
| [MFA bypass](09-mfa-bypass.md) | High | MFA bypass defeats weak second factors through real-time phishing proxies that relay OTPs, push-notification fatigue ("push bombing"), SIM swaps that hijack SMS codes, and weak recovery or "lost device" fallbacks. |
| [Pass-the-hash](10-pass-the-hash.md) | Critical | Pass-the-hash (PtH) reuses a stolen NTLM password hash to authenticate as a user without ever cracking it, because NTLM accepts the hash as proof of identity. |
| [Kerberoasting](11-kerberoasting.md) | High | Kerberoasting lets any authenticated domain user request Kerberos service tickets for accounts with service principal names (SPNs) and crack them offline to recover service-account passwords. |
| [Default credentials](12-default-credentials.md) | Critical | Devices and applications often ship with well-known default logins that are never changed. |
| [Password reset poisoning](13-password-reset-poisoning.md) | High | Password reset poisoning happens when an application builds the reset link in a password-reset email from request data the attacker controls — usually the `Host` or `X-Forwarded-Host` header. |
| [SAML signature wrapping](14-saml-signature-wrapping.md) | Critical | SAML signature wrapping (XSW) exploits a gap between the code that verifies an XML signature and the code that reads the assertion: the signature check succeeds on one (genuinely signed) element while the service provider pulls the user identity from a different, unsigned element placed elsewhere in the document. |
| [Adversary-in-the-middle phishing](15-adversary-in-the-middle-phishing.md) | Critical | Adversary-in-the-middle (AiTM) phishing puts a reverse proxy between the victim and the real sign-in page. |
| [Account enumeration](16-account-enumeration.md) | Medium | Account enumeration happens when an application reveals whether a username, email address or phone number is registered. |
| [Pass-the-cookie](17-pass-the-cookie.md) | High | Pass-the-cookie is the replay of a stolen, already-authenticated web session cookie or token from an attacker's browser. |
| [Remember-me and persistent token weaknesses](18-remember-me-and-persistent-token-weaknesses.md) | High | "Remember me" and other persistent login tokens let a user skip the password for days or months, so the token itself becomes a long-lived credential. |
| [Weak password policy](19-weak-password-policy.md) | High | A weak password policy lets users and administrators choose passwords that are short, common, previously breached or trivially derived from the organization or season. |
| [Single sign-on misconfiguration](20-single-sign-on-misconfiguration.md) | Critical | Single sign-on concentrates authentication in one identity provider (IdP) and lets many service providers (SPs) trust its assertions. |
| [OAuth device code phishing](21-oauth-device-code-phishing.md) | High | The OAuth 2.0 device authorization grant (RFC 8628) lets input-constrained devices, such as TVs and command-line tools, sign in by showing a short user code that the user types on a second device. |
| [Passkey and WebAuthn implementation flaws](22-passkey-and-webauthn-implementation-flaws.md) | Medium | Passkeys and other WebAuthn credentials are phishing resistant because the browser binds each signature to the relying party's origin and a server challenge. |
| [Identity claim confusion and unsafe account linking](23-identity-claim-confusion-and-unsafe-account-linking.md) | High | Applications that accept sign-in from OpenID Connect or SAML identity providers must decide which local account a federated identity maps to. |
| [Insufficient session expiration and revocation](24-insufficient-session-expiration-and-revocation.md) | Medium | A session or token that stays valid longer than intended turns every theft, shared computer and forgotten tab into a long-lived foothold. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
