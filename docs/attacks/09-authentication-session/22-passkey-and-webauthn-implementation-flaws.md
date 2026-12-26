# Passkey and WebAuthn implementation flaws

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Medium · **Related:** [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Adversary-in-the-middle phishing](../09-authentication-session/15-adversary-in-the-middle-phishing.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Replay attack](../15-cryptography-data/06-replay-attack.md), [Account takeover via password reset flaws](../29-business-logic-fraud/08-account-takeover-via-password-reset-flaws.md), [Identity claim confusion and unsafe account linking](../09-authentication-session/23-identity-claim-confusion-and-unsafe-account-linking.md)
> **Standards:** CWE-287 Improper Authentication / CWE-294 Authentication Bypass by Capture-replay / CWE-346 Origin Validation Error / OWASP Top 10 2021 A07 Identification and Authentication Failures / NIST SP 800-63B

## 1. Summary

Passkeys and other WebAuthn credentials are phishing resistant because the browser binds each signature to the relying party's origin and a server challenge. That protection only holds if the relying party (RP) server verifies everything the specification asks for: the challenge, origin, RP ID hash, flags and signature, and if account recovery and fallback paths are not weaker than the passkey itself. Implementation shortcuts quietly turn a phishing-resistant login back into a phishable one. The control that matters most is using a maintained, conformance-tested WebAuthn server library with strict origin and challenge checks, and making recovery at least as strong as enrollment.

## 2. How the attack works

During registration the authenticator creates a key pair scoped to an RP ID (a domain) and returns the public key in an attestation object. During authentication the browser builds `clientDataJSON` containing the challenge, the calling origin and the ceremony type, and the authenticator signs it together with `authenticatorData` (RP ID hash, flags, signature counter). The RP must check each part.

In depth:
- **Missing or loose origin checks.** A server that does not compare `clientDataJSON.origin` against an exact allowlist, or that accepts any subdomain, lets a signature obtained by a malicious or compromised subdomain, or by an embedded page, be accepted. Overly broad RP IDs (the registrable parent domain when only one host needs passkeys) widen the set of origins that can request assertions.
- **Challenge handling.** Challenges that are predictable, reused, not bound to the session that requested them, or not expired allow captured assertions to be replayed or used in a different session.
- **Flag checks.** Ignoring the user-present (UP) and user-verified (UV) flags means a credential that was used without a PIN or biometric counts as a strong second factor or as a full passwordless login.
- **Signature counter.** For authenticators that report a counter, a counter that does not increase can indicate a cloned authenticator; ignoring it removes that signal. Synced passkeys usually report zero, so the policy must handle both cases deliberately.
- **Credential binding.** Looking up the credential by ID without checking that it belongs to the account being signed in, or accepting a `userHandle` from the client without verification, enables cross-account login.
- **Weak fallback and recovery.** If the login page still offers SMS OTP or password plus push, or account recovery resets everything with an email link, attackers simply choose the weaker path through adversary-in-the-middle phishing or social engineering. Downgrade is the most common real-world way around passkeys.
- **Attestation policy.** High-assurance deployments that require specific authenticator models but do not verify attestation statements against the FIDO Metadata Service accept any software authenticator.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker targets passkey-protected account"] --> B["Uses weaker fallback or recovery path"]
    A --> C["Obtains assertion from wrong origin or old challenge"]
    B --> D["Account takeover"]
    C --> D
    P1["Exact origin and RP ID hash verification"] -.blocks.-> C
    P2["Single-use, session-bound, expiring challenges"] -.blocks.-> C
    P3["Remove phishable fallbacks for passkey users"] -.blocks.-> B
    P4["Recovery as strong as enrollment"] -.blocks.-> B
    D1["Alert on fallback use and counter regression"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** a custom or misconfigured WebAuthn verification, an RP ID broader than needed with untrusted content on sibling subdomains, or a phishable alternative login or recovery path kept enabled.
- **Assets at risk / impact:** account takeover of users who believe they are protected by passkeys, including administrators; false assurance in audits that count passkey enrollment as phishing resistance.
- **Affected environments:** web applications and identity providers offering passkeys or security keys, native apps using platform passkey APIs with associated domains, and enterprise IdPs with FIDO2 policies.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Server | Use a maintained, conformance-tested WebAuthn library | Prevent | P1 |
| Server | Exact origin allowlist and RP ID hash check | Prevent | P1 |
| Server | Random, single-use, session-bound challenges with short expiry | Prevent | P1 |
| Server | Verify credential belongs to the account; verify UP and required UV | Prevent | P1 |
| Policy | Narrowest workable RP ID; no untrusted content on covered subdomains | Prevent | P2 |
| Policy | Disable phishable fallbacks for accounts with passkeys, starting with admins | Prevent | P1 |
| Recovery | Recovery requires another passkey, a verified identity check or a waiting period | Prevent | P1 |
| Policy | Attestation verified against FIDO Metadata Service where model restrictions are required | Prevent | P3 |
| Monitoring | Alert on fallback use, counter regression and credential additions | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify the WebAuthn server code or library and its version; flag hand-written verification.
- Record the RP ID, the list of accepted origins (web and native app origins), and what hosts exist under the RP ID.
- List every alternative sign-in and recovery path still available to passkey users and the share of logins that use them.
- Review how challenges are generated, stored and expired.

### Phase 2 — Implement

1. **Adopt a maintained library** (for example SimpleWebAuthn, java-webauthn-server, py_webauthn, webauthn-rs or the identity provider's built-in support) and configure strict expectations:

```typescript
import { verifyAuthenticationResponse } from "@simplewebauthn/server";

const verification = await verifyAuthenticationResponse({
  response: body,
  expectedChallenge: await challenges.consume(session.id),   // single use, bound to session
  expectedOrigin: ["https://login.example.com"],              // exact list, no wildcards
  expectedRPID: "login.example.com",
  credential: await credentials.findForUser(session.pendingUserId, body.id),
  requireUserVerification: true,
});
if (!verification.verified) throw new AuthError("passkey verification failed");
await credentials.updateCounter(body.id, verification.authenticationInfo.newCounter);
```

2. **Challenges:** at least 16 random bytes from a CSPRNG, stored server-side against the session, deleted on first use, valid for a few minutes.
3. **Counter policy:** if the stored counter is non-zero and the new value is not greater, reject or step up and alert; accept zero-counter synced passkeys explicitly.
4. **Narrow the RP ID** to the login host where possible, and keep user-generated or third-party content off any subdomain that falls under it.
5. **Remove downgrade paths.** Once a user has two registered passkeys, disable SMS and password-plus-push for that user; enforce this first for administrators.
6. **Harden recovery:** require a second registered passkey, an in-person or document-based identity check, or a delay with notifications to all registered channels before a new credential can be added.
7. **Attestation (optional):** for regulated deployments that require specific authenticators, request `direct` attestation and validate it against FIDO Metadata Service entries.

### Phase 3 — Roll out

- **Pilot:** library migration behind a feature flag for staff accounts, with verification failures logged in detail.
- **Broad:** enable for all users; encourage registering two passkeys before fallbacks are removed.
- **Enforce:** remove phishable fallbacks for administrators, then for users with two or more passkeys.
- **Compatibility risks:** native apps need their associated-domain origin in the allowlist; older authenticators may not support UV. **Rollback:** feature flag returns to the previous verifier while preserving stored credentials.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Library adoption and strict configuration | Application developers | M |
| RP ID and subdomain review | AppSec / platform | S |
| Fallback removal and recovery redesign | Identity product owner | M |
| Attestation policy (if required) | Identity team | M |
| Monitoring and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- Unit tests with a software authenticator in the test suite: an assertion with a wrong origin, a wrong RP ID hash, a reused challenge, an expired challenge, UV not set when required, or a credential belonging to another user is rejected.
- Run the FIDO Alliance conformance tools against the server where available.
- Confirm in a test account that, after two passkeys are registered, SMS and password-plus-push options no longer appear.
- Exercise the recovery flow and confirm it cannot add a credential with only an email link.

## 8. Detection and monitoring

**Log sources:** authentication service logs (method used, verification result and reason, credential ID, counter), account change audit logs (credential added or removed, fallback re-enabled).

**Key signals:** a passkey user signing in with a fallback method; a new passkey added shortly after recovery; counter regression; bursts of origin or challenge verification failures.

```sql
-- placeholder table auth_events
SELECT user_id, method, count(*) AS logins
FROM auth_events
WHERE event_time > now() - interval '1 day'
  AND result = 'success'
  AND method IN ('sms_otp', 'password_push')
  AND user_id IN (SELECT user_id FROM passkey_credentials GROUP BY user_id HAVING count(*) >= 1)
GROUP BY user_id, method;
```

**Expected false positives:** users who lost their device and are legitimately using recovery, and native app releases that change the origin.

## 9. Incident response playbook

1. **Triage:** determine whether the takeover used a passkey assertion or a fallback or recovery path, from authentication logs.
2. **Contain:** revoke sessions, remove credentials added during the window, and lock fallback methods for the account.
3. **Eradicate:** fix the verification gap or remove the weak path that was used; rotate any server-side secrets involved in challenge storage.
4. **Recover:** restore the user's own credentials through a strong identity check and review actions taken in the account.
5. **Lessons learned:** add the failing case as a regression test and update fallback policy.

## 10. Implementation checklist

- [ ] Maintained WebAuthn library in use; no hand-written verification
- [ ] Exact origin allowlist including native app origins
- [ ] RP ID hash verified; RP ID as narrow as workable
- [ ] Challenges random, single use, session bound and short lived
- [ ] Credential ownership checked against the account being authenticated
- [ ] UP verified and UV required where passkey is the only factor
- [ ] Counter regression handled; zero-counter synced passkeys handled explicitly
- [ ] Phishable fallbacks disabled for administrators and multi-passkey users
- [ ] Recovery requires a strong factor or a delay with notifications
- [ ] Alerts on fallback use, new credentials after recovery and counter regression

## 11. References

- W3C Web Authentication: An API for accessing Public Key Credentials (Level 2 and Level 3), sections on registration and authentication ceremonies
- FIDO Alliance — Passkeys guidance and FIDO Metadata Service
- NIST SP 800-63B — Digital Identity Guidelines, Authentication and Authenticator Management (including the syncable authenticators supplement)
- OWASP Multifactor Authentication Cheat Sheet
- CISA — Implementing Phishing-Resistant MFA
