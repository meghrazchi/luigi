# Identity claim confusion and unsafe account linking

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Single sign-on misconfiguration](../09-authentication-session/20-single-sign-on-misconfiguration.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [SAML signature wrapping](../09-authentication-session/14-saml-signature-wrapping.md), [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md), [Passkey and WebAuthn implementation flaws](../09-authentication-session/22-passkey-and-webauthn-implementation-flaws.md)
> **Standards:** CWE-287 Improper Authentication / CWE-290 Authentication Bypass by Spoofing / CWE-639 Authorization Bypass Through User-Controlled Key / MITRE ATT&CK T1078 Valid Accounts / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Applications that accept sign-in from OpenID Connect or SAML identity providers must decide which local account a federated identity maps to. When they key that decision on a claim the user or another tenant can control, such as an email address, display name or unverified username, an attacker who can set that claim to the victim's value signs in as the victim. The same flaw appears when applications auto-link a new social or enterprise login to an existing account because the email matches. The control that matters most is to identify federated users by the immutable pair of issuer and subject (`iss` + `sub`, or the IdP's documented immutable object ID), and to link accounts only after the existing account owner proves control.

## 2. How the attack works

An ID token or assertion contains several identifiers. Only some are stable and unique: in OIDC, the combination of `iss` and `sub` is guaranteed unique and never reassigned. Email, preferred username and name are attributes that may change, may be unverified, and in multi-tenant providers may be set by any tenant administrator.

In depth:
- **Mutable email as the key (nOAuth).** In 2023, researchers at Descope showed that some multi-tenant applications using Microsoft Entra ID trusted the `email` claim to identify users. An Entra tenant administrator can set an unverified email attribute on a user in their own tenant, so an attacker-controlled tenant could present the victim's email and be logged in as the victim. Microsoft added the `xms_edov` (email domain owner verified) claim and guidance to use the immutable object ID or `sub`. The pattern is not specific to one provider.
- **Unverified email auto-linking.** An application supports "Sign in with Provider X" and links the login to any existing local account with the same email. If provider X does not verify emails, or the application ignores `email_verified`, the attacker creates a provider account with the victim's email and takes over the local account.
- **Pre-account takeover.** The attacker registers locally with the victim's email before the victim signs up (classic-federated merge). When the victim later signs in with SSO, the application merges into the attacker's existing account, keeping the attacker's password or session.
- **Missing tenant or issuer validation.** Multi-tenant OIDC applications that accept tokens from the provider's common endpoint without checking the `tid` or issuer against an allowlist accept users from every tenant in the world.
- **Display-name or UPN mapping in SAML.** Service providers that map on a NameID format the IdP lets admins change, or on attributes like `displayName`, inherit the same risk.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls an IdP account or tenant"] --> B["Sets email or username claim to victim value"]
    B --> C["Signs in to the application with federation"]
    C --> D["Application maps login to victim account by email"]
    D --> E["Account takeover"]
    P1["Map users by iss plus sub or immutable object ID"] -.blocks.-> D
    P2["Allowlist issuers and tenants"] -.blocks.-> C
    P3["Link accounts only after owner re-authenticates"] -.blocks.-> D
    P4["Require email_verified from trusted domain owner"] -.blocks.-> B
    D1["Alert on new identity linked to existing account"] -.detects.-> E
```

## 4. Threat model

- **Preconditions:** the application keys or links accounts on a mutable or unverified claim, accepts tokens from issuers or tenants it does not know, or auto-merges local and federated accounts.
- **Assets at risk / impact:** full account takeover, including privileged and customer accounts; cross-tenant data access in SaaS products; silent persistence because the victim's own login still works.
- **Affected environments:** SaaS applications offering "Sign in with" multiple providers, multi-tenant OIDC apps on Entra ID, Google or Okta, SAML service providers, and internal apps migrated between identity providers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Store and match federated identities by `iss` + `sub` (or immutable object ID) | Prevent | P1 |
| Application | Validate issuer and tenant ID against an explicit allowlist | Prevent | P1 |
| Application | Never auto-link by email; require the existing account owner to sign in first | Prevent | P1 |
| Application | Use email only if verified and, for enterprise IdPs, domain-owner verified | Prevent | P1 |
| Application | Verify email ownership at local sign-up before the account is usable | Prevent | P2 |
| Application | Notify the user on every new linked identity | Detect | P2 |
| IdP | Stable NameID format (persistent) for SAML integrations | Prevent | P2 |
| Monitoring | Alert on identity links and on sign-ins from unexpected tenants | Detect | P2 |
| Response | Unlink identities and revoke sessions playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- For each federated login integration, record which claim the code uses to find the local user and whether linking is automatic.
- Check issuer handling: fixed tenant endpoint or common endpoint, and whether `tid`/`iss` is validated.
- Search the user table for accounts with multiple linked identities and for links made without a prior authenticated session.
- Review local sign-up: can an account be used before the email is verified?

### Phase 2 — Implement

1. **Change the identity key** to a composite of issuer and subject and migrate existing mappings:

```python
def find_federated_user(id_token: dict, allowed_issuers: set[str]) -> User | None:
    issuer = id_token["iss"]
    if issuer not in allowed_issuers:                 # explicit allowlist, incl. tenant
        raise AuthError("issuer not allowed")
    return users.get_by_identity(issuer=issuer, subject=id_token["sub"])

def link_identity(session: Session, id_token: dict) -> None:
    if not session.recently_authenticated(minutes=5):  # owner must prove control first
        raise AuthError("re-authenticate before linking")
    users.add_identity(session.user_id, id_token["iss"], id_token["sub"])
    notify_user(session.user_id, "A new sign-in method was linked to your account")
```

2. **Validate tenants.** For multi-tenant Entra ID apps, validate `iss` against the tenants you onboard (or the `tid` claim against a customer table), not just the token signature.
3. **Treat email as contact data.** If email must be used to suggest a link, require `email_verified: true`, and for Entra ID also check the `xms_edov` optional claim or use only verified domains; then still require the owner to sign in.
4. **Close pre-account takeover.** Local accounts are not usable for anything sensitive until email is verified; when federated sign-in finds an unverified local account with the same email, do not merge; invalidate the unverified account's sessions and password.
5. **SAML:** use the persistent NameID format or an immutable attribute such as the object GUID, and reject changes to it.

### Phase 3 — Roll out

- **Pilot:** migrate one provider's mapping, with a dual lookup that logs mismatches between email and `iss`+`sub`.
- **Broad:** apply to all providers; turn off auto-linking.
- **Enforce:** code review rule and tests that forbid lookups by email in the login path.
- **Compatibility risks:** users who changed email at the IdP or moved tenants need a supported relink flow. **Rollback:** keep the dual lookup in log-only mode, never re-enable email-only matching.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Mapping inventory and code review | AppSec | S |
| Identity key migration | Application developers | M |
| Issuer and tenant allowlist | Application developers | S |
| Linking flow redesign and notifications | Product / developers | M |
| Monitoring and playbook | SOC / detection engineering | S |

## 7. Verification and testing

- Integration tests with a test IdP: a token from a non-allowlisted issuer is rejected; a token whose `sub` differs but whose email matches an existing user does not sign in as that user; `email_verified: false` never triggers a link.
- Test pre-account takeover: create an unverified local account, then sign in with SSO using the same email, and confirm no merge occurs and the local account is neutralized.
- For Entra multi-tenant apps, use a second test tenant and confirm its users cannot access customer data unless onboarded.

## 8. Detection and monitoring

**Log sources:** application authentication logs (issuer, subject, tenant, linked user), account change audit logs.

**Key signals:** a new identity linked to an existing account without a preceding authenticated session; sign-ins from issuers or tenants not in the customer table; one email address associated with several subjects.

```sql
-- placeholder table identity_links
SELECT user_id, count(DISTINCT issuer || ':' || subject) AS identities, max(linked_at) AS last_link
FROM identity_links
GROUP BY user_id
HAVING count(DISTINCT issuer || ':' || subject) > 2
    OR max(linked_at) > now() - interval '1 day';
```

**Expected false positives:** users legitimately adding a second provider, and IdP migrations.

## 9. Incident response playbook

1. **Triage:** identify accounts with identities linked by email or from unexpected tenants, and the actions taken after linking.
2. **Contain:** unlink suspect identities, revoke sessions and tokens, and block the offending tenant or issuer.
3. **Eradicate:** deploy `iss`+`sub` mapping and disable auto-linking.
4. **Recover:** restore account settings and data changed by the attacker; notify affected users and customers.
5. **Lessons learned:** add the claim-confusion case to the security test suite for every new identity provider.

## 10. Implementation checklist

- [ ] Every federated integration maps users by `iss` + `sub` or an immutable ID
- [ ] Issuers and tenants validated against an explicit allowlist
- [ ] Auto-linking by email disabled
- [ ] Linking requires recent authentication by the existing account owner
- [ ] `email_verified` (and domain-owner verification where available) checked before any email use
- [ ] Local accounts unusable until email verified; no merge into unverified accounts
- [ ] SAML integrations use persistent NameID or immutable attributes
- [ ] Users notified of new linked identities
- [ ] Alerts on suspicious links and unknown tenants

## 11. References

- OpenID Connect Core 1.0 — Section 2 (ID Token, `iss` and `sub` uniqueness) and Section 5.7 (claim stability)
- Microsoft identity platform documentation — Secure applications against claims-based attacks and the `xms_edov` optional claim
- Descope — nOAuth: How Microsoft OAuth misconfiguration can lead to full account takeover (2023)
- OWASP Authentication Cheat Sheet and SAML Security Cheat Sheet
- IETF RFC 9700 — Best Current Practice for OAuth 2.0 Security
