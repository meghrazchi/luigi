# Single sign-on misconfiguration

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [SAML signature wrapping](../09-authentication-session/14-saml-signature-wrapping.md), [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Open redirect](../08-web-application/17-open-redirect.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md)
> **Standards:** CWE-287 / CWE-347 / MITRE ATT&CK T1606.002, T1484.002 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Single sign-on concentrates authentication in one identity provider (IdP) and lets many service providers (SPs) trust its assertions. When an SP does not validate those assertions strictly, links accounts on a mutable attribute such as email, accepts any tenant, or still allows local password login, the trust relationship becomes a way into the account. When the IdP side is misconfigured (rogue federation trusts, stale signing keys, permissive app assignment), every connected app is exposed at once. The control that matters most is strict assertion validation on every SP (signature, issuer, audience, time, recipient) with identity keyed on an immutable issuer-scoped subject, plus SSO enforcement that removes local login paths.

## 2. How the attack works

In SAML or OpenID Connect SSO, the user authenticates at the IdP, which issues a signed assertion or ID token. The SP validates it and creates a local session for the matching account. Misconfigurations break one of those trust checks.

In depth:
- **Weak assertion validation.** The SP accepts unsigned assertions, verifies a signature but not over the element it reads, ignores `Audience`/`aud`, `Issuer`/`iss`, `Recipient`, `NotOnOrAfter`/`exp`, or replays an already consumed assertion ID.
- **Mutable or unverified identifiers.** Accounts are matched on email or display name. If the IdP lets users set their own email, or a multi-tenant IdP issues an unverified email claim, a user in another tenant can claim a victim's address (publicly described as "nOAuth" for Microsoft Entra multi-tenant apps).
- **Any-tenant acceptance.** A multi-tenant app uses a common endpoint but never checks the tenant or issuer, so any organization's users can sign in.
- **Local login fallback.** SSO is "enabled" but the old password form, API basic auth or mobile login remain, so MFA and conditional access at the IdP are bypassed.
- **Over-permissive JIT provisioning.** Just-in-time provisioning creates accounts or maps roles from user-controllable attributes or groups.
- **IdP-side trust abuse.** An attacker with admin rights adds a federated domain or a new token-signing certificate, or steals the signing key, and forges tokens for any user (the "Golden SAML" technique seen in major intrusions).
- **No deprovisioning.** Users removed from the IdP keep active SP sessions or local accounts because SCIM or session revocation is missing.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker obtains or crafts an assertion"] --> B["SP receives SAML response or ID token"]
    B --> C["SP validation gap accepts it"]
    C --> D["Account matched on mutable attribute"]
    D --> E["Session for victim or privileged account"]
    I["Rogue federation trust or stolen signing key"] --> B
    V["Verify signature, iss, aud, exp, recipient, replay"] -.blocks.-> C
    T["Tenant and issuer allowlist"] -.blocks.-> C
    S["Key on immutable iss plus sub"] -.blocks.-> D
    L["Disable local login, enforce SSO"] -.blocks.-> E
    K["HSM-protected keys and federation change control"] -.blocks.-> I
    I --> D1["Alert on federation and certificate changes"]
    E --> D2["Alert on SP sessions without matching IdP sign-in"]
```

## 4. Threat model

- **Preconditions:** an SP with incomplete assertion validation, identity linking on mutable claims, unchecked tenants, or a remaining local login path; or an attacker with IdP admin rights or access to the token-signing key.
- **Assets at risk / impact:** every application behind the IdP, privileged SaaS consoles, data in connected apps; forged tokens can bypass MFA and conditional access entirely and survive password resets.
- **Affected environments:** SAML 2.0 and OIDC SPs (custom apps, SaaS), Microsoft Entra ID, AD FS, Okta, Ping, Google Workspace, Keycloak; multi-tenant SaaS products that accept enterprise SSO.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| SP | Validate signature over the consumed element, `iss`, `aud`, time, recipient, nonce/InResponseTo | Prevent | P1 |
| SP | Use a maintained SAML/OIDC library, pin IdP metadata and allowed algorithms | Prevent | P1 |
| SP | Key accounts on immutable `iss` plus `sub` (Entra `tid` plus `oid`), not email | Prevent | P1 |
| SP | Explicit tenant/issuer allowlist for multi-tenant apps | Prevent | P1 |
| SP | Enforce SSO, disable local passwords and legacy auth for SSO domains | Prevent | P1 |
| SP | Assertion ID replay cache, short clock skew | Prevent | P2 |
| IdP | Token-signing keys in HSM or cloud-managed, rotation plan | Prevent | P1 |
| IdP | Restrict who can change federation and app credentials, PIM for admins | Prevent | P1 |
| Lifecycle | SCIM deprovisioning and session revocation | Prevent/Respond | P2 |
| Monitoring | Federation/certificate changes, SP logins without IdP sign-in | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every SSO-integrated app: protocol, library and version, IdP, whether local login still works, provisioning method (SCIM, JIT, manual).
- For each SP, record which claim identifies the user and whether it is immutable and issuer-scoped.
- For multi-tenant apps, check whether the issuer or tenant ID is validated against an allowlist.
- On the IdP, list federated domains, token-signing and decryption certificates, and identities that can modify them (Entra: Hybrid Identity Administrator, Global Administrator, Application Administrator).
- Review AD FS server hardening and where the token-signing key lives.

### Phase 2 — Implement

1. **Strict OIDC ID token validation** with a maintained library (PyJWT shown).

```python
import jwt
from jwt import PyJWKClient

ISSUER = "https://login.example-idp.com/<tenant-id>/v2.0"   # placeholder
CLIENT_ID = "<app-client-id>"                                 # placeholder
jwks = PyJWKClient(f"{ISSUER}/discovery/v2.0/keys")           # from IdP metadata

def validate_id_token(token: str, expected_nonce: str) -> dict:
    key = jwks.get_signing_key_from_jwt(token).key
    claims = jwt.decode(
        token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
        leeway=60,
    )
    if claims["nonce"] != expected_nonce:
        raise jwt.InvalidTokenError("nonce mismatch")
    return claims
```

2. **Link identities on immutable keys.**

```python
def find_or_link_user(db, claims: dict):
    key = (claims["iss"], claims["sub"])          # immutable, issuer-scoped
    user = db.users.by_external_id(*key)
    if user:
        return user
    # Never auto-link an existing local account on email alone.
    if db.users.by_email(claims.get("email")):
        raise PermissionError("Existing account requires verified manual linking")
    return db.users.create_external(*key, email=claims.get("email"))
```

3. **SAML SP settings.** In the SAML library configuration require signed assertions (and signed responses where supported), set the SP entity ID as the expected audience, validate `Destination`/`Recipient` and `InResponseTo`, reject `NotOnOrAfter` in the past, disable IdP-initiated SSO unless required, and cache assertion IDs until expiry to block replay. Load IdP metadata from a pinned file or verified URL rather than accepting keys embedded in the response.
4. **Multi-tenant apps.** Validate the `tid`/`iss` against an allowlist of onboarded customer tenants; for Entra, prefer the `oid` plus `tid` pair and avoid authorization decisions based on the `email` claim.
5. **Enforce SSO.** For SSO-enabled organizations disable local passwords, password reset, basic-auth API access and app passwords; keep a small break-glass set protected by phishing-resistant MFA and monitored.
6. **Constrain provisioning.** Map roles only from IdP groups managed by administrators, never from user-editable attributes; use SCIM for deprovisioning and revoke SP sessions on deactivation.
7. **Harden the IdP.** Store token-signing keys in an HSM or the cloud IdP's managed keys; restrict federation configuration rights with PIM and approval; on AD FS, treat the servers as Tier 0 and monitor certificate changes.

```powershell
# Microsoft Graph PowerShell: review federation configuration per domain
Get-MgDomain | Where-Object AuthenticationType -eq "Federated" |
  ForEach-Object { Get-MgDomainFederationConfiguration -DomainId $_.Id }
```

### Phase 3 — Roll out

- **Pilot:** apply strict validation and immutable-key linking to one app with logging of what would have failed; resolve legitimate mismatches (clock skew, missing claims).
- **Broad:** migrate apps to the shared validation library; enforce SSO per customer or business unit after communicating the change.
- **Enforce:** block local login for SSO domains; require security review before any new federation trust or SSO integration.
- **Compatibility risks:** existing accounts linked by email need a one-time migration to `iss`/`sub`; IdP-initiated flows used by portals may break. **Rollback:** keep validation strictness behind configuration, but never roll back signature or audience checks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Shared SAML/OIDC validation library | AppSec / platform engineering | M |
| Identity re-keying migration | Application developers | M |
| SSO enforcement and local login removal | Product and identity teams | M |
| IdP key protection and federation change control | Identity team | M |
| SCIM deprovisioning | Identity / application developers | M |
| Federation-change detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** tokens or assertions with a wrong audience, wrong issuer, expired time, missing signature, other tenant, replayed ID or mismatched nonce are all rejected.
- **Account-linking test:** a new external identity whose email matches an existing account does not gain access to it.
- **Local login check:** for an SSO-enforced organization, password login, password reset and basic-auth API calls return errors.
- **IdP review:** quarterly export of federated domains and signing certificates compared to an approved baseline.
- **Authorized testing:** include SSO flows in the in-scope penetration test using SAML/OIDC test tooling against staging.

## 8. Detection and monitoring

**Log sources:** IdP audit logs (Entra AuditLogs, Okta System Log, AD FS admin and audit events), IdP sign-in logs, SP authentication logs, cloud app access logs.

**Key signals:**
- Federation settings or token-signing certificate added or changed.
- New credentials added to service principals or SSO applications.
- SP sessions for a user with no corresponding IdP sign-in (possible forged token).
- Sign-ins from unexpected tenants to a multi-tenant app.

```kql
AuditLogs
| where OperationName in ("Set federation settings on domain",
    "Set domain authentication", "Add service principal credentials")
| project TimeGenerated, OperationName,
    Actor = tostring(InitiatedBy.user.userPrincipalName), TargetResources
```

**Expected false positives:** planned certificate rotation, onboarding of a new federated domain, automation accounts rotating app secrets.

## 9. Incident response playbook

1. **Triage:** determine whether the issue is SP-side (validation or linking gap) or IdP-side (rogue trust, stolen key); list affected apps and accounts.
2. **Contain:** for SP flaws, disable the SSO integration or the vulnerable flow; for IdP compromise, remove rogue federation trusts and credentials, and rotate token-signing certificates (twice for AD FS to invalidate the old key).
3. **Eradicate:** revoke sessions and refresh tokens across affected apps; remove attacker-created accounts and role mappings; patch the validation logic.
4. **Recover:** re-establish trusts from clean metadata, re-key identity links, verify admin role membership and conditional access policies.
5. **Lessons learned:** add the failed check to the shared library tests, tighten federation change approvals, and extend detection to the gap found.

## 10. Implementation checklist

- [ ] All SPs use a maintained SAML/OIDC library with pinned metadata
- [ ] Signature, issuer, audience, time, recipient and nonce/InResponseTo validated
- [ ] Assertion replay cache in place
- [ ] Accounts keyed on `iss` plus `sub`, no auto-linking on email
- [ ] Tenant/issuer allowlist for multi-tenant apps
- [ ] Local login, password reset and legacy auth disabled for SSO domains
- [ ] Break-glass accounts protected with phishing-resistant MFA and monitored
- [ ] Role mapping only from admin-managed IdP groups
- [ ] SCIM deprovisioning revokes SP sessions
- [ ] Token-signing keys protected, rotation runbook tested
- [ ] Alerts on federation and signing-certificate changes
- [ ] Quarterly federation configuration baseline review

## 11. References

- OWASP SAML Security Cheat Sheet
- OWASP Authentication Cheat Sheet
- OpenID Connect Core 1.0 — ID Token Validation section
- OASIS Security Assertion Markup Language (SAML) V2.0 core and profiles specifications
- Microsoft Learn — Microsoft identity platform ID token claims reference and secure multi-tenant guidance
- CISA and partner guidance on detecting and mitigating forged SAML token activity
- NIST SP 800-63C — Federation and Assertions
- MITRE ATT&CK T1606.002 Forge Web Credentials: SAML Tokens
