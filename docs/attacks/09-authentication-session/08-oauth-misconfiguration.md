# OAuth misconfiguration

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Open redirect](../08-web-application/17-open-redirect.md), [Cross-site request forgery (CSRF)](../08-web-application/06-cross-site-request-forgery-csrf.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** CWE-601 / CWE-352 / MITRE ATT&CK T1528 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

OAuth misconfiguration lets attackers steal authorization codes or tokens, or bind victims to attacker accounts, through loose redirect URIs, missing `state`/PKCE, the implicit grant, or over-broad consent. Because OAuth tokens grant API access directly, a single flaw can expose mailboxes, files or entire tenants. The most important control is the authorization code flow with PKCE (`S256`) and exact-match HTTPS redirect URIs, per RFC 9700 / OAuth 2.1.

## 2. How the attack works

Loose redirect URIs, missing `state`, or leaked tokens let attackers steal authorization codes or tokens and access accounts:

- An attacker-controlled redirect URI (wildcard or prefix matching) or an open redirect on an allowed domain captures the authorization code or token.
- A missing `state` parameter enables CSRF on the login, binding the victim to the attacker's account or vice versa.
- Without PKCE, an intercepted code can be redeemed by someone other than the client that started the flow.
- The implicit grant returns tokens in the URL fragment, where they leak via history, referrers, and scripts.
- Over-broad scopes and unrestricted user consent let malicious "consent phishing" apps obtain long-lived access.
- With multiple authorization servers, a mix-up can send a code to the wrong server unless the `iss` response parameter is validated.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker crafts authorization request"] --> A2["Redirect URI points to attacker or open redirect"]
    A2 --> A3["Authorization server sends code to attacker"]
    A3 --> A4["Attacker redeems code for tokens"]
    A4 --> A5["API access as the victim"]
    B1["Attacker initiates login without state binding"] --> B2["Victim completes callback with attacker code"]
    B2 --> B3["Victim session bound to attacker account"]
    C1["Exact-match HTTPS redirect URIs"] -.blocks.-> A2
    C2["PKCE S256 required"] -.blocks.-> A4
    C3["Least scope and admin consent workflow"] -.blocks.-> A5
    C4["state and nonce bound to session"] -.blocks.-> B2
    C5["Implicit grant disabled"] -.blocks.-> A3
    D1["Detect: redirect URI mismatch, PKCE failures, new high-privilege consents"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** Client registrations with wildcard or stale redirect URIs; open redirects on allowed hosts; clients not using PKCE or `state`; implicit grant enabled; user consent unrestricted.
- **Assets at risk / impact:** User accounts in the client app, delegated API access (mail, files, calendars), tenant-wide data for admin-consented apps; persistent access via refresh tokens.
- **Affected environments:** OAuth 2.0 / OIDC clients (web, SPA, mobile), authorization servers (Entra ID, Okta, Auth0, Keycloak, Google), SaaS app marketplaces.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authorization server | Exact-match HTTPS redirect URIs, no wildcards, per environment | Prevent | P1 |
| Client | Authorization code + PKCE (`S256`) for all clients | Prevent | P1 |
| Authorization server | Implicit grant disabled | Prevent | P1 |
| Client | Random `state` and OIDC `nonce` bound to session and verified | Prevent | P1 |
| Client | Validate `iss` response parameter (RFC 9207) with multiple AS | Prevent | P2 |
| Tenant | Least scope; restrict user consent; admin consent workflow | Prevent | P1 |
| Client | `private_key_jwt` or mTLS client authentication instead of shared secrets | Prevent | P2 |
| Identity | Short-lived access tokens, rotating refresh tokens | Prevent | P2 |
| Monitoring | Redirect mismatch, `invalid_grant`, new consent grant alerts | Detect | P1 |
| Process | Revoke grants and disable malicious apps | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all app registrations and their redirect URIs; flag wildcards, HTTP, localhost in production, and unused entries (e.g. `az ad app show --id <appId> --query "web.redirectUris"`).
- List apps with implicit grant enabled and clients not sending `code_challenge`.
- Review tenant consent settings and existing OAuth grants with high-privilege scopes.
- Check allowed redirect hosts for open-redirect endpoints.

### Phase 2 — Implement

1. **Redirect URIs.** Register exact redirect URIs (no wildcards, HTTPS only, separate per environment) and remove unused ones.

```bash
az ad app list --all --query "[].{name:displayName, id:appId, web:web.redirectUris, spa:spa.redirectUris}" -o json > apps.json
az ad app update --id <appId> --web-redirect-uris "https://app.example.com/auth/callback"
```

2. **PKCE and no implicit grant.** Use authorization code + PKCE (`S256`) for all clients per RFC 9700 / OAuth 2.1; disable the implicit grant (Entra app registration → Authentication → uncheck implicit access/ID tokens).

```bash
az ad app update --id <appId> --enable-access-token-issuance false --enable-id-token-issuance false
```

3. **state, nonce, PKCE in the client.** Bind a random `state` (and OIDC `nonce`) to the user's session and compare on callback; validate `iss` (RFC 9207) when using multiple authorization servers.

```python
verifier = secrets.token_urlsafe(64)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
session["oauth_state"] = state = secrets.token_urlsafe(32)
session["pkce_verifier"] = verifier
params = {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
          "scope": "openid profile", "state": state,
          "code_challenge": challenge, "code_challenge_method": "S256"}
# callback: abort unless secrets.compare_digest(request.args["state"], session.pop("oauth_state"))
```

4. **Consent.** Request least scope; restrict user consent (Entra "Consent and permissions" → allow only verified publishers/low-risk permissions) and enable the admin consent workflow.
5. **Tokens and client auth.** Short-lived access tokens, rotating refresh tokens; confidential clients authenticate with `private_key_jwt` or mTLS rather than shared secrets.
6. **Open redirects.** Fix any open redirect on hosts used in redirect URIs (see the open-redirect document).

### Phase 3 — Roll out

- **Pilot:** Clean redirect URIs and enable PKCE on a few first-party apps; confirm all environments still log in.
- **Broad:** Apply to all registrations; restrict user consent tenant-wide with the admin workflow live.
- **Enforce:** Authorization server policy requiring PKCE for public clients; periodic registration audit job.
- **Compatibility risks:** Legacy SPAs relying on implicit grant (migrate to code + PKCE with a modern library); third-party integrations whose redirect URIs change; users blocked from self-consenting.
- **Rollback:** Re-add a removed redirect URI temporarily; revert consent setting while reviewing requests.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Registration audit and cleanup | Identity team | M |
| PKCE/state in clients | Application engineering | M |
| Consent policy and admin workflow | Identity team + governance | S |
| Client authentication migration | Application / platform | M |
| Detection rules | SOC | S |

## 7. Verification and testing

- Audit each client registration for exact-match HTTPS redirect URIs and disabled implicit grant (scripted against the export).
- Confirm the authorization server rejects a public-client request without `code_challenge`.
- Integration test: callback with missing or mismatched `state` is rejected.
- Integration test: authorization request with a redirect URI differing by path or query is rejected by the AS.
- Review the Enterprise applications consent report for unexpected high-privilege grants.

## 8. Detection and monitoring

**Log sources:** authorization server logs (Entra sign-in logs, Okta System Log), Entra audit logs, Microsoft 365 unified audit log, client application logs.

**Key signals:** authorization-server redirect-URI mismatch errors (Entra AADSTS50011); `invalid_grant`/PKCE failures; new OAuth consent grants for high-privilege scopes (Entra audit log "Consent to application").

```kusto
AuditLogs
| where OperationName == "Consent to application"
| extend App = tostring(TargetResources[0].displayName),
         Perms = tostring(TargetResources[0].modifiedProperties)
| where Perms has_any ("Mail.Read", "Mail.ReadWrite", "Files.ReadWrite.All", "offline_access")
| project TimeGenerated, InitiatedBy, App, Perms
```

**Expected false positives:** developers testing new redirect URIs, legitimate new SaaS integrations approved through the admin workflow.

## 9. Incident response playbook

1. **Triage:** Identify the affected client or malicious app, users who consented or completed flows, and scopes granted.
2. **Contain:** Disable the malicious service principal; revoke its grants and users' refresh tokens; remove offending redirect URIs.
3. **Eradicate:** Fix client (`state`, PKCE), registration (exact URIs), and any open redirect used in the chain.
4. **Recover:** Review data accessed via the tokens (mail, files audit), notify affected users, re-enable legitimate integrations.
5. **Lessons learned:** Tighten consent policy, schedule registration audits, add regression tests for callback validation.

## 10. Implementation checklist

- [ ] All app registrations exported and reviewed
- [ ] Exact-match HTTPS redirect URIs only; unused removed
- [ ] Implicit grant disabled everywhere
- [ ] Authorization code + PKCE `S256` for all clients
- [ ] `state` and `nonce` bound to session and verified
- [ ] `iss` response parameter validated where multiple AS exist
- [ ] User consent restricted; admin consent workflow enabled
- [ ] Least-privilege scopes requested
- [ ] Confidential clients use `private_key_jwt` or mTLS
- [ ] Short-lived access tokens and rotating refresh tokens
- [ ] Alerts on AADSTS50011, PKCE failures, high-privilege consents
- [ ] Runbook for malicious app revocation

## 11. References

- RFC 9700 Best Current Practice for OAuth 2.0 Security
- RFC 7636 Proof Key for Code Exchange (PKCE)
- RFC 9207 OAuth 2.0 Authorization Server Issuer Identification
- RFC 6749 The OAuth 2.0 Authorization Framework
- OAuth 2.1 draft specification
- OWASP OAuth 2.0 Cheat Sheet
- Microsoft Learn: Configure how users consent to applications; Admin consent workflow
- MITRE ATT&CK T1528 Steal Application Access Token
