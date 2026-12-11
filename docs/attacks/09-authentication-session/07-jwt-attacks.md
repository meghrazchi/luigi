# JWT attacks

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [OAuth misconfiguration](../09-authentication-session/08-oauth-misconfiguration.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md)
> **Standards:** CWE-347 / CWE-345 / MITRE ATT&CK T1606 / OWASP Top 10 2021 A07 Identification and Authentication Failures / OWASP API Security Top 10 2023 API2 Broken Authentication

## 1. Summary

JWT attacks forge or tamper with JSON Web Tokens so a server trusts attacker-chosen claims (user ID, role, tenant). The classic flaws are accepting `alg: none`, weak HMAC secrets that can be guessed offline, and RS/HS key confusion where the algorithm is taken from the token header. The single most important control is to pin the accepted algorithm(s) and key server-side in the verify call and validate `exp`, `iss` and `aud` with a maintained library.

## 2. How the attack works

Tokens are forged by exploiting `alg: none`, weak HMAC secrets, or key confusion, so the server trusts attacker-signed claims:

- **`alg: none`** strips the signature; a library or wrapper that honours the header's algorithm accepts an unsigned token.
- **Weak HMAC secret:** a token signed with HS256 under a short or default secret can be brute-forced offline from any captured token, after which the attacker mints arbitrary tokens.
- **RS/HS confusion:** a server expecting RS256 but trusting the header's `alg` can be tricked into verifying an attacker-HMAC'd token using the RSA public key bytes as the HMAC secret.
- **Header-driven key selection:** `jku`, `x5u`, embedded `jwk` and unsanitized `kid` values can point verification at attacker-controlled keys or unexpected key material.
- **Missing claim checks:** absent `exp`, `aud` or `iss` validation lets expired tokens or tokens issued for another service be accepted.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker captures any valid token"] --> A2["Modify claims such as role or subject"]
    A2 --> A3["Re-sign: none, guessed HMAC secret, key confusion or header-supplied key"]
    A3 --> A4["Service verifies using algorithm or key from token header"]
    A4 --> A5["Forged identity accepted"]
    C1["Strong random secret or asymmetric keys in KMS"] -.blocks.-> A3
    C2["Algorithms pinned in verify call, none rejected"] -.blocks.-> A4
    C3["Ignore or allowlist jku, x5u, jwk and kid"] -.blocks.-> A4
    C4["Validate exp, iat, iss, aud and short lifetimes"] -.blocks.-> A5
    D1["Detect: unexpected alg or kid, invalid_token spikes"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** The service verifies JWTs with a misconfigured or outdated library, takes `alg`/key from the header, uses a weak symmetric secret, or skips claim validation.
- **Assets at risk / impact:** Full impersonation of any user, privilege escalation to admin, cross-tenant access; impact is systemic, not per-account.
- **Affected environments:** APIs and microservices using JWT bearer tokens, API gateways, OIDC ID-token consumers, serverless functions with custom authorizers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Pin allowed algorithms in the verify call; reject `none` | Prevent | P1 |
| Crypto | Asymmetric keys (RS256/ES256/EdDSA) from fixed JWKS URL over HTTPS | Prevent | P1 |
| Crypto | If HS256, ≥ 256-bit random secret from secret manager/KMS | Prevent | P1 |
| Application | Ignore or allowlist `jku`, `x5u`, embedded `jwk`, `kid` | Prevent | P1 |
| Application | Require and validate `exp`, `iat`, `iss`, `aud` | Prevent | P1 |
| Identity | Access tokens ≤ 15 min, rotating refresh tokens, `jti` denylist | Prevent | P2 |
| Engineering | One maintained JWT library per stack, kept patched | Prevent | P2 |
| Monitoring | Verification-failure reason codes and alerts | Detect | P2 |
| Process | Key rotation and mass revocation runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every service that issues or verifies JWTs, the library and version, and the verify call parameters.
- Grep for decode calls without explicit algorithms, `verify=False` / `verify_signature: False`, and custom base64 parsing.
- Identify where signing secrets live and their length; flag secrets in code or config files.
- Check token lifetimes and whether revocation exists.

### Phase 2 — Implement

1. **Pin algorithms.** Never take them from the token header: PyJWT `jwt.decode(..., algorithms=["RS256"])`, `jose` (Node) `jwtVerify(token, key, { algorithms: ['ES256'] })`, Nimbus `JWSVerificationKeySelector` with a fixed `JWSAlgorithm`.

```python
claims = jwt.decode(
    token, public_key,
    algorithms=["RS256"],                       # fixed server-side
    audience="api://orders",
    issuer="https://idp.example.com/",
    options={"require": ["exp", "iat", "iss", "aud"]},
    leeway=30,
)
```

```javascript
import { createRemoteJWKSet, jwtVerify } from 'jose';
const JWKS = createRemoteJWKSet(new URL('https://idp.example.com/.well-known/jwks.json'));
export async function verify(token) {
  const { payload } = await jwtVerify(token, JWKS, {
    algorithms: ['ES256'],
    issuer: 'https://idp.example.com/',
    audience: 'api://orders',
    maxTokenAge: '15m',
  });
  return payload;
}
```

2. **Keys.** Prefer asymmetric keys fetched from a fixed JWKS URL over HTTPS; if HS256 is required, use a ≥ 256-bit random secret from a secret manager/KMS. Ignore or allowlist `jku`, `x5u`, embedded `jwk`, and `kid` values (look up `kid` only in the pinned JWKS, never as a file path or query).
3. **Claims and lifetime.** Require and validate `exp`, `iat`, `iss`, `aud`; keep access tokens ≤ 15 min; use rotating refresh tokens and a `jti` denylist for revocation.
4. **Library discipline.** Use one maintained library per stack; do not hand-roll parsing or signature checks; enable dependency scanning for it.
5. **Gateway enforcement.** Validate at the API gateway too (e.g. a JWT authorizer with configured issuer and audience) as defence in depth, while services still verify.

```yaml
# Envoy jwt_authn provider (excerpt)
providers:
  idp:
    issuer: https://idp.example.com/
    audiences: [api://orders]
    remote_jwks:
      http_uri: { uri: https://idp.example.com/.well-known/jwks.json, cluster: idp, timeout: 2s }
      cache_duration: 300s
    forward: true
```

### Phase 3 — Roll out

- **Pilot:** Deploy strict verification on one service in log-only mode (record would-reject reasons) to find clients sending bad tokens.
- **Broad:** Roll the shared verification wrapper/library config to all services.
- **Enforce:** Turn on rejection; rotate any weak HS256 secrets (issue new tokens, accept old key briefly via `kid`, then drop).
- **Compatibility risks:** Clients relying on long-lived tokens; clock skew (use 30–60 s leeway); services with different audience expectations.
- **Rollback:** Re-enable the previous key in JWKS temporarily; keep log-only flag available.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Verification audit and fixes | Application engineering | M |
| Key management migration to KMS/JWKS | Platform / identity | M |
| Gateway JWT validation | API platform team | S |
| Negative test suite | AppSec / QA | S |
| Detection and dashboards | SOC | S |

## 7. Verification and testing

Keep negative unit tests that must be rejected:

- unsigned (`alg: none`) token;
- token HMAC-signed with the public key;
- expired token;
- wrong `aud` / `iss`;
- unknown `kid`; header `jku`/`x5u` pointing elsewhere.

```python
import pytest, jwt
@pytest.mark.parametrize("bad", ["unsigned", "hs_with_pubkey", "expired", "wrong_aud", "unknown_kid"])
def test_rejects_bad_tokens(bad, token_factory):
    with pytest.raises(jwt.PyJWTError):
        verify(token_factory(bad))
```

Also: secret scanning confirms no JWT signing secrets in repositories; config review confirms secret length ≥ 32 bytes.

## 8. Detection and monitoring

**Log sources:** API gateway and service verification logs with reason codes, IdP token issuance logs, WAF logs.

**Key signals:** tokens presenting unexpected `alg` or `kid`; unusual `exp` values (far future); spikes of `invalid_token` 401 responses from one client; claims not matching issuance records (e.g. `jti` never issued).

```spl
index=api sourcetype=jwt_verify result=reject
| stats count BY reason, alg, kid, src_ip
| where reason IN ("alg_not_allowed", "unknown_kid", "bad_signature") OR count > 100
```

**Expected false positives:** clients with stale tokens after key rotation, misconfigured new services using the wrong audience.

## 9. Incident response playbook

1. **Triage:** Determine whether forged tokens were accepted (requests with claims not traceable to IdP issuance); scope affected services.
2. **Contain:** Deploy pinned-algorithm verification; rotate the signing key/secret immediately, invalidating all outstanding tokens.
3. **Eradicate:** Fix the vulnerable library/config across all services; remove weak secrets from code and history.
4. **Recover:** Force re-authentication for all users; audit actions taken with forged identities and reverse them.
5. **Lessons learned:** Make the negative test suite mandatory, centralize verification, schedule key rotation.

## 10. Implementation checklist

- [ ] All JWT verifiers inventoried with library and version
- [ ] Algorithms pinned in every verify call; `none` rejected
- [ ] Asymmetric keys via fixed JWKS, or ≥ 256-bit HS secret in KMS
- [ ] `jku`, `x5u`, `jwk`, `kid` ignored or allowlisted
- [ ] `exp`, `iat`, `iss`, `aud` required and validated
- [ ] Access tokens ≤ 15 min; rotating refresh tokens; `jti` denylist
- [ ] Gateway validation as defence in depth
- [ ] Negative unit tests in CI for all services
- [ ] Secret scanning for signing keys
- [ ] Verification-failure alerts with reason codes
- [ ] Key rotation and mass-revocation runbook

## 11. References

- RFC 7519 JSON Web Token (JWT)
- RFC 8725 JSON Web Token Best Current Practices
- RFC 7515 JSON Web Signature and RFC 7517 JSON Web Key
- OWASP JSON Web Token Cheat Sheet for Java
- OWASP Web Security Testing Guide — Testing JSON Web Tokens
- OWASP API Security Top 10 2023 — API2 Broken Authentication
