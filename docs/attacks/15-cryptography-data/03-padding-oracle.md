# Padding oracle

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-203 / CWE-208 / CWE-327 / CAPEC-463 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary
When a system decrypts attacker-supplied CBC-mode ciphertext and reveals — through distinct errors, status codes or timing — whether the padding was valid, the attacker can use that one-bit signal to decrypt data and forge valid ciphertexts without ever learning the key. Encrypted cookies, tokens, view state and API parameters are typical targets. The most important control is to use authenticated encryption (AES-GCM, ChaCha20-Poly1305) or encrypt-then-MAC so any tampered ciphertext is rejected before padding is ever checked.

## 2. How the attack works
Differences in how a server reacts to valid vs invalid CBC padding let an attacker decrypt or forge ciphertext.

By submitting modified ciphertexts and observing padding-error signals (error, timing), the attacker recovers plaintext byte by byte without the key — the classic padding-oracle attack. Conceptually, CBC decryption XORs each decrypted block with the previous ciphertext block, so changing the previous block changes the resulting plaintext in a predictable way; padding validation then tells the attacker whether their change produced well-formed padding. Repeating this many times leaks the intermediate decryption state and therefore the plaintext; run in reverse, it lets the attacker craft ciphertext that decrypts to chosen content. Any observable difference is enough: different error messages, HTTP status codes, response sizes, or measurable timing differences between "bad padding" and "bad MAC/content". MAC-then-encrypt designs and TLS CBC suites have historically exposed variants of this flaw.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker captures encrypted token or cookie"] --> A2["Submits many modified ciphertexts"]
    A2 --> A3["Server decrypts and checks padding"]
    A3 --> A4["Distinct error or timing leaks padding validity"]
    A4 --> A5["Plaintext recovered or ciphertext forged"]
    C1["AEAD - AES-GCM / ChaCha20-Poly1305"] -.blocks.-> A3
    C2["Encrypt-then-MAC, constant-time tag check before decrypt"] -.blocks.-> A3
    C3["Uniform error, status and timing"] -.blocks.-> A4
    C4["Rate limiting per client and token"] -.blocks.-> A2
    C5["TLS AEAD-only suites"] -.blocks.-> A3
    D1["Bursts of decryption failures per client"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** server decrypts attacker-modifiable CBC ciphertext without first verifying an authentication tag; some observable difference exists between padding failures and other outcomes; attacker can submit many requests.
- **Assets at risk / impact:** contents of encrypted cookies/tokens (session data, user IDs, secrets), integrity of those tokens (privilege escalation via forged tokens), in some frameworks file disclosure via forged encrypted parameters.
- **Affected environments:** custom crypto in web apps and APIs (any language), legacy framework encrypted state, TLS stacks offering CBC suites, encrypted message formats (some XML/JWE/CMS configurations).

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Crypto design | Replace CBC with AEAD (AES-GCM, ChaCha20-Poly1305, Tink, libsodium `secretbox`) | Prevent | P1 |
| Crypto design | If CBC must remain: encrypt-then-MAC with HMAC-SHA256 over IV + ciphertext | Prevent | P1 |
| Code | Constant-time tag compare | Prevent | P1 |
| Error handling | One generic error/status for all decryption failures, no timing difference | Prevent | P1 |
| Transport | TLS 1.3 or TLS 1.2 AEAD-only suites | Prevent | P2 |
| Platform | Keep frameworks/TLS libraries patched | Prevent | P2 |
| Edge | Rate limits on endpoints accepting encrypted tokens | Prevent | P3 |
| Monitoring | Decryption-failure burst alerts | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory every place the application decrypts data that a client can modify: cookies, hidden fields, URL tokens, API parameters, message queues.
- Identify mode and construction (search code for `CBC`, `AES/CBC/PKCS5Padding`, `Cipher.getInstance("AES")` defaults, `PaddingMode.PKCS7`); note whether a MAC exists and in what order.
- Check error paths: do padding errors, MAC errors and parse errors produce different messages, status codes or log-visible exceptions?
- Scan TLS endpoints with `sslyze`/`testssl.sh` for CBC suites.

### Phase 2 — Implement
1. Replace CBC-mode schemes with AEAD (AES-GCM, ChaCha20-Poly1305, or Tink/libsodium `secretbox`), versioning the token format so old tokens can be phased out.
2. If CBC must stay, use encrypt-then-MAC: verify an HMAC-SHA256 over IV+ciphertext with a constant-time compare (`hmac.compare_digest`, `MessageDigest.isEqual`, `CryptographicOperations.FixedTimeEquals`) before any decryption; use separate keys for encryption and MAC.
```python
import hmac, hashlib
def open_box(mac_key, enc_key, iv, ct, tag):
    exp = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(exp, tag):
        raise InvalidToken()          # same error for every failure
    return decrypt_cbc(enc_key, iv, ct)
```
3. C# equivalent with constant-time compare:
```csharp
using var h = new HMACSHA256(macKey);
byte[] expected = h.ComputeHash(ivAndCiphertext);
if (!CryptographicOperations.FixedTimeEquals(expected, tag))
    throw new InvalidTokenException();          // generic
return DecryptCbc(encKey, ivAndCiphertext);
```
4. Return one generic error and status code for every decryption/MAC/padding failure, with no timing difference; catch all crypto exceptions in one place:
```java
try {
    return tokenCodec.open(token);   // AEAD: GCM tag failure -> AEADBadTagException
} catch (GeneralSecurityException | IllegalArgumentException e) {
    log.debug("token rejected");      // no exception detail to client
    throw new UnauthorizedException("invalid token");   // always same 401 body
}
```
5. In TLS, prefer AEAD suites only (TLS 1.3, or TLS 1.2 ECDHE-*-GCM / CHACHA20) and keep frameworks patched.
6. Prefer well-reviewed token formats over custom ones (e.g. framework data-protection APIs, Tink, PASETO local tokens) rather than hand-rolled CBC.
7. Add rate limiting per client on endpoints that accept encrypted tokens to make high-volume probing costly and visible.

### Phase 3 — Roll out
- **Pilot:** deploy the AEAD token format for new tokens while still accepting old ones (with uniform errors) for one service.
- **Broad:** migrate all token producers; reissue sessions on next login.
- **Enforce:** stop accepting the legacy CBC format after the maximum token lifetime; remove CBC suites from TLS policies.
- **Compatibility risks:** long-lived tokens/cookies in the old format, other services decrypting the same format, old TLS clients. **Rollback:** re-enable legacy decryption path (still MAC-verified, uniform errors) behind a feature flag.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Inventory of decrypt endpoints | AppSec engineer | S |
| AEAD migration of token formats | Application developers | M |
| Uniform error handling | Application developers | S |
| TLS suite cleanup | Platform / network team | S |
| Monitoring and rate limits | Security operations / SRE | S |

## 7. Verification and testing
- A unit test feeds tampered ciphertexts and asserts identical status, body, and similar latency for every failure mode:
```python
def test_uniform_failures(client, valid_token):
    variants = [flip_last_byte(valid_token), flip_iv_byte(valid_token),
                truncate(valid_token), b"garbage"]
    responses = [client.get("/me", cookies={"t": v}) for v in variants]
    assert {r.status_code for r in responses} == {401}
    assert len({r.content for r in responses}) == 1
```
- `sslyze` confirms no CBC suites are offered.
- Code review/SAST confirms MAC verification precedes decryption and uses a constant-time compare.
- Authorized, in-scope test confirms modified tokens produce no measurable timing difference across failure types (statistical comparison over many samples).

## 8. Detection and monitoring
- **Log sources:** application logs (token-validation failures with reason codes kept server-side), WAF/load-balancer logs, API gateway metrics.
- **Signals:** bursts of decryption/MAC failures or 4xx responses from one client against endpoints that accept encrypted tokens; many slightly different values of the same cookie from one source.

```spl
index=app event=token_rejected
| bin _time span=5m
| stats count as failures dc(token_hash) as distinct_tokens by client_ip, endpoint, _time
| where failures > 200 AND distinct_tokens > 100
```
- **Expected false positives:** key rotation causing mass rejection of old tokens, broken client releases, scanners on authorized test schedules.

## 9. Incident response playbook
1. **Triage:** confirm probing pattern; determine which token type and endpoint; check whether any forged token was accepted (successful requests following the burst).
2. **Contain:** block the source; rotate the encryption and MAC keys, invalidating all existing tokens.
3. **Eradicate:** deploy AEAD or encrypt-then-MAC with uniform errors; remove the legacy decrypt path.
4. **Recover:** force re-authentication; review actions taken with any forged tokens; rotate secrets that were stored inside tokens.
5. **Lessons learned:** add uniform-failure tests to CI; ban CBC without MAC in the crypto standard.

## 10. Implementation checklist
- [ ] All client-modifiable encrypted values inventoried
- [ ] CBC replaced with AEAD for tokens and cookies
- [ ] Any remaining CBC uses encrypt-then-MAC with separate keys
- [ ] Constant-time tag comparison everywhere
- [ ] Single generic error, status and body for every decryption failure
- [ ] Token format versioned; legacy format sunset date set
- [ ] TLS endpoints offer AEAD suites only
- [ ] Frameworks and TLS libraries patched
- [ ] Rate limits on token-accepting endpoints
- [ ] Uniform-failure unit tests in CI
- [ ] Decryption-failure burst alert live
- [ ] Key-rotation runbook for token keys documented

## 11. References
- OWASP Cryptographic Storage Cheat Sheet
- OWASP Web Security Testing Guide — "Testing for Padding Oracle"
- NIST SP 800-38D (GCM) and SP 800-38A (block cipher modes)
- RFC 7366 (Encrypt-then-MAC for TLS and DTLS)
- Mozilla Server Side TLS guidelines
- CAPEC-463 Padding Oracle Crypto Attack
