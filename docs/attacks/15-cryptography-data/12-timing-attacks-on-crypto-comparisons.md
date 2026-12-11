# Timing attacks on crypto comparisons

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Padding oracle](../15-cryptography-data/03-padding-oracle.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Webhook spoofing and abuse](../19-api-security/09-webhook-spoofing-and-abuse.md), [Cache timing attacks (Flush+Reload, Prime+Probe)](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Hash length extension](../15-cryptography-data/13-hash-length-extension.md)
> **Standards:** CWE-208 / OWASP Top 10 2021 A02 Cryptographic Failures

## 1. Summary

A timing attack on a comparison happens when code checks a secret value (a MAC, signature, API token, password hash or reset code) with an ordinary equality function that returns as soon as it finds the first differing byte. The response time then leaks how many leading bytes were correct, letting a patient attacker recover a valid tag one byte at a time without ever knowing the key. The control that matters most is comparing every secret with a constant-time function (`hmac.compare_digest`, `MessageDigest.isEqual`, `crypto.timingSafeEqual`, `subtle.ConstantTimeCompare`), backed by rate limiting so the many measurements an attack needs are not available.

## 2. How the attack works

Ordinary string and byte-array equality (`==`, `equals`, `memcmp`, `strcmp`) is optimized to stop at the first mismatch. When one side of the comparison is a secret the server computes, such as the expected HMAC for a message, and the other side is supplied by the client, the time taken depends on the length of the matching prefix. An attacker who can submit many guesses and measure response times statistically can tell when one more byte is correct and extend the guess step by step.

In depth:
- **MAC and signature verification.** Webhook receivers, signed cookies, signed URLs and custom token formats often recompute an HMAC and compare it with the received value. An early-exit comparison turns verification into an oracle that reveals the expected tag prefix.
- **Bearer secrets and API keys.** Looking up or comparing a raw API key, session token or password-reset code with plain equality leaks the same prefix information. Database lookups on an indexed secret column can leak too, which is why tokens are usually split into a public identifier and a hashed secret part.
- **Noise is not protection.** Network jitter makes each measurement noisy, but averaging thousands of samples, attacking from a nearby host (same cloud region, same data center) or exploiting HTTP/2 request multiplexing to send requests together reduces noise substantially. Published research has shown remote timing differences on the order of tens of nanoseconds to be measurable under good conditions.
- **Related side channels.** The same class covers non-constant-time cryptographic primitives (table-based AES, variable-time modular exponentiation, early returns in padding checks). Those belong in vetted libraries; application code should never implement them. Distinguishable error paths (different messages or status codes for "bad padding" versus "bad MAC") are a closely related oracle.

It matters because the flaw sits inside code that is otherwise "correct": tests pass, the MAC algorithm is strong, and reviewers often miss that `==` is the weak point. Historical examples include timing-leaky HMAC comparisons in several web frameworks and in OAuth and OpenID library signature checks (publicized in 2010), all fixed by switching to constant-time comparison.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends forged tag guesses"] --> B["Server recomputes expected MAC"]
    B --> C["Early-exit comparison of expected and supplied tag"]
    C --> D["Response time varies with matching prefix length"]
    D --> E["Attacker averages many samples per byte"]
    E --> F["Valid tag recovered and request forged"]
    K["Constant-time compare function"] -.blocks.-> C
    U["Uniform error response and timing"] -.blocks.-> D
    R["Rate limiting and lockout per key or client"] -.blocks.-> E
    N["Nonce and timestamp in signed payload"] -.blocks.-> F
    S["SAST rule for equality on secrets"] -.blocks.-> C
    E --> D1["Alert on high rate of signature failures"]
```

## 4. Threat model

- **Preconditions:** the server compares a client-supplied value against a secret or secret-derived value with a variable-time function; the attacker can submit a large number of attempts against the same target value; responses or connection timing are observable; no strict rate limit or lockout.
- **Assets at risk / impact:** integrity of authenticated messages (forged webhooks, signed cookies, signed URLs, session tokens), account takeover through recovered reset codes or API keys, privilege escalation where signed claims carry roles.
- **Affected environments:** web frameworks and API gateways that verify HMAC signatures, webhook consumers, custom token or licence-key schemes, embedded devices and bootloaders verifying signatures, any language (Python, Java, Node.js, Go, PHP, C) where developers hand-roll comparison.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Constant-time comparison for every MAC, token, hash and code | Prevent | P1 |
| Code | Use library verify APIs (JWT, signature libraries) instead of compare-it-yourself | Prevent | P1 |
| Code | Store bearer secrets hashed; split token into lookup id and secret part | Prevent | P2 |
| Code | Uniform error message, status and code path for all verification failures | Prevent | P2 |
| Edge/API | Rate limiting per client, per key and per target resource | Prevent | P1 |
| Protocol | Signed timestamp and nonce to bound replay of a recovered tag | Prevent | P2 |
| SDLC | SAST/lint rule flagging `==` on secret-named variables | Prevent | P2 |
| Crypto | Vetted constant-time crypto libraries only | Prevent | P1 |
| Monitoring | Alert on bursts of signature or token verification failures | Detect | P2 |
| Response | Key and token rotation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for comparisons involving secrets: grep for `== signature`, `.equals(` on `hmac`/`token`/`mac`/`digest` variables, `strcmp`/`memcmp` near MAC computation, `Arrays.equals` on byte arrays from `Mac.doFinal`.
- List every place the application verifies a MAC or signature itself: webhook endpoints, signed URL handlers, cookie signing, CSRF tokens, password reset and email verification codes, licence keys.
- Check how API keys and session tokens are looked up: raw value in an indexed column, or hashed.
- Review error handling in verification code paths for distinguishable messages or status codes.
- Confirm rate limits exist on each verification endpoint and what the thresholds are.

### Phase 2 — Implement

1. **Use constant-time comparison everywhere a secret is compared.** Compare fixed-length byte strings, not decoded or truncated forms.

```python
import hmac, hashlib

def verify_webhook(secret: bytes, body: bytes, received_hex: str) -> bool:
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    # compare_digest runs in time independent of where the inputs differ
    return hmac.compare_digest(expected, received_hex)
```

```java
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

static boolean verify(byte[] key, byte[] body, byte[] received) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    byte[] expected = mac.doFinal(body);
    return MessageDigest.isEqual(expected, received); // constant time since Java 6u17
}
```

```javascript
const crypto = require("crypto");

function verify(secret, body, receivedHex) {
  const expected = crypto.createHmac("sha256", secret).update(body).digest();
  const received = Buffer.from(receivedHex, "hex");
  // timingSafeEqual throws on length mismatch, so check length first
  if (received.length !== expected.length) return false;
  return crypto.timingSafeEqual(expected, received);
}
```

In Go use `crypto/subtle.ConstantTimeCompare` or `hmac.Equal`; in PHP use `hash_equals`; in .NET use `CryptographicOperations.FixedTimeEquals`; in C use `CRYPTO_memcmp` (OpenSSL) or `sodium_memcmp` (libsodium).

2. **Prefer library verification APIs.** Use the JWT library's `verify`/`decode` with a pinned algorithm, `Signature.verify`, or a provider SDK's webhook helper (many payment and messaging SDKs ship one) rather than computing and comparing tags yourself.
3. **Store bearer secrets hashed.** Issue tokens as `<id>.<secret>`; look up by `id`, then compare `SHA-256(secret)` with the stored hash in constant time. This removes the indexed-lookup timing channel and protects tokens at rest.
4. **Uniform failures.** Return the same status code, body and code path for every verification failure (bad format, bad MAC, expired). Do not short-circuit before computing the MAC when the format is wrong.
5. **Rate limit verification endpoints.** Limit failures per client IP, per API key id and per target account; for reset or OTP codes, lock the code after a small number of failures.

```nginx
limit_req_zone $binary_remote_addr zone=verify:10m rate=10r/s;
server {
    location /webhooks/ {
        limit_req zone=verify burst=20 nodelay;
        proxy_pass http://app;
    }
}
```

6. **Bound replay.** Include a timestamp and nonce in the signed payload and reject messages outside a short window (for example 5 minutes), so a recovered tag has limited value.
7. **SAST rule.** Add a Semgrep custom rule that flags `==`/`!=` or `.equals()` where an operand name matches `(?i)(sig|signature|hmac|mac|digest|token|secret)`, and fail CI on new findings.

### Phase 3 — Roll out

- **Pilot:** fix webhook receivers, signed cookie and reset-code verification first, since they are reachable without authentication.
- **Broad:** apply the SAST rule in warn mode across repos, then blocking; migrate token storage to hashed form with a dual-read period.
- **Enforce:** constant-time comparison becomes a code review checklist item; rate limits enforced at the gateway.
- **Compatibility risks:** `timingSafeEqual` throws on unequal lengths, so missing length checks cause 500 errors; hashed token migration needs a period where both formats verify. **Rollback:** feature-flag the new verification path and keep the old token table read-only until migration is complete.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Replace secret comparisons with constant-time functions | Application developers | S |
| Hashed token storage and id.secret format | Application developers / identity team | M |
| Uniform verification errors | Application developers | S |
| Rate limits on verification endpoints | Platform / API gateway team | S |
| SAST custom rule in CI | AppSec / DevOps | S |
| Failure-burst detection | SOC / detection engineering | S |

## 7. Verification and testing

- **Code check:** SAST reports no equality comparisons on secret-named variables; reviewers confirm every verification path calls a constant-time function or a library verify API.
- **Unit tests:** assert that verification rejects tags differing in the first byte, the last byte and by length, and that wrong-length input returns `false` rather than throwing.

```python
import pytest
from app.webhooks import verify_webhook

SECRET, BODY = b"k" * 32, b'{"id":1}'

@pytest.mark.parametrize("tag", ["", "00", "f" * 64, "0" * 63 + "1"])
def test_rejects_bad_tags(tag):
    assert verify_webhook(SECRET, BODY, tag) is False
```

- **Statistical timing test (staging, authorized):** for a sample endpoint, send many requests with tags differing at the first versus the last byte and compare the timing distributions (for example with a Welch t-test or a tool such as dudect for local functions); no significant difference is expected.
- **Rate limit test:** confirm the gateway returns HTTP 429 after the configured threshold on verification endpoints.
- **Error uniformity:** confirm malformed, wrong-MAC and expired inputs return identical status and body.

## 8. Detection and monitoring

**Log sources:** application logs for signature/token verification failures, API gateway and WAF logs (status 401/403/429), webhook receiver logs, identity provider logs for reset-code failures.

**Key signals:**
- A single client or key id producing thousands of verification failures against the same resource or message.
- Many near-identical requests differing only in the signature header.
- Sustained 429 responses on verification endpoints.

```kql
// AppVerificationEvents is a placeholder table for app verification logs
AppVerificationEvents
| where TimeGenerated > ago(1h) and Result == "signature_invalid"
| summarize Failures = count(), DistinctTags = dcount(SignatureHash)
    by ClientIp, Endpoint, bin(TimeGenerated, 5m)
| where Failures > 500 and DistinctTags > 400
```

**Expected false positives:** misconfigured integrations sending with a rotated or wrong secret (many failures but identical tags), clock skew causing timestamp rejections, authorized load tests.

## 9. Incident response playbook

1. **Triage:** identify the endpoint, client and key id; check whether any request in the burst eventually verified successfully.
2. **Contain:** block the source, tighten rate limits on the endpoint, and disable the affected integration if a forged message was accepted.
3. **Eradicate:** deploy the constant-time fix, rotate the HMAC secret or signing key, and invalidate tokens or codes that may have been recovered.
4. **Scope:** review actions performed with any successfully forged message or token (webhook-triggered state changes, account changes).
5. **Recover:** reverse fraudulent state changes, re-issue credentials to legitimate integrators, and notify affected partners.
6. **Lessons learned:** add the pattern to the SAST rule set and review all other verification code paths for the same mistake.

## 10. Implementation checklist

- [ ] Inventory of every place a secret, MAC, token or code is compared
- [ ] All comparisons use constant-time functions or library verify APIs
- [ ] Length mismatches handled without exceptions or early distinguishable paths
- [ ] Bearer tokens stored hashed and looked up by a separate id
- [ ] Uniform status, body and code path for all verification failures
- [ ] Rate limits and lockouts on verification, reset and OTP endpoints
- [ ] Signed payloads include timestamp and nonce with a short acceptance window
- [ ] Semgrep or equivalent rule blocks equality on secret-named variables
- [ ] Unit tests cover first-byte, last-byte and length differences
- [ ] Alert on bursts of verification failures per client or key
- [ ] Key rotation procedure documented for HMAC and signing secrets

## 11. References

- OWASP Cryptographic Storage Cheat Sheet
- OWASP Top 10 2021 — A02 Cryptographic Failures
- MITRE CWE-208: Observable Timing Discrepancy
- Python documentation — `hmac.compare_digest`
- Node.js documentation — `crypto.timingSafeEqual`
- Go documentation — `crypto/subtle` and `crypto/hmac`
- Crosby, Wallach and Riedi — "Opportunities and Limits of Remote Timing Attacks"
- dudect — "Dude, is my code constant time?" (Reparaz, Balasch, Verbauwhede)
