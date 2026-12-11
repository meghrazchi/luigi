# Hash length extension

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md), [Hash collision attacks (MD5, SHA-1)](../15-cryptography-data/14-hash-collision-attacks-md5-sha-1.md), [Webhook spoofing and abuse](../19-api-security/09-webhook-spoofing-and-abuse.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Broken access control](../08-web-application/14-broken-access-control.md)
> **Standards:** CWE-328 / CWE-327 / OWASP Top 10 2021 A02 Cryptographic Failures

## 1. Summary

A hash length extension attack targets home-made message authentication of the form `H(secret || message)` built on a Merkle–Damgård hash such as MD5, SHA-1, SHA-256 or SHA-512. Because the published digest is the hash function's full internal state, anyone who sees a valid tag can compute a valid tag for the original message plus appended data without knowing the secret. The control that matters most is to never build a MAC by concatenating a key with data: use HMAC (or a modern keyed construction such as KMAC or BLAKE2/BLAKE3 keyed mode) through a vetted library API.

## 2. How the attack works

Merkle–Damgård hashes process input in fixed-size blocks, carrying a chaining state from block to block, and the final digest is simply that state after padding has been applied. If an application authenticates a message by publishing `tag = H(secret || message)`, the tag is the state after processing `secret || message || padding`. Anyone holding the tag and knowing (or guessing) the secret's length can resume hashing from that state, appending further blocks, and obtain the correct hash of `secret || message || padding || extra` — a valid tag for a longer message the server never signed.

In depth:
- **What the attacker needs.** A valid message and tag pair, the hash algorithm, and the secret's length. The length is usually small and easily tried within a range, so it gives little protection.
- **What the attacker gets.** A forged message that begins with the original data, contains the hash's padding bytes in the middle, and ends with attacker-chosen data. Parsers that tolerate the binary padding and take the last occurrence of a parameter (for example `role=admin` appended to a query string) accept the forgery.
- **Affected algorithms.** MD5, SHA-1, SHA-256 and SHA-512 are all vulnerable in the `H(key || msg)` construction. Truncated variants (SHA-384, SHA-512/256), SHA-3, BLAKE2 and BLAKE3 are not, because their output does not reveal the full internal state or they use a different construction. HMAC is not vulnerable with any of these hashes.
- **Where it appears.** Custom API request signing, signed download or image-resize URLs, "secret salt" integrity checks on cookies or form fields, licence keys and older payment or file-sharing APIs. A well-known public case was the 2009 Flickr API signature forgery, which used exactly this construction.

It matters because the scheme looks secure to a reviewer — a secret is involved and the hash is strong — yet it provides no integrity for appended data. The flaw is in the construction, so upgrading from MD5 to SHA-256 does not fix it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker observes message and tag"] --> B["Server tag is H of secret concatenated with message"]
    B --> C["Digest exposes full internal hash state"]
    C --> D["Attacker resumes hashing and appends data"]
    D --> E["Forged message and tag accepted"]
    E --> F["Privilege change or unauthorized action"]
    H["HMAC or KMAC via library API"] -.blocks.-> B
    T["SHA-3 or truncated SHA-2 if raw hash unavoidable"] -.blocks.-> C
    P["Strict canonical parser rejects padding bytes and duplicates"] -.blocks.-> E
    Z["Server-side authorization on every action"] -.blocks.-> F
    S["SAST rule for hash of key plus data"] -.blocks.-> B
    E --> D1["Alert on signed requests with non-printable bytes or duplicate params"]
```

## 4. Threat model

- **Preconditions:** the application authenticates data with `H(secret || data)` using MD5, SHA-1, SHA-256 or SHA-512; the attacker can see at least one valid data and tag pair; the verifier parses the forged message in a way that honours the appended content.
- **Assets at risk / impact:** integrity of signed requests, URLs, cookies and tokens; privilege escalation when signed fields carry roles or user ids; unauthorized API calls on behalf of a partner; tampering with download or resize parameters.
- **Affected environments:** custom API signing schemes, legacy PHP/Python/Java web apps with "secret salt" checks, signed URL generators for CDNs and image services, embedded firmware update checks, internal service-to-service tokens designed in-house.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Replace `H(key || data)` with HMAC-SHA-256 or stronger | Prevent | P1 |
| Code | Prefer standard token formats (JWS via vetted library) over custom schemes | Prevent | P1 |
| Code | Constant-time tag comparison | Prevent | P1 |
| Code | Canonical, strict parsing of signed data (reject duplicates, control bytes) | Prevent | P2 |
| Code | Server-side authorization independent of signed client data | Prevent | P2 |
| Crypto | Use SHA-3, SHA-512/256 or BLAKE2 keyed mode only where HMAC is not possible | Prevent | P3 |
| SDLC | SAST rule detecting hashing of secret concatenated with input | Prevent | P2 |
| Key mgmt | Keys of at least 256 bits from a secrets manager, rotated | Prevent | P2 |
| Monitoring | Alert on signature-valid requests containing binary padding bytes | Detect | P3 |
| Response | Key rotation and forged-request review playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for hashing of a secret concatenated with data: `md5(SECRET . $data)`, `hashlib.sha256(secret + msg)`, `DigestUtils.sha256Hex(key + payload)`, `MessageDigest.getInstance("SHA-256")` followed by `update(key)` then `update(data)`.
- List every custom signing scheme: signed URLs, webhook signatures you issue, API request signatures, cookie integrity, licence keys, firmware manifests.
- For each, record the hash, how the key is combined, how the verifier parses the signed data, and who can see valid tags.
- Check partner and vendor integrations you consume for the same construction and ask vendors for their signing algorithm.

### Phase 2 — Implement

1. **Switch to HMAC.** HMAC's nested construction prevents length extension for any underlying hash.

```python
import hmac, hashlib

def sign(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()

def verify(key: bytes, data: bytes, tag: str) -> bool:
    return hmac.compare_digest(sign(key, data), tag)

# Never: hashlib.sha256(key + data).hexdigest()
```

```java
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

static byte[] sign(byte[] key, byte[] data) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    return mac.doFinal(data);
}

static boolean verify(byte[] key, byte[] data, byte[] tag) throws Exception {
    return MessageDigest.isEqual(sign(key, data), tag);
}
```

```php
<?php
$tag = hash_hmac('sha256', $data, $key);          // not hash('sha256', $key . $data)
$ok  = hash_equals($tag, $receivedTag);           // constant-time compare
```

2. **Version the signature format.** Add a version prefix (for example `v2=`) so verifiers can accept HMAC tags and reject legacy ones after a cut-over date.
3. **Prefer standard formats.** For tokens, use JWS (HS256 or asymmetric ES256/EdDSA) through a maintained library with a pinned algorithm instead of a custom scheme.
4. **Canonicalize before signing and verifying.** Sign a canonical form (sorted keys, defined encoding); reject signed input containing control bytes, duplicate parameters or trailing data after parsing.
5. **Do not trust signed client data for authorization.** Look up roles and ownership server-side; signatures prove origin, not entitlement.
6. **Keys.** Generate HMAC keys of at least 32 random bytes, store them in a secrets manager, and rotate with a key id in the signature header.
7. **SAST rule.** Add a Semgrep rule matching hash calls whose argument is a concatenation including a variable named like `secret`, `key` or `salt`, and fail CI on new findings.

```yaml
rules:
  - id: hash-of-secret-concat
    languages: [python]
    severity: ERROR
    message: Use hmac.new instead of hashing a secret concatenated with data
    pattern-either:
      - pattern: hashlib.$H($SECRET + $DATA)
      - pattern: hashlib.$H($SECRET + $DATA).hexdigest()
    metavariable-regex:
      metavariable: $SECRET
      regex: (?i).*(secret|key|salt).*
```

### Phase 3 — Roll out

- **Pilot:** migrate the most exposed scheme first (public signed URLs, partner webhooks), issuing dual signatures (legacy and HMAC) during transition.
- **Broad:** update all internal services and SDKs; communicate a deprecation date to external integrators.
- **Enforce:** verifiers reject legacy tags after the cut-over; SAST rule in blocking mode.
- **Compatibility risks:** external clients that compute legacy signatures break at cut-over; cached signed URLs expire or fail. **Rollback:** keep legacy verification behind a feature flag for a defined grace period, with logging of every legacy-tag acceptance.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory custom signing schemes | AppSec | S |
| Migrate to HMAC or JWS with versioned format | Application developers | M |
| Integrator communication and deprecation | Product / partner management | M |
| Key generation, storage and rotation | Platform / security engineering | S |
| SAST custom rule | AppSec / DevOps | S |
| Detection for legacy and malformed signed requests | SOC / detection engineering | S |

## 7. Verification and testing

- **Code review and SAST:** no remaining `H(secret || data)` constructions; all signing uses HMAC or a library token API.
- **Unit test for appended data:** sign a message, then verify that the same tag fails for the message with any bytes appended, and that a tag computed by extending the digest state is rejected. Use a vetted test vector library or an authorized internal test harness to generate the extended candidate; do not ship such tooling in production code.

```python
from app.signing import sign, verify

KEY = b"\x01" * 32

def test_appended_data_rejected():
    tag = sign(KEY, b"user=42&role=viewer")
    assert verify(KEY, b"user=42&role=viewer", tag)
    assert not verify(KEY, b"user=42&role=viewer&role=admin", tag)
```

- **Parser tests:** signed requests with embedded control bytes or duplicate parameters are rejected even when the signature format is valid.
- **Legacy acceptance metric:** after cut-over, the count of legacy-format tags accepted is zero.
- **Authorized assessment:** include custom signing schemes in the scope of the next penetration test or crypto review.

## 8. Detection and monitoring

**Log sources:** API gateway and application logs for signed requests, signature verification results, web server access logs (query strings), WAF logs.

**Key signals:**
- Requests whose signed parameters contain URL-encoded padding (a `%80` byte followed by runs of `%00`) or other control bytes.
- Duplicate parameters in signed requests, especially security-relevant ones (`role`, `user`, `admin`, `path`).
- Continued use of legacy signature versions after deprecation.

```spl
index=web sourcetype=access_combined uri_query="*%80*%00%00*"
| rex field=uri_query "(?<param>[a-z_]+)=[^&]*&.*\k<param>="
| stats count values(uri_path) AS paths BY src_ip, param
| sort - count
```

**Expected false positives:** binary upload endpoints or clients legitimately sending encoded binary in query strings, and legacy clients still using the old signature version during the grace period.

## 9. Incident response playbook

1. **Triage:** confirm whether forged requests were accepted (signature valid, extended content, unexpected parameters) and which endpoint and key were involved.
2. **Contain:** disable acceptance of the legacy signature format immediately and rotate the affected secret.
3. **Scope:** search logs for all accepted requests with padding bytes or duplicate parameters since the scheme was introduced; list actions they triggered.
4. **Eradicate:** deploy HMAC-based signing, strict parsing and server-side authorization checks.
5. **Recover:** reverse unauthorized changes (role grants, downloads, orders), re-issue keys to legitimate integrators, and notify affected parties if data was exposed.
6. **Lessons learned:** require security review for any new signing or token scheme and add the construction to banned-pattern rules.

## 10. Implementation checklist

- [ ] Inventory of all custom signing and integrity schemes
- [ ] No `H(secret || data)` constructions remain in code
- [ ] HMAC-SHA-256 or stronger, or a vetted JWS library, used for all signatures
- [ ] Signature format versioned and legacy version deprecated with a cut-over date
- [ ] Constant-time tag comparison everywhere
- [ ] Canonical signing input and strict parsing that rejects control bytes and duplicates
- [ ] Authorization decided server-side, not from signed client data
- [ ] HMAC keys of at least 256 bits in a secrets manager with rotation and key ids
- [ ] Semgrep or equivalent rule blocks the concatenation pattern in CI
- [ ] Unit tests reject appended-data variants of valid messages
- [ ] Alert on signed requests containing padding bytes or duplicate sensitive parameters
- [ ] Integrators notified and migrated

## 11. References

- RFC 2104 — HMAC: Keyed-Hashing for Message Authentication
- FIPS 198-1 — The Keyed-Hash Message Authentication Code (HMAC)
- NIST SP 800-107 Rev. 1 — Recommendation for Applications Using Approved Hash Algorithms
- NIST SP 800-185 — SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash
- FIPS 180-4 — Secure Hash Standard and FIPS 202 — SHA-3 Standard
- OWASP Cryptographic Storage Cheat Sheet
- OWASP Top 10 2021 — A02 Cryptographic Failures
- Duong and Rizzo — "Flickr's API Signature Forgery Vulnerability" (2009)
