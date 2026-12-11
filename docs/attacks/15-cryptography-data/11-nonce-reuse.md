# Nonce reuse

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Weak random number generation](../15-cryptography-data/08-weak-random-number-generation.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [KRACK and FragAttacks](../13-wireless/07-krack-and-fragattacks.md), [Replay attack](../15-cryptography-data/06-replay-attack.md)
> **Standards:** CWE-323 / CWE-329 / CWE-1204 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

Nonce reuse happens when a "number used once" — an IV or nonce for a cipher mode, or a per-signature secret in ECDSA/DSA — is repeated under the same key. For stream-like modes such as AES-GCM, AES-CTR and ChaCha20-Poly1305, one repeat can reveal plaintext relationships and, for GCM, allow message forgery; for ECDSA it can reveal the private key. The control that matters most is using a vetted high-level AEAD API that generates nonces correctly (or a nonce-misuse-resistant mode) and rotating keys well before nonce-space limits.

## 2. How the attack works

Many modern ciphers turn a key and a nonce into a keystream that is XORed with the plaintext. If two messages use the same key and nonce, they share the keystream, so XORing the two ciphertexts cancels it and leaves the XOR of the two plaintexts. With any known or guessable content, the rest falls out.

In depth:
- **AES-GCM.** Besides keystream reuse, a repeated nonce leaks information about the GHASH authentication subkey, which lets an attacker forge valid tags for arbitrary messages under that key. Research scanning the internet found TLS servers repeating GCM nonces and showed practical forgeries.
- **AES-CTR and ChaCha20.** Keystream reuse exposes plaintext XORs ("two-time pad").
- **CBC with predictable IVs.** Predictable or reused IVs leak whether messages share prefixes and enabled the BEAST attack on TLS 1.0.
- **ECDSA/DSA per-signature nonce.** Reusing or biasing the per-signature value allows recovery of the private key from two signatures. This famously exposed a game console's code-signing key and has drained cryptocurrency wallets with faulty RNGs.
- **Protocol-level reuse.** KRACK forced WPA2 clients to reinstall keys and reset nonce counters, causing reuse in the wireless encryption layer.
- **Common causes:** fixed or zero IVs hard-coded by developers; counters that reset on restart or are not shared across replicas; random 96-bit nonces used for too many messages under one key; VM snapshot/clone restoring generator state; copy-pasted sample code.

It matters because the failure is invisible in normal operation: encryption and decryption still succeed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["App encrypts with fixed or repeating nonce"] --> B["Two ciphertexts share key and nonce"]
    B --> C["Attacker collects ciphertexts from storage or wire"]
    C --> D["Keystream relation or auth subkey leaked"]
    D --> E["Plaintext recovered or forged messages accepted"]
    N1["High-level AEAD API with auto nonce"] -.blocks.-> A
    N2["SAST rule for static IVs"] -.blocks.-> A
    N3["Nonce-misuse-resistant AEAD such as AES-GCM-SIV"] -.blocks.-> D
    N4["Key rotation before nonce limits"] -.blocks.-> B
    N5["Deterministic ECDSA or Ed25519"] -.blocks.-> D
    C --> DT1["Duplicate nonce detection in stored records"]
```

## 4. Threat model

- **Preconditions:** the same key is used with a repeated nonce or IV (or a biased signature nonce); the attacker can observe multiple ciphertexts or signatures, and for forgery can submit messages to the receiver.
- **Assets at risk / impact:** confidentiality of encrypted records, cookies and messages; integrity of authenticated messages (GCM forgery); signing private keys (ECDSA/DSA); wireless traffic.
- **Affected environments:** application-layer field encryption, encrypted cookies and tokens, custom file and backup encryption, IoT protocols, TLS implementations, blockchain wallets, distributed systems sharing a key across many nodes.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Use high-level AEAD libraries (libsodium, Tink, `cryptography` AEAD) | Prevent | P1 |
| Code | Fresh random 96-bit nonce per message, or managed counter | Prevent | P1 |
| Crypto | Nonce-misuse-resistant modes (AES-GCM-SIV) or XChaCha20-Poly1305 for random nonces | Prevent | P2 |
| Crypto | Deterministic ECDSA (RFC 6979) or Ed25519 | Prevent | P1 |
| Lifecycle | Key rotation before usage limits (for example below 2^32 random-nonce GCM messages per key) | Prevent | P2 |
| SDLC | SAST rules for static or zero IVs and low-level cipher APIs | Prevent | P1 |
| Platform | Patch TLS and Wi-Fi stacks for known nonce bugs | Prevent | P1 |
| Monitoring | Duplicate nonce checks in stored ciphertext metadata | Detect | P3 |
| Response | Key rotation and re-encryption playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search for low-level cipher use: `Cipher.getInstance("AES/GCM`, `GCMParameterSpec`, `IvParameterSpec`, `AES.new(` with `nonce=`, `createCipheriv(`, `crypto/cipher.NewGCM`, `AesGcm`, and literal byte arrays or zero buffers passed as IV.
- Identify where nonces come from (random, counter, derived) and whether counters persist across restarts and replicas.
- Estimate messages encrypted per key for each use case to check against usage limits.
- Inventory ECDSA/DSA signing implementations and confirm they use RFC 6979 or a vetted library.
- Confirm TLS libraries and Wi-Fi drivers/firmware are patched (KRACK-era and later fixes).

### Phase 2 — Implement

1. **Use a high-level AEAD that manages nonces.** Google Tink generates and prepends a nonce automatically.

```java
import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;

AeadConfig.register();
KeysetHandle handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
Aead aead = handle.getPrimitive(Aead.class);
byte[] ct = aead.encrypt(plaintext, associatedData);   // fresh nonce inside ct
byte[] pt = aead.decrypt(ct, associatedData);
```

2. **If using lower-level APIs, generate a fresh nonce per call and store it with the ciphertext.**

```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)                 # never reuse with the same key
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)

def open_(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
```

3. **Prefer extended or misuse-resistant constructions** when nonce management is hard: XChaCha20-Poly1305 (192-bit nonce, safe for random generation at volume) via libsodium, or AES-GCM-SIV (RFC 8452) where supported.

```javascript
const sodium = require("libsodium-wrappers");
await sodium.ready;
const nonce = sodium.randombytes_buf(
  sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
  message, aad, null, nonce, key);
```

4. **Counter nonces only with durable, unique state.** Combine a per-instance unique prefix with a persisted counter; never reset on restart; never share a key across nodes without partitioned nonce space.
5. **Respect usage limits.** For AES-GCM with random 96-bit nonces, NIST SP 800-38D bounds invocations per key at 2^32; rotate keys well before that (envelope encryption with per-object data keys makes this automatic).
6. **Signatures:** use Ed25519 or libraries implementing RFC 6979 deterministic ECDSA; never implement nonce generation yourself.
7. **SAST rules:** flag constant IV byte arrays, `IvParameterSpec(new byte[16])`, and direct `Cipher` use outside an approved crypto wrapper.
8. **Patch** TLS libraries, operating systems and Wi-Fi firmware for nonce-related CVEs.

### Phase 3 — Roll out

- **Pilot:** replace custom encryption in the most sensitive data paths with the approved AEAD wrapper; rotate keys used with suspect nonces.
- **Broad:** publish a single internal crypto library; deprecate direct cipher API usage via lint rules.
- **Enforce:** block merges introducing low-level cipher calls outside the wrapper; include nonce strategy in design reviews.
- **Compatibility risks:** ciphertext format changes (nonce prefix, Tink keyset headers) require dual-read migration; AES-GCM-SIV is not available in every platform library. **Rollback:** keep decrypt support for the old format, but never re-enable encryption with the faulty nonce scheme.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Approved AEAD wrapper library | Security engineering | M |
| Migrate call sites and re-encrypt data | Application developers | L |
| SAST rules for static IVs | AppSec | S |
| Key rotation for affected keys | Platform / KMS owners | M |
| Patch TLS and Wi-Fi stacks | IT operations | S |

## 7. Verification and testing

- **Unit tests:** encrypt the same plaintext twice and assert ciphertexts (and nonce prefixes) differ; decrypt with tampered nonce or tag fails.

```python
def test_nonce_unique():
    key = AESGCM.generate_key(bit_length=256)
    blobs = {seal(key, b"same", b"aad")[:12] for _ in range(10_000)}
    assert len(blobs) == 10_000

def test_tamper_rejected():
    key = AESGCM.generate_key(bit_length=256)
    blob = bytearray(seal(key, b"data", b"aad")); blob[-1] ^= 1
    with pytest.raises(Exception):
        open_(key, bytes(blob), b"aad")
```

- **Data audit:** query stored records for duplicate `(key_id, nonce)` pairs.
- **Signatures:** test that signing the same message twice with RFC 6979 gives identical signatures, and with Ed25519 deterministic output.
- **TLS:** authorized scans of your own endpoints with a TLS assessment tool to confirm no known nonce-reuse issues.

## 8. Detection and monitoring

**Log sources:** encryption service or wrapper telemetry (key ID, nonce hash, counter), KMS usage metrics, database records storing nonce metadata, vulnerability scanner output for TLS endpoints.

**Key signals:**
- Duplicate nonce values under the same key ID.
- Encryption counts per key approaching configured limits.
- Counter values going backwards after restarts.

```sql
-- Placeholder table encrypted_records(key_id, nonce, ...)
SELECT key_id, nonce, COUNT(*) AS uses
FROM encrypted_records
GROUP BY key_id, nonce
HAVING COUNT(*) > 1;
```

**Expected false positives:** intentional re-encryption of identical records with deterministic schemes (for example AES-SIV for searchable fields), test fixtures.

## 9. Incident response playbook

1. **Triage:** confirm the key, mode and scope of reuse (how many messages, over what period); determine whether ciphertexts were exposed.
2. **Contain:** stop the faulty encryption path; for GCM reuse, treat the key's integrity as broken and stop accepting messages authenticated with it.
3. **Eradicate:** fix nonce generation, rotate the key, and for ECDSA reuse revoke the signing key and certificates.
4. **Recover:** re-encrypt data under a new key; re-sign artifacts; reissue tokens or cookies.
5. **Scope:** assess which plaintexts could be recovered; check for forged messages accepted during the window; meet notification duties.
6. **Lessons learned:** move remaining call sites to the approved wrapper and add duplicate-nonce monitoring.

## 10. Implementation checklist

- [ ] Approved AEAD wrapper used for all application encryption
- [ ] No static, zero or derived-from-data IVs in code
- [ ] Nonces stored with ciphertext and unique per key
- [ ] XChaCha20-Poly1305 or AES-GCM-SIV where random nonces at high volume are needed
- [ ] Per-key message counts tracked and keys rotated before limits
- [ ] Counter nonces persisted and partitioned across nodes
- [ ] Ed25519 or RFC 6979 ECDSA for signatures
- [ ] SAST rules for low-level cipher usage block merges
- [ ] TLS libraries and Wi-Fi firmware patched
- [ ] Duplicate `(key_id, nonce)` audit scheduled
- [ ] Playbook covers key revocation and re-encryption

## 11. References

- NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: GCM and GMAC
- RFC 5116 — An Interface and Algorithms for Authenticated Encryption
- RFC 8452 — AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption
- RFC 6979 — Deterministic Usage of DSA and ECDSA
- RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols
- OWASP Cryptographic Storage Cheat Sheet
- Google Tink documentation; libsodium documentation (AEAD constructions)
- Böck et al., "Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS" (2016)
- Vanhoef and Piessens, "Key Reinstallation Attacks" (KRACK, 2017)
