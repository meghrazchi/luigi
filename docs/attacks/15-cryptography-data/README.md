# Cryptography & data

[← All categories](../README.md) · Part II — Common attacks · 14 attacks

These attacks exploit weak algorithms, poor key handling, or implementation flaws to break
confidentiality or integrity, and target data in transit and at rest.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Weak cipher / crypto](01-weak-cipher-crypto.md) | High | Outdated algorithms (DES, 3DES, RC4, MD5, SHA-1), insecure modes (ECB, unauthenticated CBC), short keys, and misuse such as reused nonces or static IVs let attackers recover plaintext, forge data, or create collisions — even when a "strong" algorithm is nominally in use. |
| [Hardcoded secrets](02-hardcoded-secrets.md) | High | Passwords, API keys, encryption keys and certificates embedded in source code, compiled binaries, mobile apps or device firmware can be recovered by anyone who obtains the artifact. |
| [Padding oracle](03-padding-oracle.md) | High | When a system decrypts attacker-supplied CBC-mode ciphertext and reveals — through distinct errors, status codes or timing — whether the padding was valid, the attacker can use that one-bit signal to decrypt data and forge valid ciphertexts without ever learning the key. |
| [Hash cracking](04-hash-cracking.md) | High | Once an attacker steals a database of password hashes, they crack them offline at whatever speed their hardware allows. |
| [TLS downgrade](05-tls-downgrade.md) | High | In a TLS downgrade, an on-path attacker interferes with the handshake so client and server agree on an obsolete protocol version or a weak (historically export-grade) cipher suite that the attacker can then break or exploit. |
| [Replay attack](06-replay-attack.md) | Medium | A replay attack re-sends a previously captured, valid message — a login, a signed API call, a payment instruction, a door-unlock signal — to repeat its effect. |
| [Data exfiltration](07-data-exfiltration.md) | Critical | Data exfiltration is the final stage of most breaches and of double-extortion ransomware: after collecting and staging data, the attacker moves it out over channels that blend into normal traffic — HTTPS to cloud storage, DNS queries, or an existing C2 channel. |
| [Weak random number generation](08-weak-random-number-generation.md) | High | Weak random number generation occurs when security-sensitive values (keys, session IDs, reset tokens, nonces, salts) are produced by a predictable or low-entropy generator. |
| [Certificate validation flaws](09-certificate-validation-flaws.md) | High | Certificate validation flaws occur when a TLS client accepts a server certificate without fully checking its chain of trust, hostname, validity period or revocation status. |
| [Key management failures](10-key-management-failures.md) | Critical | Key management failures are weaknesses in how cryptographic keys are generated, stored, distributed, used, rotated and destroyed. |
| [Nonce reuse](11-nonce-reuse.md) | High | Nonce reuse happens when a "number used once" — an IV or nonce for a cipher mode, or a per-signature secret in ECDSA/DSA — is repeated under the same key. |
| [Timing attacks on crypto comparisons](12-timing-attacks-on-crypto-comparisons.md) | Medium | A timing attack on a comparison happens when code checks a secret value (a MAC, signature, API token, password hash or reset code) with an ordinary equality function that returns as soon as it finds the first differing byte. |
| [Hash length extension](13-hash-length-extension.md) | High | A hash length extension attack targets home-made message authentication of the form `H(secret \|\| message)` built on a Merkle–Damgård hash such as MD5, SHA-1, SHA-256 or SHA-512. |
| [Hash collision attacks (MD5, SHA-1)](14-hash-collision-attacks-md5-sha-1.md) | High | A hash collision attack produces two different inputs with the same digest. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
