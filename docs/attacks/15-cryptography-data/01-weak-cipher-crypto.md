# Weak cipher / crypto

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Padding oracle](../15-cryptography-data/03-padding-oracle.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md)
> **Standards:** CWE-327 / CWE-326 / CWE-323 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary
Outdated algorithms (DES, 3DES, RC4, MD5, SHA-1), insecure modes (ECB, unauthenticated CBC), short keys, and misuse such as reused nonces or static IVs let attackers recover plaintext, forge data, or create collisions — even when a "strong" algorithm is nominally in use. These weaknesses persist silently in code, protocols and OS defaults for years. The most important control is standardizing on a vetted high-level library with authenticated encryption (AES-GCM / ChaCha20-Poly1305 via Tink, libsodium or equivalent) and banning weak primitives in CI.

## 2. How the attack works
Outdated or misused algorithms (DES, RC4, MD5, ECB mode, short keys) are broken to recover data.

ECB leaks patterns because identical plaintext blocks produce identical ciphertext blocks; MD5/SHA-1 allow practical collisions, undermining signatures and integrity checks; legacy ciphers (DES, 3DES with its 64-bit block, RC4 with keystream biases) and short RSA/DH keys fall to modern compute. Misuse — reused nonces in GCM or stream ciphers, static or predictable IVs, home-grown constructions, unauthenticated encryption, non-cryptographic random number generators for keys — breaks even strong algorithms: nonce reuse in AES-GCM, for example, reveals the XOR of plaintexts and can enable tag forgery. In enterprise environments, legacy Kerberos RC4 tickets and SChannel 3DES/RC4 suites are common leftovers.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Weak algorithm, mode, key, or nonce misuse in use"] --> A2["Attacker obtains ciphertext, hashes or signed data"]
    A2 --> A3["Cryptanalysis, pattern analysis, collisions, or keystream reuse"]
    A3 --> A4["Plaintext recovered or data forged"]
    C1["AEAD via Tink / libsodium / cryptography AEAD"] -.blocks.-> A1
    C2["CodeQL / Semgrep weak-crypto rules in CI"] -.blocks.-> A1
    C3["Random 96-bit nonces, never reused per key"] -.blocks.-> A3
    C4["Keys in KMS/HSM, adequate key sizes"] -.blocks.-> A3
    C5["OS hardening - SChannel and Kerberos AES-only"] -.blocks.-> A2
    D1["Event 4769 RC4 tickets"] -.detects.-> A2
    D2["TLS logs showing weak suites"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** a system uses a weak algorithm/mode/key size or misuses a strong one; attacker can obtain ciphertext, hashes, or signed artifacts (network capture, data breach, Kerberos ticket requests).
- **Assets at risk / impact:** confidentiality of stored and transmitted data, integrity of signatures and tokens, authentication (forged credentials), compliance (PCI DSS, FIPS).
- **Affected environments:** application code in any language, databases with column encryption, TLS endpoints, Windows SChannel and Kerberos, VPNs, IoT firmware, legacy file formats.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | High-level AEAD libraries; ban raw primitives | Prevent | P1 |
| Code | Approved algorithm list: AES-256-GCM, ChaCha20-Poly1305, SHA-256+, RSA >= 3072, P-256/Ed25519 | Prevent | P1 |
| CI | CodeQL / Semgrep weak-crypto rules as merge gate | Prevent | P1 |
| Keys | KMS/HSM key storage; CSPRNG for keys and nonces | Prevent | P1 |
| OS | Disable RC4/3DES in SChannel; Kerberos AES-only | Prevent | P2 |
| Transport | TLS 1.2+/1.3 AEAD suites only | Prevent | P1 |
| Governance | Cryptographic inventory and crypto-agility / PQC readiness | Respond | P2 |
| Monitoring | RC4 Kerberos tickets, weak TLS negotiation | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Build a cryptographic inventory: algorithms, modes, key sizes and libraries in code, databases, protocols and certificates.
- Run CodeQL/Semgrep crypto queries across repositories; grep for `MD5`, `SHA1`, `DES`, `RC4`, `ECB`, `Math.random`/`random.random` used for secrets.
- Scan TLS endpoints with `testssl.sh` or `sslyze`; check certificates for SHA-1 signatures and RSA < 2048.
- Windows: query Kerberos event 4769 for encryption type `0x17` and AD accounts whose `msDS-SupportedEncryptionTypes` allows RC4.

### Phase 2 — Implement
1. Standardize on high-level libraries (libsodium, Google Tink, or `cryptography`'s AEAD APIs) rather than raw primitives; AES-256-GCM or ChaCha20-Poly1305 with unique 96-bit nonces, SHA-256+, RSA >= 3072 or ECDSA P-256/Ed25519.
```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)               # never reuse with the same key
ct = AESGCM(key).encrypt(nonce, plaintext, associated_data)
```
2. Java equivalent (JCA AES-GCM with a 128-bit tag and random IV):
```java
SecureRandom rng = new SecureRandom();
byte[] iv = new byte[12];
rng.nextBytes(iv);                                     // unique per encryption
Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
c.updateAAD(aad);
byte[] ct = c.doFinal(plaintext);                      // store iv || ct
```
3. For very high message volumes under one key, rotate keys or use a library that manages nonces (Tink keysets, XChaCha20-Poly1305 with 192-bit random nonces) to keep random-nonce collision risk negligible.
4. Ban weak APIs in CI via CodeQL (`py/weak-cryptographic-algorithm`, `java/weak-cryptographic-algorithm`) or Semgrep rules for MD5/SHA1/DES/RC4/ECB.
```yaml
rules:
  - id: banned-weak-cipher
    languages: [python]
    severity: ERROR
    message: Weak cipher or mode; use AEAD (AESGCM / ChaCha20Poly1305)
    pattern-either:
      - pattern: hashlib.md5(...)
      - pattern: hashlib.sha1(...)
      - pattern: modes.ECB(...)
      - pattern: algorithms.TripleDES(...)
```
5. Windows: disable RC4/3DES under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers` (`Enabled=0`) and set Kerberos to AES-only via GPO "Network security: Configure encryption types allowed for Kerberos".
```powershell
$base = "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers"
foreach ($c in "RC4 128/128","RC4 56/128","RC4 40/128","Triple DES 168") {
  $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("$base\$c")
  $k.SetValue("Enabled", 0, [Microsoft.Win32.RegistryValueKind]::DWord); $k.Close()
}
```
   (The .NET `CreateSubKey` call is used because the key names contain `/`, which the PowerShell registry provider treats awkwardly.)
6. Keep keys in KMS/HSM (envelope encryption: data keys wrapped by a KMS key) and document an algorithm inventory so you can rotate algorithms (crypto-agility, PQC readiness): version every ciphertext with an algorithm/key identifier.
7. Replace SHA-1 certificates and RSA < 2048 keys; plan migration of RSA-2048 to 3072 or ECC.

### Phase 3 — Roll out
- **Pilot:** introduce the crypto wrapper library in one service with dual-read (decrypt old format, write new format).
- **Broad:** re-encrypt stored data lazily on access or in batch; roll out Semgrep/CodeQL gates in warn mode then block.
- **Enforce:** GPO for Kerberos AES-only and SChannel changes after confirming no RC4-dependent clients via event 4769 analysis.
- **Compatibility risks:** legacy clients/appliances needing 3DES/RC4, old data formats, service accounts without AES keys (reset their passwords). **Rollback:** GPO/registry revert per server group; keep old-format decryption code until re-encryption completes.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Cryptographic inventory | Security architect | M |
| Library standardization and code fixes | Application developers | L |
| CI crypto rules | AppSec | S |
| SChannel / Kerberos hardening | Windows / AD administrators | M |
| Key management (KMS/HSM) | Platform security | M |

## 7. Verification and testing
- CodeQL/Semgrep crypto rules pass in CI; a test file using `modes.ECB` fails the build.
- `testssl.sh` or `sslyze` against your endpoints reports no RC4/3DES/CBC-SHA1 suites.
- Unit tests: encrypt the same plaintext twice and assert different ciphertexts; tampered ciphertext or AAD raises an authentication error.
- AD: `Get-ADUser -Filter * -Properties msDS-SupportedEncryptionTypes` shows no RC4-only accounts; no 4769 events with `0x17` after enforcement.
- Certificate inventory shows no SHA-1 signatures or RSA < 2048.

## 8. Detection and monitoring
- **Log sources:** Windows Security log on domain controllers, TLS termination logs (load balancers, nginx `$ssl_cipher`), Zeek `ssl.log`, SAST results dashboard.
- **Signals:** Windows Security event 4769 with Ticket Encryption Type `0x17` (RC4); TLS sessions negotiating RC4/3DES/CBC-SHA1; new weak-crypto SAST findings.

```kql
SecurityEvent
| where EventID == 4769
| extend EncType = extract(@"<Data Name=""TicketEncryptionType"">(0x[0-9a-fA-F]+)<", 1, EventData)
| where EncType == "0x17"
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize count() by TargetUserName, ServiceName, IpAddress, bin(TimeGenerated, 1h)
```
- **Expected false positives:** legacy applications and appliances still requiring RC4 (track as exceptions); the RC4 pattern also overlaps with Kerberoasting detection.

## 9. Incident response playbook
1. **Triage:** determine what data or tokens were protected by the weak scheme, exposure window, and whether ciphertext/hashes were exfiltrated.
2. **Contain:** disable the weak algorithm/suite at the endpoint or library level; revoke tokens/signatures produced with the weak scheme.
3. **Eradicate:** re-encrypt affected data with AEAD under new keys; rotate keys that were used with nonce reuse or weak modes.
4. **Recover:** reissue certificates/tokens; validate integrity of data that relied on weak MACs/hashes.
5. **Lessons learned:** add the pattern to CI rules; update the cryptographic standard and inventory.

## 10. Implementation checklist
- [ ] Cryptographic inventory documented
- [ ] Approved-algorithm standard published
- [ ] Shared crypto wrapper using AEAD adopted
- [ ] Nonces/IVs from CSPRNG, never reused per key
- [ ] CodeQL/Semgrep weak-crypto rules block merges
- [ ] Keys stored in KMS/HSM with rotation
- [ ] Ciphertexts carry algorithm/key version identifiers
- [ ] SChannel RC4/3DES disabled
- [ ] Kerberos AES-only GPO enforced
- [ ] SHA-1 certs and short keys replaced
- [ ] TLS scans show only AEAD suites
- [ ] Event 4769 RC4 and weak TLS alerts live

## 11. References
- OWASP Cryptographic Storage Cheat Sheet
- NIST SP 800-131A (Transitioning the Use of Cryptographic Algorithms and Key Lengths)
- NIST SP 800-38D (GCM) and NIST SP 800-57 (Key Management)
- Microsoft — "TLS/SSL Settings" (SChannel registry) and "Network security: Configure encryption types allowed for Kerberos"
- Google Tink and libsodium documentation
- OWASP Top 10 A02:2021 Cryptographic Failures
