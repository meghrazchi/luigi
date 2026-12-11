# Hash collision attacks (MD5, SHA-1)

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Hash length extension](../15-cryptography-data/13-hash-length-extension.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md)
> **Standards:** CWE-328 / CWE-327 / OWASP Top 10 2021 A02 Cryptographic Failures

## 1. Summary

A hash collision attack produces two different inputs with the same digest. For MD5 such collisions take seconds on a laptop, and for SHA-1 practical chosen-prefix collisions have been demonstrated publicly, so neither hash can be trusted wherever a digest stands in for the content it represents — digital signatures, certificates, code and package integrity, deduplication or allowlists. An attacker who gets one file of a colliding pair approved or signed can substitute the other. The control that matters most is to remove MD5 and SHA-1 from every security decision and use SHA-256 or stronger (SHA-2 or SHA-3 family), with collision-detecting SHA-1 as an interim measure only where a legacy format forces SHA-1.

## 2. How the attack works

A cryptographic hash is supposed to make it infeasible to find two inputs with the same output. Structural weaknesses in MD5 and SHA-1 let researchers build colliding pairs far faster than brute force. Two forms matter:

- **Identical-prefix collisions.** Both inputs start with the same chosen prefix and differ in specially computed blocks; anything appended afterwards keeps the collision. For MD5 this is trivial today. For SHA-1 the first public collision (SHAttered, 2017) produced two different PDF files with the same SHA-1.
- **Chosen-prefix collisions.** The attacker picks two different prefixes (for example, two different certificate requests or documents) and computes suffix blocks that make the hashes equal. This is far more dangerous. It was used to forge an MD5-signed rogue CA certificate in 2008, by the Flame malware in 2012 to fake a Microsoft code-signing certificate, and was shown practical for SHA-1 in 2020 ("SHA-1 is a Shambles"), including against PGP key certifications.

In depth:
- **Signature substitution.** Signatures sign a hash. If a signer or CA signs one member of a colliding pair, the signature is equally valid for the other, which can contain different content, keys or permissions.
- **Integrity and allowlist bypass.** Systems that identify files by MD5 or SHA-1 (malware allowlists, artifact caches, deduplicating storage, version control object ids) can be fooled into treating a malicious file as an approved one.
- **What collisions do not break.** Collisions are not preimages: an attacker cannot make a file match an arbitrary existing hash they did not help create. HMAC-MD5 and HMAC-SHA-1 are not broken by collisions in the same way, though they should still be retired. Password storage with these hashes fails for different reasons (speed), covered in hash cracking.
- **Long tail.** MD5 and SHA-1 persist in legacy certificates, internal CAs, document signing, firmware manifests, package metadata, database checksums used as identifiers and older Git repositories, which is why inventory is the main effort.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker crafts benign and malicious files with same digest"] --> B["Benign file submitted for approval or signing"]
    B --> C["Signer or CA signs the MD5 or SHA-1 digest"]
    C --> D["Signature transferred to malicious twin"]
    D --> E["Verifier checks digest and signature"]
    E --> F["Malicious file trusted as approved"]
    H["SHA-256 or stronger for signatures and integrity"] -.blocks.-> C
    R["Reject MD5 and SHA-1 in verifiers and trust policy"] -.blocks.-> E
    N["Signer adds unpredictable serial or nonce"] -.blocks.-> A
    CD["Collision-detecting SHA-1 where legacy is forced"] -.blocks.-> B
    I["Hash algorithm inventory and CI gate"] -.blocks.-> C
    E --> D1["Alert on MD5 or SHA-1 signatures and certificates in use"]
```

## 4. Threat model

- **Preconditions:** a security decision depends on an MD5 or SHA-1 digest; the attacker can influence the content that gets signed, approved, cached or allowlisted (submitting a CSR, a document, a package or a file); the verifier still accepts the weak algorithm.
- **Assets at risk / impact:** authenticity of code, firmware and documents; trust in certificates (rogue CA or server certificates); integrity of artifact repositories and deduplicated storage; bypass of file allowlists; non-repudiation of signed records.
- **Affected environments:** internal PKI and legacy certificates, Authenticode and other code-signing on old toolchains, PGP/GPG keys with SHA-1 self-signatures, document signing platforms, firmware update manifests, package managers and mirrors publishing MD5/SHA-1 checksums, Git repositories using SHA-1 object ids, backup and dedup systems, EDR or application-control allowlists keyed on weak hashes.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Crypto policy | Ban MD5 and SHA-1 for signatures, certificates and integrity | Prevent | P1 |
| PKI | Issue only SHA-256+ certificates with random serial numbers; revoke weak ones | Prevent | P1 |
| Verifiers | Configure TLS, code-signing and package verifiers to reject MD5/SHA-1 | Prevent | P1 |
| Supply chain | Publish and verify SHA-256 or SHA-512 digests and signatures for artifacts | Prevent | P1 |
| Code | Use SHA-256/SHA-3 for content identifiers, cache keys and dedup | Prevent | P2 |
| Legacy | Collision-detecting SHA-1 (sha1collisiondetection) where SHA-1 cannot yet be removed | Prevent | P2 |
| VCS | Git hardened SHA-1 (default) now, plan SHA-256 object format | Prevent | P3 |
| SDLC | SAST/lint rules flag MD5 and SHA-1 in security contexts | Prevent | P2 |
| Monitoring | Alert on weak-hash certificates and signatures seen in use | Detect | P2 |
| Response | Re-sign, re-issue and revoke playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- **Certificates:** scan internal and external endpoints and certificate stores for `md5WithRSAEncryption` and `sha1WithRSAEncryption` signatures, including intermediates and internal CAs.
- **Code and documents:** list signing pipelines (Authenticode, JAR signing, GPG, firmware, document signing) and the digest each uses; Authenticode should use `/fd SHA256` and timestamp `/td SHA256`.
- **Source code:** grep for `MD5`, `SHA1`, `SHA-1`, `hashlib.md5`, `hashlib.sha1`, `MessageDigest.getInstance("MD5")`, `crypto.createHash('sha1')`, and classify each as security-relevant or not.
- **Artifacts and allowlists:** check which digest package repositories, SBOMs, EDR allowlists and dedup systems rely on.
- **PGP:** list keys whose self-signatures or certifications use SHA-1.

### Phase 2 — Implement

1. **Publish a crypto policy.** Approved: SHA-256, SHA-384, SHA-512, SHA-3. Prohibited for signatures, certificates, integrity and identifiers: MD5, SHA-1. Non-security uses (non-adversarial checksums) must be labelled as such.
2. **Fix code to use SHA-256 or stronger.**

```python
import hashlib

def artifact_digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# Non-security checksum only, explicitly marked (Python 3.9+):
legacy = hashlib.md5(b"data", usedforsecurity=False).hexdigest()
```

```java
import java.security.MessageDigest;

MessageDigest md = MessageDigest.getInstance("SHA-256"); // never "MD5" or "SHA-1"
byte[] digest = md.digest(content);
```

3. **Restrict verifiers.** On RHEL-family systems, the `DEFAULT` system-wide crypto policy rejects SHA-1 signatures in TLS on recent releases; use `update-crypto-policies --set DEFAULT` (or `FUTURE`) and do not use `LEGACY`. In Java, keep `MD5` and `SHA1` entries in `jdk.certpath.disabledAlgorithms` and `jdk.jar.disabledAlgorithms` in `java.security`.

```properties
# $JAVA_HOME/conf/security/java.security (excerpt, keep and extend defaults)
jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, \
    RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224, \
    SHA1 usage SignedJAR & denyAfter 2019-01-01
jdk.jar.disabledAlgorithms=MD2, MD5, RSA keySize < 1024, \
    DSA keySize < 1024, SHA1 denyAfter 2019-01-01
```

4. **PKI hygiene.** Configure internal CAs (AD CS, HashiCorp Vault PKI, step-ca, OpenSSL-based) to sign with SHA-256 and to use at least 64 bits of random serial number, which defeats chosen-prefix attacks on CA signing; re-issue and revoke weak certificates. In AD CS, the CA hash algorithm is set via the `CNGHashAlgorithm` registry value under the CA's `CSP` key, followed by a service restart.

```bash
# Find weak-signature certificates in a PEM bundle
for c in certs/*.pem; do
  alg=$(openssl x509 -in "$c" -noout -text | awk -F': ' '/Signature Algorithm/{print $2; exit}')
  case "$alg" in *md5*|*sha1*) echo "WEAK $c $alg";; esac
done
```

5. **Code signing.** Sign with `signtool sign /fd SHA256 /td SHA256 /tr <timestamp-url>`; for GPG set `personal-digest-preferences SHA512 SHA384 SHA256` and `cert-digest-algo SHA512` in `gpg.conf`, and re-certify keys that have SHA-1 self-signatures.
6. **Supply chain.** Publish SHA-256 (or SHA-512) checksums and signatures for releases; configure package managers to use integrity hashes (npm `integrity` sha512, pip `--require-hashes` with sha256, Go `go.sum`); reject MD5-only mirrors.
7. **Git.** Modern Git uses collision-detecting SHA-1 by default; keep Git current, sign commits and tags, and track readiness for `git init --object-format=sha256` in your hosting platform.
8. **SAST rule.** Enable rules that flag weak hashes (for example CodeQL `security-extended` queries for weak cryptographic algorithms, Semgrep `insecure-hash-algorithm` style rules, Bandit `B303`/`B324`) and fail CI for security contexts.

### Phase 3 — Roll out

- **Pilot:** replace weak hashes in signing pipelines and the internal CA first, since those have the highest impact.
- **Broad:** migrate code, artifact checksums and allowlists; re-issue weak certificates and re-sign current releases.
- **Enforce:** verifiers and crypto policies reject MD5/SHA-1; SAST blocking.
- **Compatibility risks:** old clients, embedded devices and legacy OS versions may not support SHA-256 signatures; some integrations expect MD5 checksums (for example older S3 `Content-MD5` usage, which is an integrity check against corruption rather than a security control). **Rollback:** keep dual digests (SHA-256 plus legacy) for transfer integrity only, never for trust decisions, and isolate legacy clients rather than relaxing verifier policy globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Crypto policy and inventory | Security architecture | M |
| Internal PKI migration and revocation | PKI / identity team | M |
| Code-signing and release pipeline changes | Release engineering / DevOps | S |
| Code changes to SHA-256+ | Application developers | M |
| Verifier and system crypto policy hardening | Platform / infrastructure | S |
| SAST rules and CI gating | AppSec | S |
| Weak-hash detection dashboard | SOC / detection engineering | S |

## 7. Verification and testing

- **Certificates:** an authorized scan of internal and external endpoints (for example with `testssl.sh` or `sslyze`) shows no MD5 or SHA-1 signed certificates in served chains.

```bash
openssl s_client -connect host.example.internal:443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep "Signature Algorithm"
# expected: sha256WithRSAEncryption, ecdsa-with-SHA256 or stronger
```

- **Code signing:** `signtool verify /pa /v file.exe` reports a SHA256 file digest; `gpg --list-packets` on a release signature shows digest algorithm SHA-256 or stronger (algo 8, 9 or 10).
- **Verifier rejection:** a test that presents a SHA-1-signed test certificate or JAR to the service confirms it is rejected under the configured policy.
- **CI:** the SAST gate fails a test branch introducing `hashlib.md5` in a security context.
- **Unit tests:** artifact verification code rejects manifests whose digest field is MD5 or SHA-1.

## 8. Detection and monitoring

**Log sources:** certificate transparency monitors and internal certificate inventory, TLS handshake logs or network sensors (Zeek `x509.log`), code-signing verification logs (Windows CodeIntegrity and AppLocker events), package repository audit logs, SAST results.

**Key signals:**
- Certificates observed on the network signed with MD5 or SHA-1.
- Executables or packages whose only valid signature uses SHA-1.
- Two different files with the same MD5 or SHA-1 in artifact stores or allowlists (a strong collision indicator).

```spl
index=zeek sourcetype=zeek_x509
| search certificate.sig_alg IN ("md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1")
| stats count values(certificate.subject) AS subjects BY certificate.issuer
| sort - count
```

**Expected false positives:** self-signed root certificates (whose own signature algorithm is not relied upon), legacy appliances on isolated management networks, and MD5 used purely as a non-security transfer checksum.

## 9. Incident response playbook

1. **Triage:** confirm the colliding pair or weak-hash artifact, identify which signature, certificate or allowlist entry was abused, and what the malicious twin does.
2. **Contain:** revoke the affected certificate or signing key, remove the allowlist entry, quarantine the malicious artifact and block its SHA-256 hash.
3. **Scope:** search for other artifacts sharing the weak digest, other certificates issued by the same CA with weak hashes, and systems that trusted them.
4. **Eradicate:** migrate the signing pipeline, CA or allowlist to SHA-256+, re-sign legitimate artifacts and re-issue certificates.
5. **Recover:** redeploy clean, re-signed artifacts; update trust stores; notify customers or partners who may have installed the substituted file.
6. **Lessons learned:** close remaining weak-hash dependencies found during scoping and add them to the crypto policy exceptions register with end dates.

## 10. Implementation checklist

- [ ] Crypto policy bans MD5 and SHA-1 for signatures, certificates, integrity and identifiers
- [ ] Inventory of weak-hash usage across code, PKI, signing, artifacts and allowlists
- [ ] Internal CAs sign with SHA-256+ and use random serial numbers
- [ ] Weak-hash certificates re-issued and revoked
- [ ] Code and GPG signing use SHA-256 or stronger digests
- [ ] Release artifacts published with SHA-256/SHA-512 checksums and signatures
- [ ] Package managers enforce integrity hashes (sha256/sha512)
- [ ] Java `disabledAlgorithms` and system crypto policies reject MD5/SHA-1
- [ ] Allowlists and dedup keyed on SHA-256
- [ ] SAST rules block weak hashes in security contexts
- [ ] Network and inventory alerts for MD5/SHA-1 certificates and signatures
- [ ] Exceptions register with owners and end dates for remaining legacy uses

## 11. References

- NIST SP 800-131A Rev. 2 — Transitioning the Use of Cryptographic Algorithms and Key Lengths
- NIST SP 800-107 Rev. 1 — Recommendation for Applications Using Approved Hash Algorithms
- FIPS 180-4 — Secure Hash Standard
- RFC 6151 — Updated Security Considerations for the MD5 Message-Digest and HMAC-MD5 Algorithms
- RFC 6194 — Security Considerations for the SHA-0 and SHA-1 Message-Digest Algorithms
- CA/Browser Forum Baseline Requirements (hash algorithm and serial number requirements)
- Stevens et al. — "The first collision for full SHA-1" (SHAttered, 2017)
- Leurent and Peyrin — "SHA-1 is a Shambles" (2020)
- Sotirov, Stevens et al. — "MD5 considered harmful today" (2008)
- OWASP Cryptographic Storage Cheat Sheet
- Microsoft — SHA-1 deprecation for Windows code signing and TLS
