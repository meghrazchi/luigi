# Weak random number generation

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Nonce reuse](../15-cryptography-data/11-nonce-reuse.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md), [Remember-me and persistent token weaknesses](../09-authentication-session/18-remember-me-and-persistent-token-weaknesses.md)
> **Standards:** CWE-330 / CWE-338 / CWE-331 / CWE-335 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

Weak random number generation occurs when security-sensitive values (keys, session IDs, reset tokens, nonces, salts) are produced by a predictable or low-entropy generator. If an attacker can predict or narrow down the output, the secret is no longer secret, and every control built on it collapses. The control that matters most is using the operating system's cryptographically secure generator (CSPRNG) through the language's dedicated security API for every security value, and banning general-purpose PRNGs in security code.

## 2. How the attack works

General-purpose pseudo-random generators such as `java.util.Random`, Python's `random` module, JavaScript `Math.random()`, C `rand()` and PHP `mt_rand()` are designed for speed and statistical spread, not unpredictability. Their internal state is small, and their output often reveals that state: after observing a modest number of outputs, an analyst can reconstruct the state and compute every past and future value.

In depth:
- **Non-cryptographic PRNG in security code.** A password-reset token or session ID generated with a linear congruential generator or Mersenne Twister can be predicted from earlier tokens issued to the attacker's own account.
- **Predictable seeding.** Seeding with the current time, process ID, or a constant shrinks the search space to a few thousand or million candidates, which can be enumerated offline.
- **Low entropy at boot.** Embedded devices and freshly cloned VMs may generate keys before the kernel entropy pool is initialised, producing duplicate RSA/ECDSA keys across many devices. Large internet-wide surveys have found shared prime factors in device TLS and SSH keys for this reason.
- **Broken or patched generators.** The 2008 Debian OpenSSL bug reduced key generation to roughly 32,768 possibilities per key type and architecture; the Dual_EC_DRBG controversy showed that a standardised generator can carry a design weakness.
- **Truncation and modulo bias.** Reducing a random value with `%` or truncating it to a few characters introduces bias or too little entropy to resist guessing.
- **Signature nonce leaks.** ECDSA and DSA require a fresh secret per signature; a biased or repeated per-signature value can expose the private key (see nonce reuse).

It matters because randomness failures are silent: the system works, tests pass, and the weakness is only visible to someone who looks at the output distribution or the source.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker obtains sample tokens from own account"] --> B["Generator state or seed inferred"]
    B --> C["Future or past tokens predicted"]
    C --> D["Victim session, reset link or key guessed"]
    D --> E["Account takeover or decryption"]
    P1["CSPRNG only for security values"] -.blocks.-> B
    P2["No time or PID seeding"] -.blocks.-> B
    P3["128-bit minimum token entropy"] -.blocks.-> C
    P4["Short token lifetime and single use"] -.blocks.-> D
    P5["Rate limiting on token endpoints"] -.blocks.-> D
    S1["SAST rule for insecure RNG APIs"] -.blocks.-> A
    D --> DT1["Alert on token validation failures spike"]
    E --> DT2["Alert on duplicate key fingerprints"]
```

## 4. Threat model

- **Preconditions:** a security value is produced by a non-cryptographic PRNG, a predictably seeded generator, or a generator running with insufficient entropy; the attacker can observe some outputs or knows the approximate generation time; the token is long-lived or guessable within rate limits.
- **Assets at risk / impact:** session and reset tokens (account takeover), API keys, encryption keys and IVs (data disclosure), signing keys (forgery), CSRF tokens, one-time codes, and lottery or gaming outcomes.
- **Affected environments:** web apps in any language, embedded and IoT firmware, VM templates and container images generated at build time, custom crypto libraries, smart contracts that derive randomness from on-chain data.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Use CSPRNG APIs (`secrets`, `SecureRandom`, `crypto.randomBytes`, `RandomNumberGenerator`, `random_bytes`) for all security values | Prevent | P1 |
| Code | Minimum 128 bits of entropy for tokens and IDs | Prevent | P1 |
| SDLC | SAST rules banning insecure RNG in security contexts | Prevent | P1 |
| Platform | Ensure entropy available at boot (`getrandom()` blocking, virtio-rng, hardware RNG) | Prevent | P2 |
| Platform | Regenerate host keys on first boot of cloned images | Prevent | P2 |
| Crypto | Deterministic ECDSA (RFC 6979) or Ed25519 for signatures | Prevent | P2 |
| App | Short-lived, single-use tokens with rate limiting | Prevent | P2 |
| Monitoring | Duplicate key and token collision detection | Detect | P3 |
| Response | Token invalidation and key rotation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for insecure generators: `java.util.Random`, `Math.random(`, `import random` used for tokens, `rand(`, `srand(time`, `mt_rand(`, `uniqid(`, `System.Random`, `new Random(` in .NET.
- Run SAST: Semgrep and CodeQL have rules for insecure randomness (CodeQL `java/insecure-randomness`, `js/insecure-randomness`); Bandit flags `random` usage as B311.
- Inventory every security value: session IDs, password-reset and email-verification tokens, API keys, invitation codes, CSRF tokens, OTP seeds, encryption keys and IVs, salts.
- For each, record the generator, length in bits, lifetime and whether it is single-use.
- Check VM templates and golden images for baked-in SSH host keys or TLS keys; check embedded devices for key generation at first boot.

### Phase 2 — Implement

1. **Use the CSPRNG API in each language.**

```python
import secrets

reset_token = secrets.token_urlsafe(32)   # 256 bits, URL-safe
api_key = secrets.token_hex(32)
otp = f"{secrets.randbelow(1_000_000):06d}"  # unbiased range
```

```java
import java.security.SecureRandom;
import java.util.Base64;

SecureRandom rng = new SecureRandom();      // OS-seeded, do not call setSeed()
byte[] buf = new byte[32];
rng.nextBytes(buf);
String token = Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
```

```javascript
const { randomBytes, randomInt } = require("node:crypto");
const token = randomBytes(32).toString("base64url");
const code = randomInt(0, 1_000_000).toString().padStart(6, "0");
// Browser: crypto.getRandomValues(new Uint8Array(32))
```

2. **Avoid modulo bias.** Use range helpers (`secrets.randbelow`, `crypto.randomInt`, `RandomNumberGenerator.GetInt32` in .NET, `random_int` in PHP) instead of `% n`.
3. **Never seed a CSPRNG manually** with time or constants; let it draw from the OS (`getrandom()`, `/dev/urandom`, `BCryptGenRandom`).
4. **Ban insecure APIs in CI.**

```yaml
# semgrep rule (excerpt)
rules:
  - id: insecure-random-for-token
    languages: [python]
    severity: ERROR
    message: Use the secrets module for security values
    patterns:
      - pattern-either:
          - pattern: random.random(...)
          - pattern: random.randint(...)
          - pattern: random.choice(...)
```

5. **Ensure boot-time entropy.** On Linux, rely on `getrandom()` which blocks until the pool is initialised; attach `virtio-rng` to VMs; enable the hardware RNG on embedded SoCs.
6. **Regenerate per-instance keys.** Remove SSH host keys from images (`/etc/ssh/ssh_host_*`) and let cloud-init or first-boot scripts regenerate them.
7. **Use deterministic or misuse-resistant signatures.** Prefer Ed25519 or RFC 6979 deterministic ECDSA so signing does not depend on runtime randomness quality.
8. **Harden token handling.** Store only a hash of reset and API tokens, expire them quickly (for example 15–60 minutes for reset links), make them single-use, and rate-limit validation endpoints.

### Phase 3 — Roll out

- **Pilot:** replace generators for authentication tokens first (sessions, resets, API keys); invalidate tokens issued by the old generator.
- **Broad:** enable the SAST rule in warn mode across repos, then blocking for new code; fix image pipelines to strip host keys.
- **Enforce:** block merges with insecure RNG findings; add generator choice to the secure-coding standard.
- **Compatibility risks:** forced token invalidation logs users out; longer tokens may exceed database column sizes or URL length assumptions. **Rollback:** keep validation for old-format tokens briefly while blocking issuance of new weak ones.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Replace insecure generators in code | Application developers | M |
| SAST rules and CI gate | AppSec / DevOps | S |
| Image and first-boot key regeneration | Platform / cloud team | S |
| Embedded entropy review | Firmware engineers | M |
| Token lifetime and rate limits | Application developers | S |
| Detection of duplicate keys | Detection engineering | S |

## 7. Verification and testing

- **SAST:** a test branch using `Math.random()` for a token fails the CI gate.
- **Unit tests:** assert generated tokens have the expected length, alphabet and no duplicates over a large sample; assert the token module imports only CSPRNG APIs.
- **Statistical sanity:** run collected outputs through an entropy check (for example NIST SP 800-22 style tests) as a smoke test only; passing statistical tests does not prove unpredictability.
- **Images:** launch two instances from the same image and confirm SSH host key fingerprints differ.

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   # compare across instances
cat /proc/sys/kernel/random/entropy_avail           # informational on modern kernels
dmesg | grep -i "crng init done"                    # pool initialised at boot
```

- **Authorized testing:** in-scope token analysis (for example Burp Sequencer) against staging to confirm effective entropy.

## 8. Detection and monitoring

**Log sources:** application auth logs (reset and token validation), certificate transparency logs and internal key inventories, SSH/TLS scan results of your own estate.

**Key signals:**
- Spikes in invalid reset or session token submissions from one source.
- Successful use of a reset token from an IP or device different from the requester shortly after issuance.
- Duplicate public key fingerprints across hosts or devices.

```kql
// Placeholder table AppAuthEvents
AppAuthEvents
| where EventType == "PasswordResetTokenInvalid"
| summarize Failures = count(), Distinct = dcount(TokenPrefix) by SourceIp, bin(TimeGenerated, 10m)
| where Failures > 50
```

**Expected false positives:** users clicking expired links, email security scanners pre-fetching links, load tests.

## 9. Incident response playbook

1. **Triage:** confirm which value was generated weakly, since when, and whether outputs were exposed to untrusted parties.
2. **Contain:** invalidate all outstanding tokens and sessions from the affected generator; disable the affected flow if needed.
3. **Eradicate:** deploy the CSPRNG fix; rotate any keys, API keys or certificates generated with the weak source.
4. **Recover:** reissue credentials and certificates; force re-enrolment of devices with duplicate keys.
5. **Scope:** review access logs for accounts accessed via predicted tokens; notify affected users where required.
6. **Lessons learned:** add the pattern to SAST, update the secure-coding standard, and add image key regeneration checks.

## 10. Implementation checklist

- [ ] All security values generated with CSPRNG APIs
- [ ] No manual seeding of security generators
- [ ] Tokens carry at least 128 bits of entropy
- [ ] Range values use unbiased helpers, not modulo
- [ ] SAST rule blocks insecure RNG in CI
- [ ] VM and container images contain no baked-in host keys
- [ ] Embedded and VM entropy sources verified at boot
- [ ] Ed25519 or RFC 6979 used for signatures
- [ ] Reset and API tokens hashed at rest, short-lived and single-use
- [ ] Rate limiting on token validation endpoints
- [ ] Alerts on token-guessing spikes and duplicate key fingerprints
- [ ] Playbook covers mass token invalidation and key rotation

## 11. References

- OWASP Cryptographic Storage Cheat Sheet (secure random number generation section)
- OWASP Top 10 2021 — A02 Cryptographic Failures
- MITRE CWE-330, CWE-338: Use of Cryptographically Weak PRNG
- NIST SP 800-90A Rev. 1 — Recommendation for Random Number Generation Using DRBGs
- NIST SP 800-90B — Entropy Sources Used for Random Bit Generation
- RFC 4086 — Randomness Requirements for Security
- RFC 6979 — Deterministic Usage of DSA and ECDSA
- Python `secrets` module documentation; Java `SecureRandom` documentation; Node.js `crypto` documentation
