# Hash cracking

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** High · **Related:** [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md)
> **Standards:** CWE-916 / CWE-759 / CWE-328 / MITRE ATT&CK T1110.002 (Brute Force: Password Cracking), T1003.006 (OS Credential Dumping: DCSync) / CAPEC-55 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary
Once an attacker steals a database of password hashes, they crack them offline at whatever speed their hardware allows. Fast general-purpose hashes (MD5, SHA-1, SHA-256, NTLM) allow billions of guesses per second on GPUs, and unsalted hashes fall to precomputed tables, so most human-chosen passwords are recovered quickly and then reused against other services. The most important control is storing passwords only with a slow, salted, memory-hard password hashing function (Argon2id, scrypt, or bcrypt), complemented by breached-password screening and MFA.

## 2. How the attack works
Fast or unsalted password hashes are recovered with wordlists, rules, and GPUs.

Unsalted hashes fall to precomputed rainbow tables, and identical passwords produce identical hashes so one crack reveals many accounts; fast hashes (MD5/SHA) allow billions of guesses per second, so stolen hashes become plaintext passwords quickly. Cracking is entirely offline, so online lockouts and rate limits provide no protection once hashes leak. Sources of hashes include SQL injection or backup leaks of user tables, Active Directory's NTDS.dit (via DC backups or replication rights abuse such as DCSync), LM/NTLM hashes, Kerberos tickets encrypted with service-account keys, and captured Wi-Fi handshakes. Cracked passwords are then used for credential stuffing elsewhere.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker steals hash store - DB dump, NTDS.dit, backup"] --> A2["Identifies hash algorithm"]
    A2 --> A3["Offline guessing with wordlists, rules, GPUs"]
    A3 --> A4["Plaintext passwords recovered"]
    A4 --> A5["Account takeover and credential reuse elsewhere"]
    C1["Least-privilege DB access, protected backups, restricted replication rights"] -.blocks.-> A1
    C2["Argon2id / scrypt / bcrypt with per-user salt"] -.blocks.-> A3
    C3["Pepper held in KMS/HSM"] -.blocks.-> A3
    C4["Breached-password screening per NIST SP 800-63B"] -.blocks.-> A4
    C5["MFA"] -.blocks.-> A5
    D1["DB audit - bulk user-table reads"] -.detects.-> A1
    D2["Event 4662 replication rights by non-DC"] -.detects.-> A1
```

## 4. Threat model
- **Preconditions:** attacker obtains password hashes; hashes use a fast or unsalted algorithm, or users chose guessable passwords; no MFA on accounts.
- **Assets at risk / impact:** all user accounts in the store, admin and service accounts, other services where users reused passwords, domain compromise when AD hashes leak.
- **Affected environments:** web/mobile application user databases, LDAP/AD (NTLM, legacy LM), Linux `/etc/shadow`, network devices, Wi-Fi PSK networks.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Argon2id (m=19 MiB, t=2, p=1 minimum), scrypt, or bcrypt (cost >= 10) | Prevent | P1 |
| Application | Library-generated per-user salts; transparent rehash on login | Prevent | P1 |
| Secrets | Optional pepper stored in KMS/HSM, not in the database | Prevent | P2 |
| Identity | Breached/common password screening; MFA | Prevent | P1 |
| Windows | No LM hashes; protect NTDS.dit backups; restrict replication rights | Prevent | P1 |
| Data access | Least-privilege access to user tables; encrypted backups | Prevent | P2 |
| Monitoring | Bulk user-table reads; DCSync detection | Detect | P1 |
| Response | Forced password reset and session revocation runbook | Respond | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory every password store and inspect hash formats (prefix `$argon2id$`, `$2b$`, `$scrypt$`/`$7$`, or raw hex indicating MD5/SHA).
- Identify legacy hashes that cannot be upgraded until next login.
- AD: check whether LM hashes may still be stored, who holds "Replicating Directory Changes All" rights, and where DC backups/NTDS.dit copies live.
- Review access paths to user tables (app accounts, analysts, backups, replicas).

### Phase 2 — Implement
1. Hash passwords with Argon2id (OWASP baseline: m=19 MiB, t=2, p=1), scrypt, or bcrypt (cost >= 10); never MD5/SHA-x alone.
```python
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
h = ph.hash(password)                 # $argon2id$...
ph.verify(h, attempt)
if ph.check_needs_rehash(h): h = ph.hash(attempt)
```
2. Java (Spring Security) equivalent:
```java
PasswordEncoder enc = new Argon2PasswordEncoder(16, 32, 1, 19456, 2);
String stored = enc.encode(rawPassword);
boolean ok = enc.matches(attempt, stored);
if (ok && enc.upgradeEncoding(stored)) { stored = enc.encode(attempt); }
```
3. Let the library generate per-user salts; store an optional pepper in KMS/HSM, not in the database (e.g. HMAC the password with the pepper before hashing, or encrypt the hash with a KMS key); rehash transparently on login when parameters change.
4. Upgrade legacy fast hashes immediately by wrapping them: store `argon2id(legacy_hash)` for every user now, and replace with `argon2id(password)` at next login.
5. Reject breached/common passwords (HIBP k-anonymity range API or a local list) per NIST SP 800-63B; allow long passphrases (at least 64 characters) and require MFA.
6. Windows: enable GPO "Network security: Do not store LAN Manager hash value on next password change"; protect NTDS.dit backups and restrict replication rights to domain controllers.
```powershell
# Registry equivalent of the LM hash GPO
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name NoLMHash -Value 1 -Type DWord
# Review who holds replication rights on the domain root
(Get-Acl "AD:\$((Get-ADDomain).DistinguishedName)").Access |
  Where-Object { $_.ObjectType -in "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2","1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" } |
  Select-Object IdentityReference, ObjectType
```
7. Restrict read access to user tables to the authentication service; encrypt and access-control backups; for AD, use long random passwords or gMSAs for service accounts.
8. Benchmark hash parameters on production hardware to target a verification time that fits your login capacity, and protect the login endpoint with rate limiting so slow hashing does not become a DoS vector.

### Phase 3 — Roll out
- **Pilot:** deploy the new hasher with rehash-on-login for a subset of users; monitor login latency and CPU/memory.
- **Broad:** wrap all remaining legacy hashes in a batch migration; enable breached-password checks on registration and password change.
- **Enforce:** remove legacy verification code once all hashes are upgraded; MFA required for admins then all users.
- **Compatibility risks:** login latency/memory pressure under peak load, SSO or legacy systems sharing the hash format. **Rollback:** tune parameters down within OWASP-recommended ranges; keep the dual-verify path until migration completes.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Hash inventory and migration design | Security architect | S |
| Hasher implementation and batch wrap | Backend developers | M |
| Breached-password screening and MFA | Identity team | M |
| AD hardening (LM, replication rights, backups) | AD administrators | M |
| DB/backup access restriction | DBA / platform | S |

## 7. Verification and testing
- Inspect stored hashes: all carry an `$argon2id$`, `$2b$`, or scrypt prefix with current parameters (SQL count of rows not matching the expected prefix should be 0).
- A code review/SAST rule flags any `md5(`/`sha1(` near password handling.
- Unit tests: same password hashes differently for two users; `check_needs_rehash` triggers when parameters are raised; a known breached password is rejected.
- AD: `NoLMHash` is 1 on all DCs; only DCs (and approved sync accounts) hold replication rights.
- Authorized, in-scope password audit of AD hashes (by the security team, under policy) to measure weak-password prevalence.

## 8. Detection and monitoring
- **Log sources:** database audit logs (e.g. PostgreSQL pgaudit, SQL Server Audit), DLP/egress logs, Windows Security log on DCs, backup system access logs.
- **Signals:** bulk reads/exports of the user table; in AD, event 4662 showing directory replication rights used by non-DC accounts (DCSync); access to NTDS.dit or DC backup files; spikes in successful logins with old passwords after a breach.

```yaml
title: Directory replication by non-domain-controller account (DCSync)
logsource: { product: windows, service: security }
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
  filter_dc:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_dc
falsepositives:
  - Azure AD Connect / Entra Connect sync account (allowlist explicitly)
level: high
```
- **Expected false positives:** directory sync accounts, reporting jobs reading user tables (should not read hash columns).

## 9. Incident response playbook
1. **Triage:** determine which hash store leaked, algorithm and parameters, number of accounts, and exposure window.
2. **Contain:** close the access path (revoke DB credentials, remove replication rights, secure backups); revoke sessions for affected accounts.
3. **Eradicate:** force password resets (prioritizing admins and accounts with fast hashes); for AD, reset `krbtgt` twice and service-account passwords if NTDS.dit leaked.
4. **Recover:** migrate to Argon2id/bcrypt if not already; enforce MFA; notify users to change reused passwords elsewhere; meet breach-notification obligations.
5. **Lessons learned:** remove remaining fast hashes; tighten DB/backup access; add DCSync and bulk-read detections if missing.

## 10. Implementation checklist
- [ ] All password stores inventoried with hash formats
- [ ] Argon2id / scrypt / bcrypt with library-generated salts in use
- [ ] Legacy fast hashes wrapped; rehash-on-login enabled
- [ ] Pepper stored in KMS/HSM (if used)
- [ ] Breached/common password screening on set and change
- [ ] MFA enforced for admins and offered/required for users
- [ ] Login endpoint rate-limited to protect slow hashing
- [ ] LM hash storage disabled (`NoLMHash=1`)
- [ ] Replication rights limited to DCs and approved sync accounts
- [ ] NTDS.dit and DB backups encrypted and access-controlled
- [ ] DCSync and bulk user-table read alerts live
- [ ] Mass password reset runbook documented

## 11. References
- OWASP Password Storage Cheat Sheet
- NIST SP 800-63B Digital Identity Guidelines — Authentication and Lifecycle Management
- RFC 9106 (Argon2 memory-hard function)
- Microsoft — "Network security: Do not store LAN Manager hash value on next password change"
- CIS Microsoft Windows Server Benchmark — account and LSA settings
- MITRE ATT&CK T1110.002, T1003.006
