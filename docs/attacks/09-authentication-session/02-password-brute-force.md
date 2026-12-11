# Password brute force

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** CWE-307 / CWE-521 / MITRE ATT&CK T1110.001, T1110.002 / CAPEC-49 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Password brute force is automated guessing of one account's password until it succeeds — online against a login service, or offline against stolen hashes. It succeeds against short or weak passwords, unthrottled logins, and fast hashes. The controls that matter most are MFA plus throttling/lockout for online attacks, and slow salted hashing (Argon2id/bcrypt) for offline attacks.

## 2. How the attack works

Automated tooling repeatedly guesses one account's password until it succeeds. It is effective against short or weak passwords and against logins that do not throttle. Online brute force is slow (bounded by network round-trips and server throttling) but works where there is no lockout. Offline brute force against stolen password hashes is far faster, limited only by attacker hardware and the cost of the hash function — which is why fast, unsalted hashes (MD5, SHA-1, NTLM) fall quickly while memory-hard hashes do not.

Common online targets include web logins, SSH, RDP, VPN portals, mail protocols (IMAP/POP/SMTP AUTH) and database listeners exposed to the network.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    subgraph Online
    O1["Attacker targets one account on a login service"] --> O2["Repeated password guesses"]
    O2 --> O3["Weak password guessed"]
    O3 --> O4["Account access"]
    end
    subgraph Offline
    F1["Attacker steals password hash database"] --> F2["High-speed offline guessing"]
    F2 --> F3["Plaintext password recovered"]
    end
    C1["Lockout or progressive throttling"] -.blocks.-> O2
    C2["Length policy and blocklist"] -.blocks.-> O3
    C3["MFA"] -.blocks.-> O4
    C4["Argon2id or bcrypt with per-hash salt"] -.blocks.-> F2
    C5["Disable password auth on SSH"] -.blocks.-> O1
    D1["Detect: 4625, 4771, 4740 bursts and auth.log failures"] -.monitors.-> O2
```

## 4. Threat model

- **Preconditions:** Password-based auth exposed to the attacker; weak or short password on the target account; no or weak throttling; for offline attacks, access to the hash store and a fast hash algorithm.
- **Assets at risk / impact:** The targeted account (often admin/root or service accounts), data and systems it can reach, lateral movement.
- **Affected environments:** Web apps, SSH/RDP/VPN, Active Directory, Linux PAM, databases, network devices, any password store.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | MFA on all remote access and privileged accounts | Prevent | P1 |
| Application | Argon2id (m=19 MiB, t=2, p=1) or bcrypt cost ≥ 12 | Prevent | P1 |
| OS / Directory | Account lockout (AD) and `pam_faillock` (Linux) | Prevent | P1 |
| Host | SSH key-only auth, `MaxAuthTries 3`, fail2ban | Prevent | P1 |
| Application | Progressive per-account delay and per-IP throttling | Prevent | P2 |
| Policy | Minimum length 12–15 chars with blocklist, no composition rules | Prevent | P2 |
| Monitoring | Alerts on 4625/4771/4740 and auth.log bursts | Detect | P1 |
| Process | Reset and investigate locked/compromised accounts | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all exposed password-authenticated services (external scan of your own ranges, authorized, in scope).
- Audit hash formats in each user store (prefixes such as `$argon2id$`, `$2b$`, or legacy unsalted hex digests).
- Check AD lockout policy (`Get-ADDefaultDomainPasswordPolicy`), Linux `faillock.conf`, and `sshd -T` output on all hosts.
- Identify accounts exempt from MFA.

### Phase 2 — Implement

1. **Hashing.** Hash with Argon2id (OWASP baseline: m=19 MiB, t=2, p=1) or bcrypt cost ≥ 12 via a vetted library (`argon2-cffi`, `golang.org/x/crypto/argon2`, Spring `Argon2PasswordEncoder`); salts are generated per hash by the library.

```python
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
stored = ph.hash(password)                 # at registration
ph.verify(stored, attempt)                 # raises VerifyMismatchError on failure
if ph.check_needs_rehash(stored):
    stored = ph.hash(attempt)              # upgrade parameters transparently
```

   For legacy hashes, rehash transparently at the next successful login, or wrap the old hash (Argon2id over the legacy digest) to protect all records immediately.

2. **AD lockout.** Set Account Lockout Policy under `Computer Configuration\Windows Settings\Security Settings\Account Policies\Account Lockout Policy` (e.g. threshold 10, duration/reset 15 min).

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity corp.example `
  -LockoutThreshold 10 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00 `
  -MinPasswordLength 14
```

3. **Linux PAM.** Use `pam_faillock` in `/etc/security/faillock.conf`.

```ini
# /etc/security/faillock.conf
deny = 5
unlock_time = 900
fail_interval = 900
audit
```

4. **SSH.** `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `MaxAuthTries 3` in `sshd_config`; add fail2ban for any remaining password-based services.

```ini
# /etc/fail2ban/jail.local
[sshd]
enabled  = true
maxretry = 5
findtime = 10m
bantime  = 1h
```

5. **Web apps.** Progressive delay per account plus per-IP throttling; enforce a minimum length of 12–15 characters with a blocklist instead of composition rules. Prefer temporary throttling over permanent lockout to avoid lockout-based DoS.
6. **MFA.** Require MFA for all remote and privileged access.

### Phase 3 — Roll out

- **Pilot:** Apply lockout and faillock to a test OU / host group; deploy SSH key-only to a subset after verifying all admins have keys.
- **Broad:** Roll GPO and config management (Ansible/Puppet) to all hosts; enable rehash-on-login.
- **Enforce:** Remove password SSH everywhere; enforce MFA.
- **Compatibility risks:** Service accounts with stale passwords causing lockouts (find with 4740 source); automation using SSH passwords; Argon2 memory cost on small containers (size accordingly).
- **Rollback:** Revert GPO link or config management role; `faillock --user <u> --reset` to clear locks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Password hashing migration | Application engineering | M |
| AD lockout GPO | Directory / Windows team | S |
| PAM faillock and SSH hardening | Linux platform team | S |
| Web throttling | Application engineering | M |
| Detection rules | SOC | S |

## 7. Verification and testing

- `sshd -T | grep -Ei 'passwordauthentication|maxauthtries'` returns `passwordauthentication no` and `maxauthtries 3`.
- `net accounts /domain` or `Get-ADDefaultDomainPasswordPolicy` shows the lockout threshold and duration.
- Confirm stored hashes start with `$argon2id$` or `$2b$12$` (query a sample, never export hashes).
- Unit test: N failed logins for one account produce increasing delay or 429; a correct password after the window succeeds.
- `faillock --user testuser` shows recorded failures after a controlled test.

## 8. Detection and monitoring

**Log sources:** Windows Security log on DCs, Linux journald / `auth.log` / `secure`, fail2ban log, application auth logs.

**Key signals:** bursts of Windows Security event 4625 (failed logon) or 4771 (Kerberos pre-auth failed) against one account; 4740 (account locked out); "Failed password" bursts; fail2ban ban events.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h) and EventID in (4625, 4771)
| summarize Failures = count(), Sources = dcount(IpAddress)
    by TargetAccount, bin(TimeGenerated, 10m)
| where Failures > 20
```

**Expected false positives:** services using an expired password, users with stale credentials on mobile devices, misconfigured scripts.

## 9. Incident response playbook

1. **Triage:** Identify the targeted account, source(s), service, and whether any success (4624 / "Accepted") followed the failures.
2. **Contain:** Block source IPs at the firewall/WAF; if a success occurred, disable the account and revoke sessions.
3. **Eradicate:** Reset the password, enforce MFA on the account, remove any persistence (SSH keys, new accounts) created after compromise.
4. **Recover:** Re-enable the account with new credentials; restore impacted services.
5. **Lessons learned:** Close the exposed service or move it behind VPN; verify lockout and hashing settings covered it.

## 10. Implementation checklist

- [ ] Exposed password services inventoried
- [ ] Argon2id or bcrypt ≥ 12 for all stored passwords; legacy hashes rehashed
- [ ] AD lockout policy configured and verified
- [ ] `pam_faillock` configured on Linux hosts
- [ ] SSH password auth disabled, `MaxAuthTries 3`
- [ ] fail2ban on remaining password services
- [ ] Web progressive delay and per-IP throttling
- [ ] Length-based password policy with blocklist
- [ ] MFA for remote and privileged access
- [ ] Alerts on 4625/4771/4740 bursts and auth.log failures
- [ ] IR runbook for compromised accounts

## 11. References

- OWASP Password Storage Cheat Sheet
- OWASP Authentication Cheat Sheet
- NIST SP 800-63B Digital Identity Guidelines
- CIS Microsoft Windows Server Benchmark — Account Lockout Policy
- CIS Distribution Independent Linux / RHEL Benchmark — PAM and SSH sections
- OpenSSH `sshd_config` manual page
- RFC 9106 Argon2 Memory-Hard Function
- MITRE ATT&CK T1110 Brute Force
