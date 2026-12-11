# Weak password policy

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Password spraying](../09-authentication-session/03-password-spraying.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [SSH weak configuration](../10-network/21-ssh-weak-configuration.md)
> **Standards:** CWE-521 / MITRE ATT&CK T1110 / CAPEC-16 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

A weak password policy lets users and administrators choose passwords that are short, common, previously breached or trivially derived from the organization or season. Those passwords fall quickly to spraying, stuffing and offline cracking, and every other identity control then rests on a weak base. The control that matters most is a modern policy aligned with NIST SP 800-63B: long minimum length, a blocklist of breached and context-specific passwords, no forced periodic rotation, and phishing-resistant MFA so the password is never the only factor.

## 2. How the attack works

Attackers rarely need to guess random strings. They rely on how humans respond to policy: when rules demand "eight characters with one uppercase, one digit and one symbol", the result is predictable patterns such as a capitalized word plus a year and an exclamation mark.

In depth:
- **Online guessing.** Spraying tries a handful of the most common policy-compliant passwords against many accounts, staying under lockout thresholds. A weak policy guarantees some hits in a large directory.
- **Credential reuse.** Without a breached-password check, users keep passwords already exposed in public breach corpora, which credential-stuffing tools replay.
- **Offline cracking.** When hashes leak (database dump, NTDS.dit, Kerberos service tickets, captured NTLM challenge-responses), short passwords fall quickly on commodity GPUs. Length is the dominant factor in resistance.
- **Counterproductive rules.** Forced 60- or 90-day rotation drives incremental changes (Spring2026 to Summer2026); low maximum lengths and banned characters block passphrases and password managers; hint questions and truncation weaken further.
- **Inconsistent enforcement.** The web app has a strong policy but service accounts, local admin accounts, network devices, legacy LDAP apps or database logins do not.

Weak passwords remain a leading initial-access vector in breach reports precisely because policy, not user effort, determines most of the outcome.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Policy allows short or common passwords"] --> B["Users pick predictable passwords"]
    B --> C["Spraying, stuffing or offline cracking"]
    C --> D["Valid credential obtained"]
    D --> E["Account access and lateral movement"]
    L["Length minimum 15 and max at least 64"] -.blocks.-> B
    BL["Breached and banned password blocklist"] -.blocks.-> B
    H["Slow salted hashing Argon2id or bcrypt"] -.blocks.-> C
    RL["Rate limiting and smart lockout"] -.blocks.-> C
    M["Phishing-resistant MFA"] -.blocks.-> E
    C --> D1["Failed logon and spray pattern alerts"]
    D --> D2["Policy change audit events"]
```

## 4. Threat model

- **Preconditions:** a system accepts short, common or breached passwords; authentication is reachable by the attacker (internet-facing or from an internal foothold) or hashes are obtainable; MFA is absent or bypassable for some accounts.
- **Assets at risk / impact:** user and administrator accounts, service accounts with broad rights, VPN and email access, and everything reachable from them; a single weak domain admin or service account can compromise a directory.
- **Affected environments:** Active Directory and Microsoft Entra ID, Linux PAM, web and mobile applications with local accounts, databases, network devices, SaaS tenants without SSO enforcement.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Minimum length 15 for password-only, at least 8 with MFA, allow 64+ | Prevent | P1 |
| Policy | Blocklist of breached, common and org-specific words | Prevent | P1 |
| Policy | No composition rules or periodic rotation; change on evidence of compromise | Prevent | P1 |
| Directory | Fine-grained policies for admins and service accounts (longer length) | Prevent | P1 |
| Directory | Microsoft Entra Password Protection or equivalent banned-list agent | Prevent | P1 |
| Application | Argon2id, scrypt or bcrypt with per-user salt | Prevent | P1 |
| Authentication | MFA, preferably phishing-resistant, for all users | Prevent | P1 |
| Authentication | Rate limiting, smart lockout, spray detection | Prevent/Detect | P2 |
| Accounts | Managed or group managed service accounts instead of static passwords | Prevent | P2 |
| Monitoring | Audit policy changes and spray patterns | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Collect current policies everywhere: AD Default Domain Policy and fine-grained password policies (`Get-ADDefaultDomainPasswordPolicy`, `Get-ADFineGrainedPasswordPolicy -Filter *`), Entra settings, `/etc/security/pwquality.conf`, application validators, database and network-device settings.
- Find exceptions: accounts with `PasswordNeverExpires` combined with old `pwdLastSet`, `PASSWD_NOTREQD` flag set, service accounts with static passwords.
- With authorization and under strict handling rules, run an offline password audit against a copy of hashes to measure exposure to breached lists (for example a tool that compares NT hashes against a breached-hash corpus), reporting only counts and account names.
- Check how application passwords are hashed and whether maximum length or character restrictions exist.

### Phase 2 — Implement

1. **Application validator.** Enforce length and a breached-password check using the k-anonymity range API, which sends only the first five hex characters of the SHA-1 hash.

```python
import hashlib, requests

MIN_LEN, MAX_LEN = 15, 128
BANNED = {"companyname", "productname", "welcome", "password"}

def password_problems(pw: str, username: str) -> list[str]:
    problems = []
    if not MIN_LEN <= len(pw) <= MAX_LEN:
        problems.append(f"Use between {MIN_LEN} and {MAX_LEN} characters.")
    low = pw.lower()
    if username.lower() in low or any(w in low for w in BANNED):
        problems.append("Avoid your username or company words.")
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    resp = requests.get(f"https://api.pwnedpasswords.com/range/{sha1[:5]}", timeout=3)
    if any(line.split(":")[0] == sha1[5:] for line in resp.text.splitlines()):
        problems.append("This password appears in known breaches.")
    return problems
```

2. **Hash storage.** Use Argon2id (for example `argon2-cffi` `PasswordHasher()` with defaults or stronger), bcrypt or scrypt; never unsalted fast hashes. Allow long passphrases and all printable and Unicode characters.
3. **Active Directory fine-grained policy** for privileged and service accounts.

```powershell
New-ADFineGrainedPasswordPolicy -Name "PSO-Privileged" -Precedence 10 `
  -MinPasswordLength 20 -ComplexityEnabled $false -PasswordHistoryCount 24 `
  -LockoutThreshold 10 -LockoutDuration "00:15:00" `
  -LockoutObservationWindow "00:15:00" -MaxPasswordAge "0.00:00:00" `
  -ReversibleEncryptionEnabled $false
Add-ADFineGrainedPasswordPolicySubject -Identity "PSO-Privileged" `
  -Subjects "Tier0-Admins","Service-Accounts"
```

4. **Domain baseline (GPO).** Under Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Password Policy, raise "Minimum password length"; enable "Relax minimum password length limits" on supported versions to go beyond 14; keep "Store passwords using reversible encryption" disabled.
5. **Banned-password agent.** Deploy Microsoft Entra Password Protection (DC agent and proxy) with a custom banned list of company, product and location terms; run in Audit mode first, then Enforced.
6. **Linux PAM.**

```ini
# /etc/security/pwquality.conf
minlen = 15
dictcheck = 1
usercheck = 1
enforce_for_root
retry = 3
```

7. **Remove rotation and composition rules** for users once MFA and the blocklist are in place; require change only on evidence of compromise. Replace service-account passwords with gMSAs or vault-managed secrets.
8. **MFA everywhere,** prioritizing phishing-resistant methods (FIDO2/passkeys, certificate-based) for administrators.

### Phase 3 — Roll out

- **Pilot:** apply the new validator and banned list in audit or warn mode for one business unit; measure rejection rates and helpdesk calls.
- **Broad:** enforce at next password change for all users; publish passphrase guidance and promote a password manager.
- **Enforce:** force resets for accounts found in breached-hash audits; then retire periodic expiry for MFA-protected users.
- **Compatibility risks:** legacy apps or devices may truncate or cap length, or break on special characters; LDAP-integrated systems may cache old policy. **Rollback:** fine-grained policies and the banned-list agent can be switched back to audit mode without touching user passwords.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Policy standard aligned with NIST SP 800-63B | Security architecture / GRC | S |
| AD fine-grained policies and GPO changes | Directory / identity team | S |
| Banned-password agent deployment | Identity team | M |
| Application validator and hashing migration | Application developers | M |
| Breached-hash audit and forced resets | Identity team / SOC | M |
| MFA rollout | Identity team | L |

## 7. Verification and testing

- **Config checks:** `Get-ADDefaultDomainPasswordPolicy` and `Get-ADResultantPasswordPolicy -Identity <user>` show the expected length for admins and service accounts; `grep minlen /etc/security/pwquality.conf` on Linux baselines.
- **Unit tests:** the validator rejects a known breached password, a short password and one containing the username, and accepts a long passphrase with spaces and Unicode.
- **Hash check:** confirm stored hashes carry the Argon2id or bcrypt prefix and no legacy fast-hash rows remain.
- **Periodic audit:** repeat the authorized offline breached-hash comparison quarterly and track the count trending to zero.
- **Account flags:** confirm no enabled accounts have `PASSWD_NOTREQD` set.

## 8. Detection and monitoring

**Log sources:** Windows Security logs on domain controllers (4625 failed logon, 4740 lockout, 4723 and 4724 password change and reset, 4739 domain policy changed, 5136 directory object modified for password settings objects), Entra sign-in logs, application authentication logs, Linux `auth.log`/`secure`.

**Key signals:** many accounts failing with few passwords from one source (spray), policy weakening events, password-settings object modifications, new accounts with non-expiring passwords.

```kql
SecurityEvent
| where EventID == 4625
| summarize Accounts = dcount(TargetUserName), Attempts = count()
    by IpAddress, bin(TimeGenerated, 30m)
| where Accounts > 20 and Attempts < Accounts * 3
```

**Expected false positives:** misconfigured services retrying stale credentials, password-change waves after a forced reset, NAT gateways aggregating many users.

## 9. Incident response playbook

1. **Triage:** confirm whether the alert is spraying, stuffing or a policy change; list accounts with successful logons from the same source.
2. **Contain:** block source IPs, force password reset and session revocation for compromised accounts, require MFA re-registration if MFA changes occurred.
3. **Eradicate:** revert any unauthorized policy weakening; run the breached-password audit and reset all hits; rotate service-account credentials.
4. **Recover:** restore access for affected users with verified identity; review mailbox rules and access granted during compromise.
5. **Lessons learned:** close remaining policy exceptions, extend MFA coverage, add newly observed guess patterns to the banned list.

## 10. Implementation checklist

- [ ] Written password standard aligned with NIST SP 800-63B
- [ ] Minimum length 15 for password-only, maximum at least 64, all characters allowed
- [ ] Breached and organization-specific blocklist enforced at set and change
- [ ] Composition rules and periodic expiry removed for MFA-protected users
- [ ] Fine-grained policy with longer length for admins and service accounts
- [ ] Banned-password agent in enforced mode on all domain controllers
- [ ] Application passwords hashed with Argon2id, scrypt or bcrypt
- [ ] `pwquality` baseline on Linux hosts
- [ ] Service accounts migrated to gMSA or vault-managed secrets
- [ ] MFA enforced for all users, phishing-resistant for admins
- [ ] Alerts on spray patterns and policy changes (4739, 5136)
- [ ] Quarterly authorized breached-hash audit

## 11. References

- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management (memorized secrets / passwords)
- OWASP Authentication Cheat Sheet
- OWASP Password Storage Cheat Sheet
- Microsoft Learn — Microsoft Entra Password Protection
- Microsoft Learn — Fine-grained password policies in Active Directory
- CIS Benchmarks for Microsoft Windows Server — Account Policies section
- CIS Critical Security Controls v8 — Control 5 Account Management
- MITRE CWE-521: Weak Password Requirements
