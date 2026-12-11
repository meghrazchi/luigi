# Account lockout DoS

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Password brute force](../09-authentication-session/02-password-brute-force.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Exposed RDP](../10-network/17-exposed-rdp.md), [Weak password policy](../09-authentication-session/19-weak-password-policy.md)
> **Standards:** CWE-645 / CAPEC-2 / MITRE ATT&CK T1110 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Account lockout DoS turns a security control against its users: an attacker deliberately submits wrong passwords for known usernames until the account lockout threshold trips, locking out legitimate users, executives, service accounts, or an entire directory. It is cheap, needs no valid credentials, and often comes as a side effect of password spraying or brute force against internet-facing login endpoints. The control that matters most is replacing hard, global lockout with smart, context-aware throttling (separate familiar and unfamiliar sources, progressive delays, MFA) and keeping on-premises directory logins off the internet.

## 2. How the attack works

Lockout policies count failed authentications per account and block the account when a threshold is reached, either for a fixed period or until an administrator unlocks it. Because the counter is tied to the account rather than to the source, anyone who can reach a login endpoint can trigger it.

In depth:
- **Username sources.** Usernames are often predictable (email format, `firstname.lastname`), harvested from public sources, or discovered through enumeration oracles on login and reset pages.
- **Internet-exposed directory auth.** OWA, ActiveSync, legacy ADFS, VPN portals, RDP and Citrix gateways often validate directly against Active Directory, so failures from the internet increment the same `badPwdCount` that governs workstation logons inside the network.
- **Administrator unlock.** With "Account lockout duration" set to 0, accounts stay locked until manually unlocked, so a script can keep an entire company locked out and overwhelm the help desk.
- **Service accounts.** Locking a service account used by applications or scheduled tasks breaks production systems — a high-impact, low-effort outcome.
- **Side effect of spraying.** Password spraying stays below the threshold on purpose, but misconfigured or overlapping policies, or careless attackers, cause mass lockouts that are the first visible symptom of an intrusion attempt.
- **Stale credentials.** Not every lockout is hostile: phones and mapped drives with old passwords cause repeated lockouts, and the same detections must distinguish them.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker collects usernames"] --> B["Repeated wrong passwords at login endpoint"]
    B --> C["Per-account failure counter increments"]
    C --> D["Threshold reached, account locked"]
    D --> E["Users and service accounts denied, help desk flooded"]
    U["Uniform login responses, no enumeration oracle"] -.blocks.-> A
    S["Smart lockout separating familiar and unfamiliar sources"] -.blocks.-> C
    R["Per-IP and per-device rate limits and bot protection"] -.blocks.-> B
    P["Directory auth not exposed, federated IdP with MFA"] -.blocks.-> B
    T["Auto-unlock duration and progressive delay"] -.blocks.-> E
    D --> M1["Detect: Event 4740 and Entra 50053 spikes"]
    B --> M2["Detect: one source failing across many accounts"]
```

## 4. Threat model

- **Preconditions:** a login endpoint reachable by the attacker; known or guessable usernames; a lockout policy keyed only on the account; no source-aware throttling.
- **Assets at risk / impact:** availability of user accounts and dependent services, help-desk capacity, service accounts running production jobs, and executives targeted during critical events.
- **Affected environments:** Active Directory domains with internet-facing OWA/ActiveSync/VPN/RDP/ADFS, Microsoft Entra ID, Okta and other IdPs, Linux PAM (`pam_faillock`), and custom web applications with per-account lockout.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity provider | Smart lockout (Entra ID Smart Lockout, ADFS Extranet Smart Lockout) | Prevent | P1 |
| Architecture | Do not expose AD-backed auth directly; front with IdP plus MFA | Prevent | P1 |
| Directory | Balanced lockout policy with automatic unlock duration | Prevent | P1 |
| Directory | Fine-grained password policies (PSOs) for service accounts | Prevent | P2 |
| Application | Progressive delays and per-IP/device throttling instead of hard lockout | Prevent | P1 |
| Application | Uniform responses to stop username enumeration | Prevent | P2 |
| Identity | Block legacy authentication protocols | Prevent | P1 |
| Monitoring | Alerts on lockout spikes and multi-account failures from one source | Detect | P1 |
| Response | Bulk-unlock and source-blocking runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export current domain lockout policy (`Get-ADDefaultDomainPasswordPolicy`) and any PSOs (`Get-ADFineGrainedPasswordPolicy -Filter *`).
- List every internet-facing endpoint that authenticates against AD directly (OWA, ActiveSync, VPN, RDP gateways, ADFS, legacy apps using LDAP bind).
- Review IdP lockout settings (Entra ID Smart Lockout threshold and duration; Okta or other IdP equivalents).
- Count lockout events per day for the past 30 days to establish a baseline (Event ID 4740 on domain controllers).
- Identify service accounts that authenticate interactively or over the network and could be locked.

### Phase 2 — Implement

1. **Set a balanced domain lockout policy.** Use a non-zero threshold high enough to tolerate typos and stale devices, an automatic "Account lockout duration" (not 0), and "Reset account lockout counter after" equal to or less than the duration. Align values with your chosen baseline (Microsoft security baseline or CIS Benchmark).

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity corp.example `
    -LockoutThreshold 10 `
    -LockoutDuration 00:15:00 `
    -LockoutObservationWindow 00:15:00
Get-ADDefaultDomainPasswordPolicy | Select-Object Lockout*
```

2. **Protect service accounts** with Group Managed Service Accounts (gMSA) where possible, and deny interactive and remote logon rights to the rest; use a PSO if they need different lockout settings.
3. **Enable ADFS Extranet Smart Lockout** with a threshold below the AD threshold, so failures from unfamiliar locations do not lock the account for users at familiar locations.

```powershell
Set-AdfsProperties -EnableExtranetLockout $true `
    -ExtranetLockoutThreshold 5 `
    -ExtranetObservationWindow (New-TimeSpan -Minutes 30) `
    -ExtranetLockoutMode AdfsSmartLockoutLogOnly
# After review, switch to enforcement:
Set-AdfsProperties -ExtranetLockoutMode AdfsSmartLockoutEnforce
```

4. **Entra ID Smart Lockout.** Keep Smart Lockout on; with password hash sync or pass-through auth, set its threshold lower than the AD threshold and its duration longer than the AD duration so cloud lockout triggers first. Block legacy authentication with Conditional Access and require MFA.
5. **Remove direct exposure.** Publish OWA, VPN and remote access through the IdP with MFA or a pre-authenticating gateway; do not expose RDP to the internet.
6. **Throttle in custom applications.** Key throttling on source IP and device, add progressive delays, and lock only per source-account pair rather than the account globally.

```python
import time
from redis import Redis

r = Redis()

def check_login_allowed(username: str, ip: str) -> float:
    """Return required delay in seconds; never hard-lock the account."""
    pair_fails = int(r.get(f"fail:{ip}:{username}") or 0)
    ip_fails = int(r.get(f"fail:ip:{ip}") or 0)
    if ip_fails > 100:
        raise PermissionError("source temporarily blocked")
    return min(2 ** max(pair_fails - 3, 0), 60) if pair_fails > 3 else 0.0

def record_failure(username: str, ip: str) -> None:
    for key in (f"fail:{ip}:{username}", f"fail:ip:{ip}"):
        r.incr(key)
        r.expire(key, 900)
```

7. **Linux PAM.** With `pam_faillock`, set an automatic `unlock_time` rather than permanent lockout.

```ini
# /etc/security/faillock.conf
deny = 5
fail_interval = 900
unlock_time = 600
```

8. **Uniform responses** for unknown users and wrong passwords to remove the enumeration oracle (see the enumeration plan).

### Phase 3 — Roll out

- **Pilot:** run ADFS smart lockout in log-only mode and review familiar/unfamiliar classification; test new AD values on a pilot OU via PSO.
- **Broad:** apply the domain policy, Entra ID settings and application throttling; block legacy auth after reviewing sign-in logs for dependencies.
- **Enforce:** switch ADFS to enforce mode; monitor lockout counts against baseline.
- **Compatibility risks:** blocking legacy auth breaks old mail clients and multifunction printers; higher thresholds slightly widen the guessing window (offset by MFA and banned-password lists). **Rollback:** revert GPO/policy values and ADFS mode with the same cmdlets.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Domain lockout policy and PSOs | Identity / AD team | S |
| ADFS / Entra ID smart lockout | Identity team | S |
| Remove direct AD exposure, MFA | Identity and network teams | L |
| Application throttling | Application developers | M |
| Detections and help-desk runbook | SOC / service desk | S |

## 7. Verification and testing

- **Policy:** `Get-ADDefaultDomainPasswordPolicy` and `Get-AdfsProperties | Select ExtranetLockout*` match the standard; `net accounts /domain` shows a non-zero lockout duration.
- **Functional test:** with a dedicated test account in staging, submit failures from an "unfamiliar" test source and confirm the account still signs in from a familiar one.
- **Application tests:** unit tests assert that failures from IP A do not delay logins for the same user from IP B, and that delays reset after the window.
- **Exposure:** authorized, in-scope external scan confirms no AD-backed login endpoint is reachable without IdP pre-authentication.

## 8. Detection and monitoring

**Log sources:** domain controller Security logs (4740 account locked out, 4625 failed logon, 4771 Kerberos pre-authentication failed, 4776 NTLM credential validation), ADFS logs, Entra ID `SigninLogs` (result code 50053 indicates a locked account), VPN and application auth logs.

**Key signals:** many accounts locked within a short window; one source failing across many usernames; lockouts of service or privileged accounts; failures for non-existent usernames.

```kql
SecurityEvent
| where EventID == 4740
| summarize Locked = dcount(TargetUserName), Accounts = make_set(TargetUserName, 50)
    by bin(TimeGenerated, 10m), CallerComputer = TargetDomainName
| where Locked > 10
| order by Locked desc
```

**Expected false positives:** users after password change with stale devices (mobile mail, mapped drives), scheduled tasks with old credentials, and automated tests. Note that in Event 4740 the caller computer name appears in the target domain field.

## 9. Incident response playbook

1. **Triage:** determine scope (how many accounts, which endpoints) and source (IPs, user agents, caller computers in 4740/4625).
2. **Contain:** block offending sources at the edge or IdP (named locations), enable smart lockout enforcement, temporarily raise thresholds if attack volume is high, and protect privileged accounts.
3. **Recover access:** bulk-unlock affected accounts via script once the source is blocked; prioritize service and executive accounts.
4. **Investigate:** check whether any failure sequence ended in success (spraying), and reset passwords or revoke sessions for those accounts.
5. **Eradicate:** remove the direct exposure that allowed the attack; fix enumeration oracles.
6. **Lessons learned:** tune thresholds and alerts, update help-desk scripts, and review service account protections.

```powershell
Search-ADAccount -LockedOut |
    Where-Object { $_.Enabled } |
    Unlock-ADAccount -Verbose
```

## 10. Implementation checklist

- [ ] Domain lockout duration non-zero (automatic unlock) and threshold per baseline
- [ ] Service accounts use gMSA or have interactive/network logon restricted
- [ ] ADFS Extranet Smart Lockout enabled in enforce mode
- [ ] Entra ID Smart Lockout tuned relative to AD values
- [ ] Legacy authentication blocked, MFA required
- [ ] No AD-backed login endpoint exposed directly to the internet
- [ ] Application throttling keyed on source and device, not global account lock
- [ ] Uniform login responses (no enumeration oracle)
- [ ] `pam_faillock` uses automatic `unlock_time`
- [ ] Alerts on 4740 spikes and Entra 50053 bursts
- [ ] Bulk-unlock runbook tested by service desk

## 11. References

- Microsoft Learn — Account lockout policy settings (Account lockout threshold, Account lockout duration, Reset account lockout counter after)
- Microsoft Learn — Microsoft Entra Smart Lockout
- Microsoft Learn — AD FS Extranet Lockout and Extranet Smart Lockout
- OWASP Authentication Cheat Sheet (account lockout section)
- NIST SP 800-63B — Digital Identity Guidelines, rate limiting (throttling)
- CIS Microsoft Windows Server Benchmark — Account Lockout Policy
- MITRE CWE-645: Overly Restrictive Account Lockout Mechanism; CAPEC-2: Inducing Account Lockout
