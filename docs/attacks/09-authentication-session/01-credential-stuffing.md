# Credential stuffing

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** High · **Related:** [Password spraying](../09-authentication-session/03-password-spraying.md), [Password brute force](../09-authentication-session/02-password-brute-force.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Phishing](../12-social-engineering/01-phishing.md)
> **Standards:** CWE-307 / MITRE ATT&CK T1110.004 / CAPEC-600 / OWASP Top 10 2021 A07 Identification and Authentication Failures, OWASP Automated Threats OAT-008

## 1. Summary

Credential stuffing replays username/password pairs leaked from other breaches against your login, exploiting password reuse. Because the attempts use real credentials and are spread across many IPs, a tiny success rate still yields large numbers of account takeovers. The single most important control is MFA (ideally phishing-resistant), backed by breached-password screening and bot-aware rate limiting at the login edge.

## 2. How the attack works

Attackers replay username/password pairs leaked from other breaches, exploiting password reuse across sites. Automated tooling tests millions of leaked pairs against a login endpoint. Because many users reuse passwords, a small success rate still yields thousands of takeovers.

To evade simple per-IP blocks, traffic is distributed across residential proxies, cloud ranges and botnets, and each source makes only a handful of attempts. Unlike brute force, each username is typically tried only once or twice, so per-account lockout rarely triggers. Signals instead show up in aggregate: elevated failure ratios, a high share of non-existent usernames, and many distinct usernames per IP or ASN.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker obtains leaked credential lists"] --> A2["Bot fleet distributes login attempts across proxies"]
    A2 --> A3["Login endpoint receives valid-looking pairs"]
    A3 --> A4["Reused password matches"]
    A4 --> A5["Account takeover and fraud"]
    C1["Edge rate limiting and bot management"] -.blocks.-> A2
    C2["Breached-password screening forces reset"] -.blocks.-> A4
    C3["MFA required"] -.blocks.-> A5
    C4["Generic login errors"] -.blocks.-> A3
    D1["Detect: failed-login ratio and distinct usernames per IP or ASN"] -.monitors.-> A3
    D2["Detect: leaked-credential risk detections"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** Users reuse passwords that appear in public breach corpora; the login accepts password-only authentication; no effective bot or rate controls at the edge.
- **Assets at risk / impact:** User accounts and stored payment data, loyalty points and gift balances, PII; downstream fraud, chargebacks, regulatory notification obligations, and support cost.
- **Affected environments:** Any Internet-facing login: web and mobile apps, APIs used by mobile clients, SSO portals, VPN and webmail portals.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | MFA required for all users (phishing-resistant for admins) | Prevent | P1 |
| Application | Breached-password screening at sign-up, change and login | Prevent | P1 |
| Edge | Per-IP / per-username / per-fingerprint rate limiting with HTTP 429 | Prevent | P1 |
| Edge | Managed bot / ATO protection (AWS WAF ATP, Cloudflare Bot Management, reCAPTCHA Enterprise) | Prevent | P2 |
| Application | One generic error for bad username or bad password | Prevent | P2 |
| Monitoring | Failed-login ratio and distinct-username alerts | Detect | P1 |
| Identity | Identity Protection "Leaked credentials" risk | Detect | P2 |
| Process | Forced reset and session revocation for compromised accounts | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every authentication entry point: web login, mobile API, legacy endpoints, SSO, VPN, webmail.
- Confirm whether each endpoint enforces MFA, has edge rate limits, and returns uniform errors.
- Measure baseline: daily logins, failure ratio, share of unknown-username failures, top source ASNs.
- Check whether the password policy screens against breached corpora (NIST SP 800-63B §5.1.1.2).

### Phase 2 — Implement

1. **Breached-password screening.** Screen passwords at sign-up, password change, and login against breached corpora, e.g. the Have I Been Pwned Pwned Passwords k-anonymity range API (send only the first 5 hex characters of the SHA-1) or an offline copy; force a reset on match.

```python
import hashlib, requests
def is_breached(password: str) -> bool:
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    r = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=3,
                     headers={"Add-Padding": "true"})
    r.raise_for_status()
    return any(line.split(":")[0] == suffix for line in r.text.splitlines())
```

2. **Edge rate limiting.** Rate-limit per source IP, per username, and per device fingerprint (nginx `limit_req`, AWS WAF rate-based rules, Cloudflare rate limiting) and return HTTP 429.

```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;
server {
    location = /login {
        limit_req zone=login burst=5 nodelay;
        limit_req_status 429;
        proxy_pass http://app_backend;
    }
}
```

3. **Bot / ATO protection.** Put managed bot and account-takeover protection in front of login: AWS WAF Bot Control plus the Account Takeover Prevention rule group (`AWSManagedRulesATPRuleSet`), Cloudflare Turnstile/Bot Management, or reCAPTCHA Enterprise risk scores.

```hcl
rule {
  name     = "ATP"
  priority = 1
  override_action { none {} }
  statement {
    managed_rule_group_statement {
      vendor_name = "AWS"
      name        = "AWSManagedRulesATPRuleSet"
      # configure login path and username/password fields per AWS docs
    }
  }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "atp"
    sampled_requests_enabled   = true
  }
}
```

4. **MFA.** Require MFA (Entra ID Conditional Access grant "Require multifactor authentication", Okta sign-on policies); prefer passkeys/FIDO2.
5. **Uniform errors.** Return one generic error ("Invalid username or password") with the same status and comparable timing for unknown users and wrong passwords.
6. **Per-username throttling in the app.** Keep a sliding-window counter keyed on normalized username (in Redis) independent of IP, so distributed attempts against one account are slowed.

### Phase 3 — Roll out

- **Pilot:** Run WAF rules in count/log mode for 1–2 weeks; enable breached-password screening at change/sign-up first.
- **Broad:** Enforce rate limits and bot challenges; enable screening at login with a forced-reset flow.
- **Enforce:** Make MFA mandatory with a deadline and enrollment campaign.
- **Compatibility risks:** Shared NAT/carrier-grade NAT users hitting IP limits; mobile apps that cannot render challenges (use SDK-based attestation); third-party API dependency for HIBP (cache, fail open with logging or use an offline copy).
- **Rollback:** Switch WAF rules back to count mode; raise rate thresholds via config without redeploy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Breached-password screening | Application engineering | M |
| Edge rate limits and WAF/bot rules | Platform / edge team | M |
| MFA rollout | Identity team | L |
| Detection rules and dashboards | SOC / detection engineering | S |
| Compromised-account playbook | Security operations + support | S |

## 7. Verification and testing

- CI test: registering or changing to a known-breached password (from a fixture list) is rejected.
- In staging, confirm a burst of logins from one client receives 429 responses after the configured threshold.
- Confirm the error body, status, and headers are identical for unknown user vs wrong password (automated comparison test).
- Review WAF metrics: ATP rule group labels appear on login traffic.
- Conditional Access What If tool: confirm a standard user signing in from an untrusted location requires MFA.

## 8. Detection and monitoring

**Log sources:** application auth logs, Entra ID sign-in logs, AWS WAF logs (ATP labels), CDN/bot management logs, Identity Protection risk detections.

**Key signals:** spikes in failed-login ratio; many distinct usernames per IP/ASN; high share of non-existent usernames; successful logins from new devices immediately followed by profile, payment, or email changes; Entra ID Identity Protection "Leaked credentials" risk detections.

```spl
index=app sourcetype=auth action=login
| bin _time span=10m
| stats count AS attempts, dc(username) AS users,
        sum(eval(if(result="unknown_user",1,0))) AS unknown,
        sum(eval(if(result="success",1,0))) AS ok BY _time, src_asn
| eval unknown_ratio = unknown / attempts
| where users > 50 AND unknown_ratio > 0.3
```

**Expected false positives:** large enterprise or mobile-carrier NATs, password-manager mass logins after outages, load tests (exclude test ranges).

## 9. Incident response playbook

1. **Triage:** Confirm the spike (failure ratio, unknown-username share); identify targeted endpoints, source ASNs, and any successful logins in the window.
2. **Contain:** Tighten edge rate limits, enable challenge mode for the login path, block abusive ASNs temporarily, require step-up MFA for logins in the window.
3. **Eradicate:** Force password reset and revoke all sessions/refresh tokens for accounts with successful logins from attack sources; reverse unauthorized changes (email, payout details).
4. **Recover:** Notify affected users, restore balances or loyalty points, monitor accounts for repeat access, relax emergency controls gradually.
5. **Lessons learned:** Review detection time, tune thresholds, accelerate MFA adoption, evaluate whether bot protection covered all endpoints (including mobile API).

## 10. Implementation checklist

- [ ] Inventory all login endpoints including mobile API and legacy portals
- [ ] Breached-password screening at sign-up, change and login
- [ ] Forced-reset flow when a password matches a breach corpus
- [ ] Per-IP, per-username and per-fingerprint rate limits returning 429
- [ ] Managed bot / ATO protection on the login path
- [ ] MFA required for all users, phishing-resistant for admins
- [ ] Generic login error with uniform status and timing
- [ ] CI test for breached-password rejection
- [ ] Staging test confirming 429 on bursts
- [ ] SIEM alert on failed-login ratio and distinct usernames per source
- [ ] Identity Protection leaked-credential risk routed to SOC
- [ ] Incident playbook with session revocation and user notification

## 11. References

- OWASP Credential Stuffing Prevention Cheat Sheet
- OWASP Authentication Cheat Sheet
- OWASP Automated Threats to Web Applications (OAT-008)
- NIST SP 800-63B Digital Identity Guidelines — Authentication and Lifecycle Management
- Have I Been Pwned Pwned Passwords API documentation
- AWS WAF Fraud Control Account Takeover Prevention documentation
- Microsoft Entra ID Protection risk detections documentation
- MITRE ATT&CK T1110.004 Credential Stuffing
