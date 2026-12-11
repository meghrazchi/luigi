# Fake account creation and bot sign-ups

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Promo, coupon and referral abuse](../29-business-logic-fraud/04-promo-coupon-and-referral-abuse.md), [Scalping and inventory hoarding bots](../29-business-logic-fraud/06-scalping-and-inventory-hoarding-bots.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md), [Enumeration and rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md)
> **Standards:** CWE-799 Improper Control of Interaction Frequency / MITRE ATT&CK T1585 Establish Accounts / OWASP Automated Threats OAT-019 Account Creation

## 1. Summary

Fake account creation is the automated or semi-automated registration of large numbers of accounts that do not represent real, distinct customers. Those accounts are then used for promo and referral abuse, spam, fake reviews, scalping, money-mule activity or to inflate platform metrics. It matters because every downstream fraud control that is "per account" becomes meaningless once an attacker can mint accounts for free. The control that matters most is risk-scoring the sign-up itself (device, network, email/phone quality and velocity) and making the cost of a new account rise with its risk, rather than relying on a single CAPTCHA.

## 2. How the attack works

The attacker treats the sign-up endpoint as a factory. Scripts or headless browsers submit registrations at scale, each with a fresh email address, phone number and apparent identity, then verify the accounts and park them until they are useful.

In depth:
- **Identity inputs at scale.** Disposable or catch-all email domains, plus-addressing and dot variants of one mailbox, and rented or virtual phone numbers make each account look unique to naive uniqueness checks.
- **Network and device disguise.** Residential proxy networks and device-fingerprint spoofing spread traffic across many IP addresses and "devices", defeating simple per-IP limits.
- **Human-assisted solving.** CAPTCHA-solving services and click farms pass challenges that only check "is this a human", which is why a challenge alone is not a control.
- **Aged and warmed accounts.** Accounts are often left dormant or given light activity for weeks so that age-based trust rules treat them as normal before they are used.
- **Synthetic identities.** On regulated platforms, fabricated identities combining real and invented attributes are used to pass KYC-lite onboarding.
- **Generated profiles.** Generative AI produces realistic names, bios and profile photos, so content-based heuristics alone degrade.

Why it matters: fake accounts are the raw material for most other abuse in this category. They multiply sign-up bonuses and referral rewards, let one buyer exceed per-customer purchase limits, provide disposable identities for card testing, and pollute recommendation and review systems. Large platforms publicly report removing fake accounts in very high volumes, which shows it is a constant, industrialized problem rather than an occasional event.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Bot farm obtains emails, phones, proxies"] --> B["Automated sign-up requests"]
    B --> C["Email or phone verification completed"]
    C --> D["Accounts aged and warmed"]
    D --> E["Accounts used for promo abuse, spam, scalping"]
    R["Edge rate limits and bot management"] -.blocks.-> B
    S["Sign-up risk score with step-up challenge"] -.blocks.-> B
    Q["Email and phone quality checks"] -.blocks.-> C
    L["Benefit gating on trust and linkage"] -.blocks.-> E
    G["Graph linkage of devices and payment instruments"] -.blocks.-> D
    B --> M1["Velocity alerts per ASN, device, email domain"]
    E --> M2["Cluster detection of linked accounts"]
```

## 4. Threat model

- **Preconditions:** a public self-service sign-up flow; a reward or capability granted per account (bonus, free trial, posting, purchase quota); uniqueness checks that compare only raw email or IP; no correlation between accounts.
- **Assets at risk / impact:** marketing budget (bonuses, referrals, free trials), inventory fairness, platform integrity (spam, fake reviews, manipulated rankings), infrastructure cost (free-tier compute abuse), regulatory exposure where accounts are used for money laundering, and skewed business metrics.
- **Affected environments:** consumer web and mobile apps, e-commerce, marketplaces, social networks, fintech and wallets, SaaS free tiers and cloud trials, gaming, ticketing.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Bot management / WAF bot rules on sign-up path | Prevent/Detect | P1 |
| Edge | Rate limits per IP, ASN, device and email domain | Prevent | P1 |
| Application | Sign-up risk scoring with adaptive step-up challenge | Prevent | P1 |
| Application | Email normalization and disposable-domain checks | Prevent | P1 |
| Application | Phone verification with line-type and reuse checks | Prevent | P2 |
| Business logic | Gate rewards and limits on account trust, not account existence | Prevent | P1 |
| Data | Link accounts by device, payment instrument, address | Detect | P2 |
| Monitoring | Velocity and cluster alerts on new registrations | Detect | P2 |
| Response | Bulk suspend and claw back benefits for linked clusters | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every account-creation path: web, mobile app, partner APIs, social login, guest-to-account conversion and internal tools.
- Measure baseline: daily registrations, share verified, share from disposable domains, share never active after 30 days, accounts per device fingerprint and per payment instrument.
- List every per-account benefit (sign-up credit, referral payout, free trial, purchase quota, posting rights) and the abuse loss each one has caused.
- Check whether sign-up endpoints reveal account existence (link with account-enumeration findings).

### Phase 2 — Implement

1. **Edge rate limiting.** Apply tight limits to the sign-up and verification endpoints separately from login.

```nginx
limit_req_zone $binary_remote_addr zone=signup_ip:10m rate=5r/m;
limit_req_status 429;

server {
    location = /api/signup {
        limit_req zone=signup_ip burst=3 nodelay;
        proxy_pass http://app_backend;
    }
}
```

2. **Managed bot rules.** Enable vendor bot protection on the sign-up path, for example AWS WAF Fraud Control account creation fraud prevention (managed rule group `AWSManagedRulesACFPRuleSet`), Cloudflare Bot Management or Akamai Bot Manager.
3. **Adaptive challenge.** Use an invisible challenge (Cloudflare Turnstile, Google reCAPTCHA Enterprise, hCaptcha) and verify the token server-side on every sign-up. Treat a pass as one signal, not proof of legitimacy.

```python
import requests

def verify_turnstile(token: str, remote_ip: str, secret: str) -> bool:
    resp = requests.post(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        data={"secret": secret, "response": token, "remoteip": remote_ip},
        timeout=5,
    )
    result = resp.json()
    return bool(result.get("success")) and result.get("action") == "signup"
```

4. **Email normalization and quality.** Normalize addresses before the uniqueness check, block known disposable domains (for example the open-source disposable-email-domains list) and require verification before any benefit is granted.

```python
GMAIL_LIKE = {"gmail.com", "googlemail.com"}

def normalize_email(addr: str) -> str:
    local, _, domain = addr.strip().lower().partition("@")
    local = local.split("+", 1)[0]          # drop plus-addressing
    if domain in GMAIL_LIKE:
        local = local.replace(".", "")      # dots are ignored by this provider
        domain = "gmail.com"
    return f"{local}@{domain}"

def is_disposable(addr: str, disposable_domains: set[str]) -> bool:
    return addr.rsplit("@", 1)[-1] in disposable_domains
```

5. **Risk score at sign-up.** Combine IP reputation and type (data center, known proxy), ASN velocity, device fingerprint reuse, email age/quality, phone line type (VoIP vs mobile) and behavioral signals into a score. Low risk passes, medium risk gets a step-up (phone verification), high risk is held for review or silently denied benefits.
6. **Benefit gating.** Grant sign-up credits and referral rewards only after a trust milestone (first paid order, verified payment instrument not linked to other accounts, cooling period). Enforce purchase limits per linked identity, not per account.
7. **Linkage store.** Persist hashed device IDs, normalized email, phone, payment fingerprint and shipping address per account so clusters can be queried.

### Phase 3 — Roll out

- **Pilot:** run the risk score in log-only mode for two to four weeks, label outcomes and tune thresholds.
- **Broad:** enable step-up challenges for medium risk; enable benefit gating for new sign-ups only.
- **Enforce:** block high-risk sign-ups and disposable domains; apply cluster suspensions.
- **Compatibility risks:** legitimate users behind carrier-grade NAT, corporate proxies or privacy relays (iCloud Private Relay, VPNs) may score higher; challenges hurt accessibility. **Rollback:** keep thresholds in feature flags so step-up can revert to log-only instantly; provide an accessible fallback verification path.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Edge rate limits and bot rules | Platform / network security | S |
| Challenge integration and server-side verification | Application developers | S |
| Email/phone normalization and quality checks | Application developers | M |
| Risk scoring and linkage store | Fraud / trust and safety engineering | L |
| Benefit gating rules | Product and growth team with fraud team | M |
| Detection dashboards and alerts | SOC / fraud analytics | M |

## 7. Verification and testing

- **Unit tests:** `normalize_email` maps plus-addressed and dotted variants to one canonical address; disposable domains are rejected; uniqueness check uses the normalized form.
- **Challenge verification:** integration test submits sign-ups with a missing, expired and reused token and asserts all are rejected server-side.
- **Rate limits:** an authorized, in-scope load test against staging confirms HTTP 429 after the configured threshold per IP and per device.
- **Benefit gating:** test that a new unverified account cannot receive sign-up credit or referral payout until the trust milestone is met.
- **Red-team exercise:** an authorized, in-scope exercise measures how many accounts a tester can create per hour from one device and network, before and after controls.
- **Metrics:** track the share of new accounts that never transact and the share linked to an existing cluster; both should fall after rollout.

## 8. Detection and monitoring

**Log sources:** sign-up API logs, WAF/bot-management logs, email/SMS verification provider logs, device-fingerprinting service, payments and rewards ledger.

**Key signals:**
- Registration spikes from one ASN, data-center ranges or a single email domain.
- Many accounts sharing a device fingerprint, payment fingerprint, phone prefix block or shipping address.
- Very short form-fill times, identical user-agent strings, sequential or patterned usernames.
- Accounts verified but dormant, then activated together on a promotion launch.

```spl
index=app_signups action=signup_success earliest=-1h
| stats count dc(normalized_email) AS emails dc(device_id) AS devices BY asn email_domain
| where count > 50 AND devices < (count / 5)
| sort - count
```

`app_signups` and its field names are placeholders for your own sign-up event index.

**Expected false positives:** marketing campaigns and launches, university or corporate networks, mobile carrier NAT, family members sharing a device, and QA test accounts.

## 9. Incident response playbook

1. **Triage:** confirm the spike is abnormal versus campaign traffic; identify the shared attributes (ASN, domain, device, referral code) of the suspect cohort.
2. **Contain:** raise challenge level or temporarily require phone verification for sign-ups matching the pattern; pause the targeted promotion or referral program.
3. **Scope:** expand the cluster via the linkage store; quantify benefits granted, orders placed and content posted by the cluster.
4. **Eradicate:** suspend or restrict the cluster, revoke unredeemed credits and referral payouts, remove spam and fake reviews.
5. **Recover:** restore inventory and promotion budgets; reverse fraudulent payouts where possible; contact any real users wrongly caught through an appeal path.
6. **Lessons learned:** add the new signals to the risk model, adjust benefit gating, and record the cost of the event to justify control investment.

## 10. Implementation checklist

- [ ] All account-creation paths inventoried, including APIs and social login
- [ ] Edge rate limits on sign-up and verification endpoints
- [ ] Managed bot rules enabled on the sign-up path
- [ ] Challenge tokens verified server-side with action binding
- [ ] Email normalization applied before uniqueness checks
- [ ] Disposable email domains blocked and list updated regularly
- [ ] Phone line-type and reuse checks for step-up verification
- [ ] Sign-up risk score in production with tunable thresholds
- [ ] Rewards and quotas gated on trust milestones and linked identity
- [ ] Linkage store for device, payment, address and phone
- [ ] Velocity and cluster alerts routed to the fraud team
- [ ] Playbook for bulk suspension and benefit claw-back
- [ ] Accessible fallback path and appeal process for false positives

## 11. References

- OWASP Automated Threats to Web Applications — OAT-019 Account Creation
- OWASP Automated Threats Handbook
- MITRE CWE-799: Improper Control of Interaction Frequency
- MITRE ATT&CK T1585 Establish Accounts
- NIST SP 800-63A — Digital Identity Guidelines, Enrollment and Identity Proofing
- AWS WAF Fraud Control account creation fraud prevention (ACFP) documentation
- Cloudflare Turnstile and Google reCAPTCHA Enterprise developer documentation
