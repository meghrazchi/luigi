# Promo, coupon and referral abuse

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [Gift card fraud](../29-business-logic-fraud/07-gift-card-fraud.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Enumeration and rate limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** CWE-840 Business Logic Errors / CWE-837 Improper Enforcement of a Single, Unique Action / CWE-799 Improper Control of Interaction Frequency / OWASP Automated Threats OAT-002 Token Cracking and OAT-019 Account Creation

## 1. Summary

Promo abuse turns marketing incentives into a source of profit for fraudsters: guessing or leaking coupon codes, redeeming "one per customer" offers many times, stacking discounts that were never meant to combine, and farming referral bonuses with fake or colluding accounts. Each incident may be small, but automated abuse can consume an entire campaign budget, distort growth metrics and fund resale operations. The control that matters most is enforcing eligibility server-side against a real identity signal (verified account, device, payment fingerprint, address), with single-use and stacking rules enforced atomically in the database.

## 2. How the attack works

Promotions are designed for acquisition and loyalty, so they deliberately reduce friction. Abusers exploit the gap between the marketing intent ("one per new customer") and what the system actually checks (often just an email address or a code string).

In depth:
- **Code guessing and leakage.** Short or patterned codes can be enumerated; single-use codes meant for one recipient are posted on coupon and deal-sharing sites; staff or partner codes with large discounts leak.
- **Multi-accounting.** "New customer" offers are claimed repeatedly using disposable or plus-addressed emails, virtual phone numbers and fresh device profiles, often with automated sign-ups.
- **Referral farming.** The same person refers their own fake accounts, or groups trade referrals, to collect bonuses that become credit, cash or free products.
- **Stacking and edge cases.** Combining incompatible codes, applying a code after price changes, or using a percentage discount on items that should be excluded, such as gift cards.
- **Race conditions.** Parallel requests redeem a single-use code several times before the "used" flag is written.
- **Refund and resale.** Goods bought with discounts are resold or returned for full-value credit; referral credits are cashed out through gift card purchases.

The impact is direct cost, inaccurate customer acquisition metrics, inventory drained by resellers, and in fintech and delivery apps, organized rings that treat sign-up bonuses as income. Insiders who create or share high-value codes are a related risk.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Abuser obtains or guesses promo code"] --> B["Creates many accounts or devices"]
    B --> C["Applies code or referral at sign-up or checkout"]
    C --> D["Parallel or stacked redemptions"]
    D --> E["Credit, discounts or goods obtained"]
    E --> F["Resale, refund or cash-out"]
    H["High-entropy single-use codes bound to recipient"] -.blocks.-> A
    I["Identity signals: device, payment, address, phone"] -.blocks.-> B
    R["Rate limits on code validation"] -.blocks.-> A
    U["Unique constraints and stacking rules in DB"] -.blocks.-> D
    P["Delayed referral payout after qualifying activity"] -.blocks.-> F
    C --> M1["Redemptions per device or card alert"]
    B --> M2["Referral graph clustering"]
```

## 4. Threat model

- **Preconditions:** eligibility is checked only by email or by code string; codes are guessable or shareable; single-use and stacking rules are enforced in application code without atomic database guarantees; referral rewards pay out immediately.
- **Assets at risk / impact:** marketing budget, margin, inventory, stored credit balances, accuracy of growth and attribution metrics, and fairness for legitimate customers.
- **Affected environments:** e-commerce, food and grocery delivery, ride-hailing, subscription and streaming trials, fintech and neobank sign-up bonuses, cryptocurrency exchanges, mobile games and loyalty programs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Define eligibility, stacking and exclusion rules per campaign before launch | Prevent | P1 |
| Code generation | High-entropy random codes from a CSPRNG, bound to recipient where intended | Prevent | P1 |
| Data | Unique constraints for one redemption per code and per eligible identity | Prevent | P1 |
| Application | Server-side stacking, exclusion and minimum-spend rules | Prevent | P1 |
| Identity | Eligibility tied to device, payment fingerprint, phone and address, not email alone | Prevent | P1 |
| Edge | Rate limits and bot challenge on code validation and sign-up | Prevent | P2 |
| Referral | Payout only after qualifying paid activity and a holding period | Prevent | P2 |
| Governance | Approval workflow, caps and expiry for high-value codes | Prevent | P2 |
| Monitoring | Redemptions per device, payment fingerprint and referral cluster | Detect | P2 |
| Response | Campaign kill switch and credit claw-back | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List active campaigns, code types (public, single-use, staff, partner, referral) and their per-campaign budget and caps.
- Check code format and length, whether codes are sequential or derived, and who can create them.
- Review how eligibility is checked and which identity attributes are used.
- Find redemption code paths that check "already used" and then write, without a transaction or constraint.
- Analyze past redemptions: redemptions per device, card fingerprint, shipping address and referrer; ratio of referred accounts that ever pay.

### Phase 2 — Implement

1. **Generate unguessable codes.** Use a CSPRNG and a large alphabet; store only what is needed and bind private codes to a recipient.

```python
import secrets

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I confusion

def new_code(length=12):
    return "".join(secrets.choice(ALPHABET) for _ in range(length))

def issue_private_code(db, campaign_id, user_id):
    code = new_code()
    db.execute(
        "INSERT INTO promo_code (code, campaign_id, bound_user_id, max_uses) "
        "VALUES (%s, %s, %s, 1)", (code, campaign_id, user_id))
    return code
```

2. **Enforce single use in the database.** Use unique constraints for per-code and per-identity limits so concurrent requests cannot both succeed.

```sql
CREATE TABLE promo_redemption (
  id            BIGSERIAL PRIMARY KEY,
  campaign_id   BIGINT NOT NULL,
  code          TEXT   NOT NULL,
  user_id       BIGINT NOT NULL,
  device_hash   TEXT,
  payment_fp    TEXT,
  redeemed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_one_per_user    UNIQUE (campaign_id, user_id),
  CONSTRAINT uq_one_per_payment UNIQUE (campaign_id, payment_fp)
);
-- Single-use codes: also UNIQUE (code) for codes with max_uses = 1
```

3. **Apply stacking and exclusion rules server-side.** Evaluate all discounts together after the server prices the cart, enforce exclusions (gift cards, already-discounted items) and minimum spend, and cap the total discount.
4. **Strengthen eligibility.** For "new customer" offers, check device hash, payment fingerprint, normalized email (strip plus-addressing and dots where the provider ignores them), verified phone and normalized shipping address.
5. **Rate-limit code validation** per account, device and IP, and challenge bots on sign-up and code entry.
6. **Defer referral rewards.** Pay out only after the referred user completes a qualifying paid action and a holding period passes the refund window; cap rewards per referrer.
7. **Govern high-value codes.** Require approval, set expiry and usage caps, log who created each code, and review staff code usage.

### Phase 3 — Roll out

- **Pilot:** apply new eligibility checks in score-only mode for one campaign and compare flagged redemptions with fraud team review.
- **Broad:** enforce constraints and stacking rules for all new campaigns; migrate existing codes with caps.
- **Enforce:** campaign launch checklist requires eligibility rules, caps, expiry and monitoring before go-live.
- **Compatibility risks:** households sharing a device or card can be wrongly blocked; give support a documented override. **Rollback:** campaign-level flags for each rule; unique constraints can be dropped per campaign if a legitimate case needs it.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Campaign eligibility and stacking rules | Marketing / product owners | S |
| Code generation and DB constraints | Backend developers | M |
| Identity signals and normalization | Fraud engineering | M |
| Referral payout redesign | Product / finance | M |
| Monitoring dashboards | Fraud analytics | S |

## 7. Verification and testing

- **Unit tests:** generated codes have the expected length and alphabet and are unique over a large sample; stacking rules reject excluded combinations.
- **Concurrency tests:** parallel redemptions of one single-use code result in exactly one row and one discount.
- **Eligibility tests:** a second account with the same payment fingerprint or device cannot redeem a new-customer offer.
- **Referral tests:** rewards are not paid until the qualifying action and holding period complete, and are reversed on refund.
- **Authorized review:** include promo flows in an authorized, in-scope business logic assessment before major campaigns.

## 8. Detection and monitoring

**Log sources:** promo redemption table, order and refund logs, sign-up logs with device and IP data, referral ledger, bot management logs.

**Key signals:**
- Many redemptions or new accounts per device, payment fingerprint or shipping address.
- Referral trees where referred accounts never make a qualifying purchase, or share devices with the referrer.
- High rate of failed code validations from one client (guessing).
- Campaign burn rate far above forecast.

```sql
-- Placeholder tables: promo_redemption, users
SELECT r.campaign_id, r.payment_fp,
       COUNT(DISTINCT r.user_id)   AS accounts,
       COUNT(DISTINCT r.device_hash) AS devices
FROM promo_redemption r
WHERE r.redeemed_at > now() - interval '7 days'
GROUP BY r.campaign_id, r.payment_fp
HAVING COUNT(DISTINCT r.user_id) >= 3
ORDER BY accounts DESC;
```

**Expected false positives:** families and shared households, corporate cards used by several employees, public codes intentionally shared by influencers, and university or office networks behind one IP.

## 9. Incident response playbook

1. **Triage:** confirm which campaign and code types are affected, the volume and value of suspicious redemptions, and whether a code leaked or was guessed.
2. **Contain:** pause or cap the campaign, revoke leaked codes, and hold referral payouts and orders linked to flagged clusters.
3. **Eradicate:** fix the gap (missing constraint, weak eligibility, stacking bug) and reissue codes with proper binding.
4. **Recover:** reverse unearned credits and referral bonuses under the program terms, cancel unfulfilled abusive orders, and restore legitimate customers wrongly affected.
5. **Lessons learned:** update the campaign launch checklist and add the observed pattern to monitoring rules.

## 10. Implementation checklist

- [ ] Every campaign has documented eligibility, stacking, caps and expiry
- [ ] Codes generated with a CSPRNG and sufficient length
- [ ] Private codes bound to their recipient
- [ ] Database unique constraints enforce single-use and per-identity limits
- [ ] Discounts applied after server-side pricing with exclusions enforced
- [ ] Eligibility uses device, payment, phone and address signals
- [ ] Rate limits and bot challenge on code validation and sign-up
- [ ] Referral rewards delayed until qualifying activity and holding period
- [ ] Approval and audit trail for high-value codes
- [ ] Dashboards for redemptions per device and payment fingerprint
- [ ] Campaign kill switch and claw-back procedure tested

## 11. References

- OWASP Automated Threats to Web Applications — OAT-002 Token Cracking and OAT-019 Account Creation
- OWASP Web Security Testing Guide — Business Logic Testing
- OWASP API Security Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows
- MITRE CWE-837 Improper Enforcement of a Single, Unique Action
- MITRE CWE-840 Business Logic Errors
- Python documentation — `secrets` module
