# Gift card fraud

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Card testing and payment fraud](../29-business-logic-fraud/03-card-testing-and-payment-fraud.md), [Promo, coupon and referral abuse](../29-business-logic-fraud/04-promo-coupon-and-referral-abuse.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md)
> **Standards:** CWE-330 Use of Insufficiently Random Values / CWE-307 Improper Restriction of Excessive Authentication Attempts / CWE-362 Race Condition / OWASP Automated Threats OAT-002 Token Cracking

## 1. Summary

Gift card fraud covers attacks that steal, guess, drain or launder value stored on gift cards and store credit. Criminals favor gift cards because value is anonymous, instantly transferable and hard to recover once spent. Attacks range from enumerating card numbers through balance-check endpoints to buying cards with stolen payment cards, draining balances through compromised accounts, and tricking victims into paying "fees" with gift cards. The most important control is treating a gift card number plus PIN as a bearer credential: high-entropy codes, strict rate limiting and lockout on every balance and redemption endpoint, and velocity controls on issuance and redemption.

## 2. How the attack works

Gift card programs have several weak points: how codes are generated, how balances are checked, how cards are bought and activated, and how balances are redeemed or transferred.

In depth:
- **Code enumeration.** If card numbers are sequential or predictable and the PIN is short or absent, bots query balance-check or redemption endpoints at scale to find cards with value. This is the "token cracking" pattern in the OWASP automated threats list.
- **Purchase with stolen payment data.** Gift cards are a preferred cash-out for stolen card numbers and compromised accounts, because digital cards are delivered instantly and resold quickly.
- **Account takeover draining.** Gift card balances and stored credit in customer accounts are spent or transferred after credential stuffing or phishing.
- **Physical card tampering.** In stores, card numbers on unactivated cards are recorded or packaging is swapped, so value loaded at activation is spent by the fraudster.
- **Social engineering scams.** Victims are told to pay "tax", "tech support" or "the CEO" with gift cards and to read the codes out; BEC variants target employees. The US Federal Trade Commission repeatedly warns that legitimate organizations do not demand gift card payment.
- **Redemption race conditions.** Concurrent redemption requests against the same card spend the balance more than once when the debit is not atomic.
- **Refund laundering.** Goods bought with stolen cards are returned for store credit or gift cards that are then sold.

Why it matters: losses are direct and largely unrecoverable, customers blame the retailer, and the program can be used for money laundering, which carries regulatory obligations for prepaid access (for example the FinCEN Prepaid Access rule in the US).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fraudster obtains or guesses card codes"] --> B["Balance check to find funded cards"]
    B --> C["Redemption or transfer of balance"]
    C --> D["Goods resold or codes sold on marketplaces"]
    S["Stolen payment card buys gift card"] --> C
    G["High-entropy codes plus PIN"] -.blocks.-> A
    RL["Rate limit and lockout on balance checks"] -.blocks.-> B
    AT["Atomic redemption with row lock"] -.blocks.-> C
    V["Issuance velocity and payment risk checks"] -.blocks.-> S
    H["Hold period on risky digital purchases"] -.blocks.-> S
    B --> M1["Alerts on failed lookups per client"]
    C --> M2["Alerts on rapid drain after purchase"]
```

## 4. Threat model

- **Preconditions:** predictable or short codes; balance lookup without authentication or rate limit; instant delivery of digital cards bought with weakly verified payment; non-atomic balance debits; balance stored in accounts without strong authentication.
- **Assets at risk / impact:** stored value (direct financial loss), customer trust, chargeback costs and payment processor standing, and regulatory exposure for money laundering.
- **Affected environments:** retail and e-commerce gift card programs, closed-loop store credit, loyalty point balances, third-party gift card marketplaces, point-of-sale activation systems, call-center balance lines.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code design | CSPRNG-generated codes plus separate PIN, stored hashed | Prevent | P1 |
| Application | Rate limit and lockout on balance and redeem endpoints | Prevent | P1 |
| Application | Require login and challenge for online balance checks | Prevent | P2 |
| Application | Atomic, idempotent redemption | Prevent | P1 |
| Payments | Risk scoring and 3-D Secure for gift card purchases | Prevent | P1 |
| Business logic | Hold or delay delivery for high-risk digital card orders | Prevent | P2 |
| Business logic | Caps on value per order, per day, per payment instrument | Prevent | P2 |
| Physical | Tamper-evident packaging and activation-time checks | Prevent | P3 |
| Customer | Scam warnings at purchase and on card packaging | Prevent | P2 |
| Monitoring | Enumeration and rapid-drain alerts | Detect | P1 |
| Response | Freeze and reissue process for compromised cards | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Document code format: length, character set, generation method, whether a PIN exists, and how codes are stored.
- List every channel that can check balance or redeem: web, app, API, call center, IVR, POS, partners.
- Pull failed-lookup rates, gift card share of chargebacks, and time-from-purchase-to-redemption distribution.

### Phase 2 — Implement

1. **Strong codes, hashed at rest.** Generate codes and PINs with a cryptographically secure generator and store only a keyed hash plus a short display suffix.

```python
import secrets, hmac, hashlib

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no ambiguous characters

def new_card(pepper: bytes) -> tuple[str, str, str]:
    code = "".join(secrets.choice(ALPHABET) for _ in range(16))
    pin = "".join(secrets.choice("0123456789") for _ in range(8))
    digest = hmac.new(pepper, f"{code}:{pin}".encode(), hashlib.sha256).hexdigest()
    return code, pin, digest   # persist digest and code[-4:] only
```

2. **Rate limit and lockout.** Limit failed lookups per IP, device, account and per card; lock a card after a small number of wrong PINs; return the same generic error for unknown code and wrong PIN.
3. **Authenticated balance checks.** Require sign-in or a bot challenge for online balance checks and never expose balances through unauthenticated APIs.
4. **Atomic redemption.** Debit inside a transaction with a row lock and an idempotency key so concurrent requests cannot double-spend.

```sql
BEGIN;
SELECT balance_cents FROM gift_cards
 WHERE card_hash = :card_hash AND status = 'active'
 FOR UPDATE;
-- application checks balance_cents >= :amount
UPDATE gift_cards SET balance_cents = balance_cents - :amount
 WHERE card_hash = :card_hash;
INSERT INTO gift_card_ledger (card_hash, idempotency_key, amount_cents)
VALUES (:card_hash, :idem_key, -:amount);  -- unique index on idempotency_key
COMMIT;
```

5. **Purchase risk controls.** Score gift card purchases separately (they are higher risk than physical goods); apply 3-D Secure, require verified accounts for digital delivery, cap value per order and per day, and delay delivery of high-risk orders for review.
6. **Redemption velocity.** Flag balances redeemed within minutes of purchase, cards redeemed from a different account and region than the buyer, and many cards redeemed into one account.
7. **Scam interruption.** Show warnings at checkout for large or repeated gift card purchases, train store staff to ask about pressure tactics, and print guidance on packaging.
8. **POS and physical.** Use tamper-evident packaging, hide codes under scratch-off panels, and verify packaging integrity at activation.

### Phase 3 — Roll out

- **Pilot:** enable lookup lockouts and velocity rules in monitor mode; measure customer impact on support lines.
- **Broad:** migrate new issuance to the strong code format; keep legacy codes but put them behind stricter lookup limits.
- **Enforce:** block unauthenticated balance APIs, enforce holds and caps, retire legacy low-entropy codes on reissue.
- **Compatibility risks:** partners and resellers may depend on old code formats or balance APIs; holds frustrate legitimate gift buyers. **Rollback:** limits and holds are configuration values per channel; legacy format support stays until migration ends.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| New code and PIN generation, hashed storage | Payments / application developers | M |
| Lookup rate limits and lockout | Application developers | S |
| Atomic redemption and ledger | Payments engineering | M |
| Purchase risk rules and holds | Fraud team | M |
| POS packaging and staff training | Retail operations | M |
| Monitoring and alerts | Fraud analytics / SOC | S |

## 7. Verification and testing

- **Unit tests:** generated codes have the expected length and alphabet; only digests are persisted; lookup error messages are identical for unknown code and wrong PIN.
- **Lockout tests:** after the configured number of wrong PINs, the card is locked and further attempts are rejected regardless of IP.
- **Concurrency tests:** parallel redemptions for the full balance result in exactly one success; replaying an idempotency key does not debit twice.
- **Entropy review:** confirm the code space divided by the allowed guess rate makes enumeration infeasible over the card lifetime.
- **Authorized testing:** an in-scope test verifies balance endpoints across all channels, including IVR and partner APIs, enforce the same limits.

## 8. Detection and monitoring

**Log sources:** balance-check and redemption API logs, POS activation logs, payment gateway and 3-D Secure results, gift card ledger, call-center logs.

**Key signals:**
- High failed-lookup ratio from one client, ASN or account.
- Gift card purchases followed by redemption in another account within minutes.
- Many distinct cards redeemed into one account or device.
- Clusters of chargebacks on gift card orders.

```spl
index=giftcard_api action=balance_check earliest=-15m
| stats count AS attempts sum(eval(result="not_found" OR result="bad_pin")) AS failures
    dc(card_suffix) AS cards BY src_ip device_id
| where failures > 20 AND failures / attempts > 0.8
| sort - failures
```

`giftcard_api` and its fields are placeholders for your own event index.

**Expected false positives:** customers mistyping codes, corporate buyers checking many cards, partners reconciling batches, and holiday-season spikes.

## 9. Incident response playbook

1. **Triage:** identify the vector (enumeration, stolen-card purchases, account draining, POS tampering, scam) and affected card ranges.
2. **Contain:** freeze affected cards, tighten lookup limits, pause digital card sales in the abused channel, block attacking clients.
3. **Scope:** use the ledger to trace redemptions from compromised cards and linked accounts; quantify loss.
4. **Eradicate:** reissue frozen balances to verified owners, close fraudulent accounts, fix the root cause (code format, missing lockout, non-atomic debit).
5. **Recover:** notify affected customers, work with marketplaces that resell codes, report to law enforcement and file required reports where applicable.
6. **Lessons learned:** update risk rules, code format and customer warnings; share indicators with industry fraud groups.

## 10. Implementation checklist

- [ ] Codes and PINs generated with a CSPRNG and stored hashed
- [ ] Rate limits and per-card lockout on all balance and redeem channels
- [ ] Generic error for unknown code and wrong PIN
- [ ] Online balance checks require sign-in or challenge
- [ ] Redemption atomic with row locking and idempotency keys
- [ ] Separate risk scoring and 3-D Secure for gift card purchases
- [ ] Value caps per order, day and payment instrument
- [ ] Delivery holds for high-risk digital card orders
- [ ] Velocity alerts for purchase-to-redemption and many-to-one redemption
- [ ] Scam warnings at checkout and on packaging
- [ ] Tamper-evident packaging and activation checks at POS
- [ ] Freeze, reissue and customer notification playbook

## 11. References

- OWASP Automated Threats to Web Applications — OAT-002 Token Cracking
- MITRE CWE-330: Use of Insufficiently Random Values
- MITRE CWE-307: Improper Restriction of Excessive Authentication Attempts
- MITRE CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
- US Federal Trade Commission consumer guidance on gift card scams
- FinCEN Prepaid Access Final Rule (2011)
- OWASP Business Logic Security Cheat Sheet
