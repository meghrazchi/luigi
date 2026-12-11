# Business logic abuse and price manipulation

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Promo, coupon and referral abuse](../29-business-logic-fraud/04-promo-coupon-and-referral-abuse.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [Mass assignment](../19-api-security/03-mass-assignment.md), [HTTP parameter pollution](../08-web-application/31-http-parameter-pollution.md), [Integer overflow and underflow](../01-memory-corruption/06-integer-overflow-underflow.md), [Gift card fraud](../29-business-logic-fraud/07-gift-card-fraud.md)
> **Standards:** CWE-840 Business Logic Errors / CWE-841 Improper Enforcement of Behavioral Workflow / CWE-602 Client-Side Enforcement of Server-Side Security / CWE-362 / OWASP API Security Top 10 2023 API6 Unrestricted Access to Sensitive Business Flows

## 1. Summary

Business logic abuse uses an application's own features, in ways the designers did not expect, to get goods, money or privileges the user is not entitled to: changing a price or quantity the server trusts, skipping a checkout step, or racing a one-time balance. No malformed input or injection is needed, so scanners and WAFs rarely see it. The control that matters most is making the server the only source of truth: recompute every price, total, discount and state transition server-side from trusted data, and enforce workflow order and single-use rules atomically in the database.

## 2. How the attack works

Business logic flaws exist when the application assumes users will follow the intended path and send the values the UI would send. An attacker uses an intercepting proxy or a direct API client to send requests the UI would never produce, and the server accepts them because it validates format, not meaning.

In depth:
- **Client-trusted values.** Price, currency, discount, shipping cost or line total is posted from the browser or mobile app (hidden fields, JSON body, signed-but-unverified tokens) and the server charges what it receives.
- **Quantity and arithmetic edge cases.** Negative quantities, zero, fractional units, very large values that overflow, or rounding differences between currencies produce totals at or below zero, or refunds larger than the payment.
- **Workflow bypass.** Steps are enforced only by page navigation, so a client can call "confirm order" without "pay", reuse a payment confirmation from a cheaper cart, or change the cart after payment authorization but before fulfillment.
- **Race conditions.** Concurrent requests redeem the same balance, voucher or limited-stock item several times because the check and the update are not atomic (time-of-check to time-of-use).
- **Cross-object mixing.** A valid token or discount for one product, tenant, currency or region is applied to another because the server does not bind it to its context.
- **Refund and return abuse.** Refunds issued to a different instrument than the original payment, partial refunds that exceed the captured amount, or returns accepted without verifying the item.

These flaws matter because they lead directly to financial loss, are hard to detect with generic security tools, and are often discovered and shared in deal-hunting communities, so one flaw can be abused by many people within hours. Real-world cases include mispriced items bought in bulk through direct API calls and loyalty balances double-spent through parallel requests.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker inspects checkout API calls"] --> B["Modifies price, quantity or step order"]
    B --> C["Server accepts client-supplied values"]
    C --> D["Order total or state is wrong"]
    D --> E["Parallel requests reuse one-time value"]
    E --> F["Goods, credit or refunds obtained at a loss"]
    S1["Server-side price and total recompute"] -.blocks.-> C
    S2["Schema validation and value bounds"] -.blocks.-> B
    S3["State machine for order workflow"] -.blocks.-> D
    S4["Atomic updates and idempotency keys"] -.blocks.-> E
    S5["Reconciliation of paid vs expected amount"] -.blocks.-> F
    D --> M1["Alert on zero or negative totals"]
    F --> M2["Margin and refund anomaly alerts"]
```

## 4. Threat model

- **Preconditions:** the server trusts a business value from the client or enforces workflow order only in the UI; check-and-update operations are not atomic; discounts, tokens or balances are not bound to user, cart and context.
- **Assets at risk / impact:** revenue and margin, inventory, stored-value balances (wallets, loyalty points, gift cards), refund budgets, partner payouts, and trust in pricing; secondary impact includes chargebacks and accounting restatements.
- **Affected environments:** e-commerce checkouts, booking and ticketing, fintech wallets and transfers, subscription billing and plan upgrades, marketplaces with seller payouts, mobile apps calling the same APIs, headless commerce and partner APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Abuse-case and misuse-case review for each money-moving flow | Prevent | P1 |
| Code | Recompute price, tax, discount and total server-side from catalog data | Prevent | P1 |
| Code | Strict schema with bounds for quantity, amount and currency | Prevent | P1 |
| Code | Explicit order state machine with allowed transitions only | Prevent | P1 |
| Data | Atomic conditional updates, row locks, unique constraints | Prevent | P1 |
| API | Idempotency keys on payment, redeem and refund endpoints | Prevent | P2 |
| API | Per-user and per-object rate limits on sensitive business flows | Prevent | P2 |
| Finance | Reconcile captured amount against computed order total before fulfillment | Detect | P1 |
| Monitoring | Alerts on zero or negative totals, margin outliers, refund ratios | Detect | P2 |
| Response | Order hold, feature flag kill switch, cancel and claw-back process | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every flow that creates or moves value: add to cart, checkout, payment, refund, return, transfer, redeem, upgrade, downgrade, payout.
- For each request in those flows, mark which fields are business values (price, amount, discount, currency, plan, step) and whether the server recomputes or trusts them.
- Review where workflow order is enforced: UI routing only, session flags, or a persisted state column.
- Find check-then-act code on balances, stock and single-use items that is not wrapped in a transaction with locking or a conditional update.
- Pull six months of orders and refunds and look for zero, negative or below-cost totals, refunds above captured amounts, and repeated redemptions.

### Phase 2 — Implement

1. **Never accept a price from the client.** The client sends only product IDs and quantities; the server loads prices from the catalog and computes the total.

```python
from decimal import Decimal

MAX_QTY = 20

def price_cart(items, catalog, currency):
    total = Decimal("0")
    for item in items:
        qty = int(item["qty"])
        if qty < 1 or qty > MAX_QTY:
            raise ValueError("quantity out of range")
        product = catalog.get_active(item["sku"], currency)  # trusted source
        if product is None:
            raise ValueError("unknown or inactive sku")
        total += product.unit_price * qty
    if total <= 0:
        raise ValueError("non-positive total")
    return total.quantize(Decimal("0.01"))
```

2. **Validate shape and bounds at the edge.** Use a strict schema (JSON Schema, Pydantic, Bean Validation) that rejects unknown fields such as `price` or `discount`, negative numbers and unexpected currencies. This also closes mass-assignment paths.
3. **Model the workflow as a state machine.** Persist `order.status` and permit only defined transitions (for example `CART` to `PENDING_PAYMENT` to `PAID` to `FULFILLED`); fulfillment checks `PAID` and that the captured amount equals the computed total.
4. **Make check-and-update atomic.** Use a conditional update so concurrent requests cannot both succeed.

```sql
-- Debit a stored balance only if sufficient funds remain
UPDATE wallet
SET balance = balance - :amount, version = version + 1
WHERE user_id = :user_id AND balance >= :amount;
-- Application treats 0 affected rows as "insufficient funds"

-- Single-use redemption enforced by the database
ALTER TABLE redemption
  ADD CONSTRAINT uq_redemption_once UNIQUE (voucher_id);
```

5. **Require idempotency keys** on payment, refund and redeem endpoints; store the key with the result and return the stored result on replay.
6. **Bind tokens to context.** Discount codes, quotes and payment intents are bound server-side to user, cart hash, currency and expiry; reject on any mismatch.
7. **Refund to the original instrument** and cap cumulative refunds at the captured amount.
8. **Rate-limit sensitive business flows** per account, device and object (OWASP API6), not only per IP.

### Phase 3 — Roll out

- **Pilot:** enable server-side recompute in shadow mode first, logging any difference between client-sent and server-computed totals without blocking.
- **Broad:** switch to enforce for web and mobile clients; keep old mobile app versions working by ignoring, not trusting, the legacy price fields.
- **Enforce:** add pre-fulfillment reconciliation as a hard gate and add abuse-case tests to the definition of done.
- **Compatibility risks:** partner or B2B APIs that legitimately send negotiated prices need a separate, authenticated price-list mechanism. **Rollback:** feature flag per control; reconciliation alerts stay on even if blocking is reverted.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Abuse-case review of value flows | Product security / product owners | M |
| Server-side pricing and schema validation | Backend developers | M |
| Order state machine and reconciliation gate | Backend developers / finance engineering | L |
| Atomic updates and idempotency | Backend developers / DBA | M |
| Anomaly detection and dashboards | Fraud analytics / SOC | M |

## 7. Verification and testing

- **Unit tests:** assert `price_cart` rejects negative, zero and oversized quantities and ignores any client price field.
- **Integration tests:** submit an order with a tampered total and confirm the charged amount equals the catalog price; attempt fulfillment of an unpaid order and confirm it is refused.
- **Concurrency tests:** fire parallel redeem or debit requests in a test environment and assert exactly one succeeds and the balance never goes negative.
- **Reconciliation check:** a nightly job compares captured amounts to recomputed totals and reports zero mismatches.
- **Authorized testing:** include business logic test cases from OWASP WSTG Business Logic Testing in an authorized, in-scope assessment of staging.

## 8. Detection and monitoring

**Log sources:** order service logs, payment provider events, refund and return logs, wallet ledger, API gateway logs.

**Key signals:**
- Orders where client-sent total differs from server total (shadow-mode log).
- Zero, negative or below-cost orders; refunds above captured amount.
- Many redemptions or debits for one object within seconds (race attempts).
- Unusual order velocity for a single SKU at an abnormal price.

```sql
-- Placeholder tables: orders, payments
SELECT o.order_id, o.user_id, o.computed_total, p.captured_amount
FROM orders o JOIN payments p ON p.order_id = o.order_id
WHERE o.created_at > now() - interval '1 day'
  AND (o.computed_total <= 0
       OR p.captured_amount < o.computed_total
       OR o.status = 'FULFILLED' AND p.status <> 'CAPTURED');
```

**Expected false positives:** legitimate 100 percent discounts (staff, giveaways), manual price overrides by customer service, currency rounding on multi-currency carts.

## 9. Incident response playbook

1. **Triage:** confirm the flaw with order and payment records; estimate how many orders and how much value are affected and whether the method is spreading.
2. **Contain:** disable the affected feature or SKU with a feature flag, place matching orders on hold, and block fulfillment of mismatched orders.
3. **Eradicate:** ship the server-side fix and a regression test; search for the same pattern in other flows.
4. **Recover:** cancel or adjust unfulfilled orders under the terms of service, reverse fraudulent credits, and coordinate with legal before contacting customers.
5. **Lessons learned:** add the scenario to the abuse-case library and threat model, and add a reconciliation rule for it.

## 10. Implementation checklist

- [ ] Inventory of all value-moving flows and the business fields in each request
- [ ] Server recomputes price, tax, discount and total from trusted data
- [ ] Strict request schemas reject unknown fields and out-of-range values
- [ ] Persisted order state machine with allowed transitions only
- [ ] Balance and stock changes use atomic conditional updates or locks
- [ ] Unique constraints enforce single-use redemptions
- [ ] Idempotency keys on payment, refund and redeem endpoints
- [ ] Discounts and quotes bound to user, cart, currency and expiry
- [ ] Refunds capped at captured amount and sent to original instrument
- [ ] Pre-fulfillment reconciliation gate in place
- [ ] Alerts on zero or negative totals and refund anomalies
- [ ] Concurrency and tampering tests in CI
- [ ] Kill-switch feature flags for each money-moving feature

## 11. References

- OWASP Web Security Testing Guide — Business Logic Testing
- OWASP Transaction Authorization Cheat Sheet
- OWASP API Security Top 10 2023 — API6 Unrestricted Access to Sensitive Business Flows
- OWASP Automated Threats to Web Applications handbook
- MITRE CWE-840 Business Logic Errors, CWE-841 Improper Enforcement of Behavioral Workflow, CWE-602 Client-Side Enforcement of Server-Side Security
- MITRE CWE-362 Concurrent Execution using Shared Resource with Improper Synchronization
