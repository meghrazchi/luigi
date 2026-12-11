# Scalping and inventory hoarding bots

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md), [Application race condition (TOCTOU)](../17-other/05-application-race-condition-toctou.md), [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md), [Web scraping and data harvesting](../30-privacy-data/01-web-scraping-and-data-harvesting.md)
> **Standards:** CWE-799 Improper Control of Interaction Frequency / OWASP Automated Threats OAT-005 Scalping, OAT-021 Denial of Inventory, OAT-013 Sniping

## 1. Summary

Scalping bots buy limited-supply goods (event tickets, sneakers, game consoles, graphics cards, restaurant or appointment slots) faster than humans can, so the items can be resold at a markup. Inventory hoarding bots instead add items to carts or hold reservations without paying, so stock appears sold out to real customers. Both damage customer trust, distort demand data and can overload infrastructure during drops. The most important control is to remove the speed advantage: put high-demand releases behind a fair queue or draw, and enforce purchase limits per linked identity, backed by bot management at the edge.

## 2. How the attack works

High-demand releases happen at a known time with fixed stock. Automated buyers monitor product pages and APIs, then complete checkout in milliseconds across many accounts, payment cards and shipping addresses.

In depth:
- **Monitoring and sniping.** Bots poll product pages and stock APIs continuously and act the instant an item becomes available or at the last moment of a time-limited sale (sniping).
- **Checkout automation.** Pre-filled accounts, stored payment methods and direct calls to internal cart and checkout APIs skip the user interface entirely.
- **Identity multiplication.** Hundreds of accounts (often from fake sign-ups), virtual card numbers and address variations ("jigged" addresses with small spelling changes) bypass one-per-customer limits.
- **Network distribution.** Residential proxies spread requests over many IP addresses so per-IP throttling does not trigger.
- **Denial of inventory.** Bots add stock to carts, open reservations or start checkout without completing payment, locking inventory for the hold period and repeating the cycle.
- **Queue gaming.** Where waiting rooms exist, bots open many sessions to get several queue positions, or try to skip the queue by calling backend endpoints directly.

Why it matters: genuine customers cannot buy, secondary-market prices rise, brands receive complaints, and the sudden traffic surge can resemble a denial-of-service attack. Several jurisdictions regulate ticket bots; for example, the US Better Online Ticket Sales (BOTS) Act of 2016 prohibits circumventing ticket-purchase controls, and the UK has similar consumer protection rules for ticket resale.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Bots monitor product and stock APIs"] --> B["Release opens"]
    B --> C["Many sessions join or bypass the queue"]
    C --> D["Mass add-to-cart or reservation holds"]
    D --> E["Automated checkout across many identities"]
    E --> F["Stock sold out and resold at markup"]
    W["Virtual waiting room with signed tokens"] -.blocks.-> C
    BM["Edge bot management and rate limits"] -.blocks.-> A
    H["Short cart holds and hold caps"] -.blocks.-> D
    P["Purchase limits per linked identity"] -.blocks.-> E
    R["Raffle or verified-buyer allocation"] -.blocks.-> E
    D --> M1["Alerts on abandoned holds per account"]
    E --> M2["Alerts on shared payment or address clusters"]
```

## 4. Threat model

- **Preconditions:** a scarce item released at a predictable time; checkout APIs callable directly without proof of queue position; purchase limits enforced per account or per card only; long or unlimited cart holds.
- **Assets at risk / impact:** inventory allocation fairness, brand reputation, revenue (chargebacks from stolen cards used by bots, cancelled orders), infrastructure capacity during drops, and legal exposure where ticket regulations apply.
- **Affected environments:** e-commerce, ticketing, travel and restaurant booking, government appointment systems, limited-edition retail, game and cloud capacity reservations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Bot management on product, cart and checkout paths | Prevent/Detect | P1 |
| Edge | Virtual waiting room issuing signed, single-use admission tokens | Prevent | P1 |
| Application | Checkout requires valid admission token bound to session | Prevent | P1 |
| Business logic | Purchase limits per linked identity (account, card, address, device) | Prevent | P1 |
| Business logic | Short cart/reservation TTL and cap on concurrent holds | Prevent | P1 |
| Business logic | Raffle, lottery or verified-buyer allocation for top drops | Prevent | P2 |
| Data | Address normalization to detect jigged variants | Detect | P2 |
| Monitoring | Drop-day dashboards and cluster alerts | Detect | P2 |
| Response | Order review and cancellation before fulfilment | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List upcoming high-demand releases and their mechanics (time, stock, limits, hold periods).
- Review past drops: share of orders per account cluster, time from release to sell-out, abandoned-hold rate, resale listings found.
- Map every endpoint that can reserve or buy stock, including mobile APIs and partner channels, and check whether each enforces the same limits and queue tokens.

### Phase 2 — Implement

1. **Waiting room.** Place drop pages behind a virtual waiting room (Cloudflare Waiting Room, Queue-it, or the AWS Virtual Waiting Room on AWS solution). Configure it to randomize order for users who arrive before the start time, and to issue a signed, short-lived admission token.
2. **Bind checkout to admission.** Backend cart and checkout endpoints must reject requests without a valid token for this session, so bots cannot skip the queue.

```python
import hmac, hashlib, time

def verify_admission(token: str, session_id: str, key: bytes) -> bool:
    try:
        sid, expires, sig = token.split(".")
    except ValueError:
        return False
    if sid != session_id or int(expires) < time.time():
        return False
    msg = f"{sid}.{expires}".encode()
    expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
```

3. **Short holds with caps.** Keep cart reservations short during drops and limit concurrent holds per account to defeat denial of inventory.

```python
HOLD_SECONDS = 300
MAX_HOLDS = 2

def reserve(redis, account_id: str, sku: str) -> bool:
    holds_key = f"holds:{account_id}"
    if redis.scard(holds_key) >= MAX_HOLDS:
        return False
    remaining = redis.decr(f"stock:{sku}")
    if remaining < 0:
        redis.incr(f"stock:{sku}")
        return False
    redis.set(f"hold:{account_id}:{sku}", 1, ex=HOLD_SECONDS)
    redis.sadd(holds_key, sku)
    redis.expire(holds_key, HOLD_SECONDS)
    return True
```

A background job returns stock to the pool when a hold key expires (for example via Redis keyspace notifications or a reconciliation sweep).

4. **Purchase limits per linked identity.** Count units per normalized shipping address, payment fingerprint, device and account cluster, not just per account. Enforce limits atomically in the database at order commit.

```sql
-- Placeholder schema: orders(sku, qty, address_hash, payment_fp, status)
SELECT COALESCE(SUM(qty), 0) AS units
FROM orders
WHERE sku = :sku
  AND status <> 'cancelled'
  AND (address_hash = :address_hash OR payment_fp = :payment_fp);
-- Reject the order if units + :qty exceeds the per-household limit
```

5. **Address normalization.** Standardize addresses (postal standardization service, lowercase, strip unit noise and punctuation) before hashing so small spelling variants collide.
6. **Allocation model.** For the highest-demand items, replace first-come-first-served with a raffle or verified-buyer program (entries during a window, random draw, payment captured only for winners).
7. **Bot management.** Enable bot scoring on product, cart and checkout routes; block clients with automation signals and rate-limit stock-check APIs.

### Phase 3 — Roll out

- **Pilot:** use the waiting room and limits on one mid-demand release; measure queue fairness and complaint volume.
- **Broad:** apply to all scheduled drops; publish clear purchase-limit and cancellation rules to customers.
- **Enforce:** cancel orders that exceed limits before fulfilment; deny entry to the waiting room for high bot scores.
- **Compatibility risks:** households sharing an address, corporate buyers and resellers with agreements may hit limits; waiting rooms add friction. **Rollback:** waiting room and limits are configuration-driven and can be switched to monitor mode per event.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Waiting room configuration | Platform / web operations | M |
| Admission-token check in checkout | Application developers | S |
| Hold TTL and caps | Application developers | S |
| Linked-identity purchase limits | Application developers with fraud team | M |
| Raffle allocation program | Product and e-commerce team | M |
| Drop-day monitoring | SOC / fraud analytics | S |

## 7. Verification and testing

- **Unit tests:** `verify_admission` rejects missing, expired, tampered and other-session tokens.
- **Integration tests:** calling the checkout API directly without an admission token returns an error; a third concurrent hold for one account is refused; expired holds return stock.
- **Concurrency tests:** parallel reservations against the last unit never produce negative stock or more than one successful hold.
- **Limit tests:** orders split across accounts but sharing a normalized address or payment fingerprint are rejected beyond the limit.
- **Rehearsal:** an authorized, in-scope load test against staging simulates drop traffic to confirm the waiting room and origin capacity.
- **Post-drop review:** compare sell-out time, cluster share and resale listings against the baseline.

## 8. Detection and monitoring

**Log sources:** waiting room logs, bot-management logs, cart and reservation events, order and payment records, fulfilment system.

**Key signals:**
- High abandoned-hold ratio per account or device.
- Many orders for the same SKU sharing payment fingerprint, device or near-identical addresses.
- Checkout requests with no prior product page view or with no admission token.
- Inhuman timing between page load and checkout.

```kql
// Placeholder table: CheckoutEvents
CheckoutEvents
| where TimeGenerated > ago(2h) and Sku in (dynamic(["DROP-SKU-1"]))
| summarize Orders = count(), Accounts = dcount(AccountId)
    by PaymentFingerprint, AddressHash
| where Orders > 3 or Accounts > 2
| order by Orders desc
```

**Expected false positives:** shared household addresses, gift purchases, corporate procurement, and legitimate fast buyers using autofill.

## 9. Incident response playbook

1. **Triage:** confirm sell-out pattern and identify clusters by payment, address, device and account age.
2. **Contain:** pause the sale or close the waiting room; tighten bot scores and limits; block abusive ASNs at the edge.
3. **Scope:** list all orders linked to the clusters and the stock they hold; check whether stolen cards were used.
4. **Eradicate:** cancel and refund violating orders before shipment, release held inventory, suspend linked accounts.
5. **Recover:** re-release recovered stock through a raffle or to the queue; communicate openly with customers.
6. **Lessons learned:** update limits, hold TTL and allocation model; feed new signals into the bot and fraud models.

## 10. Implementation checklist

- [ ] High-demand releases inventoried with defined limits and hold periods
- [ ] Bot management enabled on product, cart and checkout routes
- [ ] Virtual waiting room with randomized pre-start order
- [ ] Checkout rejects requests without a valid admission token
- [ ] Cart holds short during drops and capped per account
- [ ] Atomic stock decrement prevents oversell
- [ ] Purchase limits enforced per linked identity at order commit
- [ ] Address normalization before hashing
- [ ] Raffle or verified-buyer allocation for top drops
- [ ] Drop-day cluster alerts and dashboard
- [ ] Pre-fulfilment review and cancellation process
- [ ] Customer-facing purchase rules published

## 11. References

- OWASP Automated Threats to Web Applications — OAT-005 Scalping, OAT-021 Denial of Inventory, OAT-013 Sniping
- MITRE CWE-799: Improper Control of Interaction Frequency
- US Better Online Ticket Sales (BOTS) Act of 2016
- Cloudflare Waiting Room documentation
- AWS Virtual Waiting Room on AWS solution implementation guide
- OWASP Business Logic Security Cheat Sheet
