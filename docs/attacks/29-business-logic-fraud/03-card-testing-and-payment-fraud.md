# Card testing and payment fraud

> **Category:** Business logic & fraud · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Web skimming (Magecart)](../24-browser-client-side/01-web-skimming-magecart.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [Gift card fraud](../29-business-logic-fraud/07-gift-card-fraud.md), [Enumeration and rate limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md)
> **Standards:** OWASP Automated Threats OAT-001 Carding / OAT-010 Card Cracking / CWE-799 Improper Control of Interaction Frequency / PCI DSS v4.0

## 1. Summary

Card testing (carding) is the automated use of a merchant's checkout, donation or card-on-file endpoint to check which stolen card numbers are valid, usually with many small authorizations; card cracking guesses missing details such as expiry date or CVV. Validated cards are then used or sold for larger payment fraud. The merchant pays in authorization fees, chargebacks, card-network monitoring penalties and possible loss of its payment account. The control that matters most is velocity limiting and bot friction on every endpoint that can trigger an authorization, combined with the payment provider's fraud scoring and 3-D Secure for risky transactions.

## 2. How the attack works

Stolen card data from breaches, skimming and phishing is sold in bulk, but much of it is stale. Fraudsters need a cheap way to learn which cards still work, so they find a merchant whose payment form will run an authorization for little or no money and drive it with bots.

In depth:
- **Card testing.** Scripts submit many different cards through checkout, "add payment method", free trial sign-up or donation forms. Approved versus declined responses reveal live cards.
- **Card cracking.** For a partial card record, the bot iterates over possible expiry dates or CVV values and watches the decline reason to learn which field is wrong.
- **Distributed traffic.** Attempts are spread over residential proxies, many accounts and rotating device fingerprints so per-IP limits miss them.
- **Low-value targets.** Small charities, small merchants and SaaS free trials with "$0 or $1 authorization" checks are favorites because they cost little and are watched less.
- **Downstream fraud.** Validated cards are used for card-not-present purchases of resellable goods, gift cards or digital goods, leading to chargebacks for the merchants hit later.

Signs on the merchant side include a sudden spike in authorizations with a high decline rate, many cards per IP, device or account, many identical small amounts, and unusual BIN (issuer prefix) concentrations. Card networks monitor merchants with excessive fraud and dispute ratios, so sustained card testing can trigger fines or account termination by the acquirer.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fraudster acquires stolen card list"] --> B["Bot finds low-friction payment endpoint"]
    B --> C["Automated submissions across proxies"]
    C --> D["Authorization requests reach issuer"]
    D --> E["Approve or decline reveals live cards"]
    E --> F["Live cards used for fraud elsewhere"]
    W["Bot management and CAPTCHA on payment forms"] -.blocks.-> C
    V["Velocity limits per IP, device, account, card"] -.blocks.-> C
    R["Provider fraud scoring such as Stripe Radar"] -.blocks.-> D
    T["3-D Secure for risky transactions"] -.blocks.-> D
    G["Generic decline messages"] -.blocks.-> E
    D --> M1["Decline-rate spike alert"]
    C --> M2["Cards-per-device alert"]
```

## 4. Threat model

- **Preconditions:** an endpoint that triggers a card authorization or verification can be called without strong friction; limits are per IP only or absent; decline responses reveal which field failed.
- **Assets at risk / impact:** authorization and gateway fees, chargeback losses and fees, card-network monitoring program penalties, merchant account standing, infrastructure cost, and customers whose cards are confirmed live.
- **Affected environments:** e-commerce checkouts, donation pages, SaaS sign-up with card verification, wallets and "add card" APIs, mobile apps, headless payment APIs and payment links.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Bot management and CAPTCHA or challenge on payment and add-card forms | Prevent | P1 |
| Application | Velocity limits per IP, device, account, email and card fingerprint | Prevent | P1 |
| Application | Require login or verified email before storing cards or starting trials | Prevent | P2 |
| Payment provider | Fraud scoring and rules, for example Stripe Radar or Adyen RevenueProtect | Prevent | P1 |
| Payment provider | AVS and CVV checks with block rules on mismatch | Prevent | P1 |
| Payment provider | EMV 3DS for high-risk or first-use cards, which also shifts liability | Prevent | P2 |
| Application | Generic decline message, no field-specific reason to the client | Prevent | P2 |
| Compliance | PCI DSS v4.0 controls including 6.4.3 payment page script management | Prevent | P2 |
| Monitoring | Alerts on decline rate, cards per device and small-amount bursts | Detect | P1 |
| Response | Emergency switch to force 3DS or close the endpoint | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every path that can cause an authorization or card verification: checkout, add card, subscription start, donation, payment links, retries.
- Pull 90 days of authorization data and compute decline rate, cards per IP and device, and distribution of amounts per endpoint.
- Check which provider fraud tools are enabled, which rules exist, and whether AVS and CVV results are used to block.
- Confirm what decline information reaches the browser or API client.
- Check whether bot management covers the payment endpoints and the API used by mobile apps.

### Phase 2 — Implement

1. **Rate-limit on several keys.** Count attempts per IP, device ID, account, email and card fingerprint (a provider-supplied token, never the raw card number).

```python
import time

LIMITS = {"ip": (10, 3600), "device": (5, 3600),
          "account": (5, 3600), "card_fp": (3, 86400)}

def allow_payment_attempt(redis, keys):
    """keys: dict like {"ip": "...", "device": "...", "card_fp": "..."}"""
    now = int(time.time())
    for kind, value in keys.items():
        if not value or kind not in LIMITS:
            continue
        limit, window = LIMITS[kind]
        bucket = f"payattempt:{kind}:{value}:{now // window}"
        count = redis.incr(bucket)
        if count == 1:
            redis.expire(bucket, window)
        if count > limit:
            return False, kind
    return True, None
```

2. **Add bot friction.** Put a managed bot challenge or CAPTCHA (for example reCAPTCHA Enterprise, hCaptcha, Cloudflare Turnstile) on payment forms, and verify the token server-side before creating the payment.
3. **Use provider fraud rules.** In Stripe Radar, rules such as the following block failed checks and route elevated risk to 3DS.

```text
Block if :cvc_check: = 'fail'
Block if :address_zip_check: = 'fail'
Request 3D Secure if :risk_level: = 'elevated'
Review if :card_country: != :ip_country:
```

4. **Request 3-D Secure when risk is high.** For Stripe PaymentIntents, set `payment_method_options.card.request_three_d_secure` to `any` for risky sessions; other gateways expose equivalent EMV 3DS options.
5. **Return generic errors.** Show "payment could not be processed" to the client; keep the provider decline code server-side for analytics.
6. **Raise the cost of entry.** Require a verified account or email before adding cards, enforce a minimum charge amount where possible, and avoid separate zero-value verification endpoints that are open to anonymous users.
7. **Protect the payment page itself.** Maintain an inventory and integrity checks for scripts on payment pages (PCI DSS v4.0 requirements 6.4.3 and 11.6.1) to reduce skimming that feeds card lists.

### Phase 3 — Roll out

- **Pilot:** run new velocity limits and rules in log or review mode for one to two weeks; compare blocked attempts with known-good orders.
- **Broad:** enforce on web checkout, then mobile and API clients; enable bot challenges on the add-card form first.
- **Enforce:** keep an incident switch that forces 3DS on all transactions or temporarily disables anonymous checkout.
- **Compatibility risks:** shared corporate IPs and carrier-grade NAT trip per-IP limits; families share devices; 3DS adds friction and can lower conversion. **Rollback:** each rule and limit behind a flag with its own threshold.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Multi-key velocity limiting | Backend developers | M |
| Bot management on payment endpoints | Platform / edge team | M |
| Provider fraud rules and 3DS policy | Payments team / fraud analysts | S |
| Generic decline handling | Frontend and backend developers | S |
| Payment page script inventory | AppSec / compliance | M |
| Monitoring and alerting | Fraud analytics / SOC | S |

## 7. Verification and testing

- **Unit tests:** `allow_payment_attempt` blocks the fourth attempt with the same card fingerprint in a day and resets after the window.
- **Provider test mode:** use the payment provider's published test cards that simulate CVC failure, postal code failure and 3DS-required flows, and confirm rules block or challenge as configured.
- **Client response test:** confirm declined payments return the same generic message regardless of reason.
- **Bot challenge check:** confirm the server rejects payment creation without a valid, unexpired challenge token.
- **Load test:** in staging, an authorized, in-scope load test of many distinct test cards from one device is throttled and alerted.

## 8. Detection and monitoring

**Log sources:** payment provider events and webhooks, gateway authorization logs, application payment-attempt logs, bot management logs, WAF logs.

**Key signals:**
- Decline rate above baseline per endpoint, merchant account or hour.
- Many distinct card fingerprints per IP, device, account or session.
- Bursts of identical small amounts; unusual BIN concentration; many `incorrect_cvc` or expiry-related declines.

```spl
index=payments sourcetype=payment_attempts
| bin _time span=15m
| stats count AS attempts
        count(eval(outcome="declined")) AS declines
        dc(card_fingerprint) AS cards
        BY device_id _time
| eval decline_rate = round(declines / attempts, 2)
| where cards >= 5 OR (attempts >= 20 AND decline_rate > 0.5)
```

The index, sourcetype and field names are placeholders for your payment event store.

**Expected false positives:** customers retrying several of their own cards, corporate purchasers with many company cards, marketplaces where one operator pays on behalf of many buyers.

## 9. Incident response playbook

1. **Triage:** confirm the spike in attempts and declines, identify the endpoint, and estimate volume, approved count and fees.
2. **Contain:** enable the incident switch (force 3DS, add challenge, tighten limits, or disable the endpoint); block identified IP ranges, devices and accounts.
3. **Eradicate:** close the low-friction path (anonymous add-card, zero-value verification) and tune rules to the observed pattern.
4. **Recover:** refund or void approved test authorizations, inform the acquirer or payment provider, and monitor dispute ratios.
5. **Lessons learned:** review why existing limits missed the attack, add the pattern as a permanent rule, and update thresholds.

## 10. Implementation checklist

- [ ] Inventory of every endpoint that triggers an authorization
- [ ] Velocity limits per IP, device, account, email and card fingerprint
- [ ] Bot challenge verified server-side on payment and add-card forms
- [ ] Provider fraud scoring enabled with AVS and CVV block rules
- [ ] 3-D Secure requested for elevated-risk transactions
- [ ] Generic decline messages to clients
- [ ] No anonymous zero-value card verification endpoint
- [ ] Payment page script inventory and integrity monitoring
- [ ] Alerts on decline rate and cards per device
- [ ] Incident switch tested to force 3DS or close the endpoint
- [ ] Playbook for voiding test authorizations and notifying the acquirer

## 11. References

- OWASP Automated Threats to Web Applications — OAT-001 Carding and OAT-010 Card Cracking
- PCI DSS v4.0 — requirements 6.4.3 and 11.6.1
- EMVCo EMV 3-D Secure specification
- Stripe documentation — Radar rules and card testing guidance
- Visa and Mastercard merchant fraud prevention guidance
- OWASP Credential Stuffing Prevention Cheat Sheet (bot defense patterns)
- MITRE CWE-799 Improper Control of Interaction Frequency
