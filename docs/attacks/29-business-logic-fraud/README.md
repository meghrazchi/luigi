# Business logic & fraud

[← All categories](../README.md) · Part III — Specialized domains · 8 attacks

Business logic and fraud attacks use an application exactly as built, but in ways its designers did not anticipate: buying at a manipulated price, farming promotions, testing stolen cards, hoarding inventory with bots or taking over accounts through weak recovery flows. They matter because they convert directly into financial loss, chargebacks and customer harm, and they pass straight through scanners and WAFs that look for malformed input. The common root cause is trusting client-side state and assuming one human per action, without server-side invariants, velocity limits and risk-based checks on high-value steps.

```mermaid
flowchart TD
    R["Business logic and fraud"] --> L["Logic and pricing abuse"]
    R --> P["Payment and value fraud"]
    R --> B["Automation and bots"]
    R --> A["Account takeover"]
    L --> L1["Business logic abuse and price manipulation"]
    L --> L2["Promo, coupon and referral abuse"]
    P --> P1["Card testing and payment fraud"]
    P --> P2["Gift card fraud"]
    B --> B1["Fake account creation and bot sign-ups"]
    B --> B2["Scalping and inventory hoarding bots"]
    A --> A1["SIM swap account takeover"]
    A --> A2["Account takeover via password reset flaws"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Business logic abuse and price manipulation](01-business-logic-abuse-and-price-manipulation.md) | High | Business logic abuse uses an application's own features, in ways the designers did not expect, to get goods, money or privileges the user is not entitled to: changing a price or quantity the server trusts, skipping a checkout step, or racing a one-time balance. |
| [SIM swap account takeover](02-sim-swap-account-takeover.md) | High | In a SIM swap, a criminal convinces or bribes a mobile carrier to move a victim's phone number to a SIM or eSIM they control, then receives the victim's SMS codes and calls. |
| [Card testing and payment fraud](03-card-testing-and-payment-fraud.md) | High | Card testing (carding) is the automated use of a merchant's checkout, donation or card-on-file endpoint to check which stolen card numbers are valid, usually with many small authorizations; card cracking guesses missing details such as expiry date or CVV. |
| [Promo, coupon and referral abuse](04-promo-coupon-and-referral-abuse.md) | Medium | Promo abuse turns marketing incentives into a source of profit for fraudsters: guessing or leaking coupon codes, redeeming "one per customer" offers many times, stacking discounts that were never meant to combine, and farming referral bonuses with fake or colluding accounts. |
| [Fake account creation and bot sign-ups](05-fake-account-creation-and-bot-sign-ups.md) | Medium | Fake account creation is the automated or semi-automated registration of large numbers of accounts that do not represent real, distinct customers. |
| [Scalping and inventory hoarding bots](06-scalping-and-inventory-hoarding-bots.md) | Medium | Scalping bots buy limited-supply goods (event tickets, sneakers, game consoles, graphics cards, restaurant or appointment slots) faster than humans can, so the items can be resold at a markup. |
| [Gift card fraud](07-gift-card-fraud.md) | High | Gift card fraud covers attacks that steal, guess, drain or launder value stored on gift cards and store credit. |
| [Account takeover via password reset flaws](08-account-takeover-via-password-reset-flaws.md) | High | The password reset flow is an alternate login path: whoever controls it controls the account. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
