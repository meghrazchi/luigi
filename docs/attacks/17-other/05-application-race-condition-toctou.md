# Application race condition (TOCTOU)

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Race conditions / TOCTOU](../05-os-kernel/02-race-conditions-toctou.md), [Broken access control](../08-web-application/14-broken-access-control.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Replay attack](../15-cryptography-data/06-replay-attack.md)
> **Standards:** CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization) / CWE-367 (Time-of-check Time-of-use Race Condition) / CAPEC-29 / OWASP WSTG business logic testing

## 1. Summary

Application race conditions exploit the gap between checking a condition and acting on it. By firing many requests at once, an attacker slips several actions through a check meant to allow only one — double-spending a balance, redeeming a one-time voucher many times, or exceeding a limit. The control that matters most is making check-and-act atomic in the database (conditional updates, row locks, unique constraints) rather than relying on application-level check-then-act logic.

## 2. How the attack works

Concurrent requests exploit the gap between a check and an action. A typical handler reads state (balance, voucher status, usage count), decides the action is allowed, then writes the change. If many requests arrive simultaneously, each reads the same pre-update state, each passes the check, and each performs the action before the first write commits. The result is a double-spend, coupon reuse, balance bypass, duplicate account creation or limit bypass. Modern HTTP/2 multiplexing lets an attacker deliver many requests within a very small time window, making races reliable even over the internet.

## 3. Attack and defense diagram

```mermaid
sequenceDiagram
    participant A as Attacker client
    participant S as App server workers
    participant D as Database
    A->>S: Many parallel redeem requests
    S->>D: Each worker reads voucher unused
    D-->>S: unused for every read
    S->>D: Each worker writes redemption
    Note over S,D: Without atomicity all writes succeed
    Note over D: Defense: UNIQUE voucher_id lets only one insert commit
    Note over D: Defense: conditional UPDATE WHERE balance >= amt
```

```mermaid
flowchart TD
    A1["Attacker sends burst of parallel requests"] --> A2["Each request reads same pre-update state"]
    A2 --> A3["All requests pass the check"]
    A3 --> A4["Multiple actions committed"]
    A4 --> A5["Double spend, voucher reuse, limit bypass"]
    C1["Idempotency key under unique index"] -.blocks.-> A1
    C2["SELECT FOR UPDATE or SERIALIZABLE with retry"] -.blocks.-> A2
    C3["Conditional atomic UPDATE"] -.blocks.-> A3
    C4["UNIQUE and CHECK constraints in schema"] -.blocks.-> A4
    D1["Detect: unique-constraint and serialization-failure spikes"] -.monitors.-> A4
    D2["Detect: reconciliation flags negative balances or duplicates"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** a business operation implemented as read-check-write across separate statements or services; no database-level invariant; ability to send concurrent requests.
- **Assets at risk / impact:** money (balances, refunds, gift cards), promotions and inventory, rate or quota limits, account uniqueness, integrity of business records.
- **Affected environments:** web and mobile backends, payment and wallet services, e-commerce, ticketing, any microservice with shared state in a database or cache.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Data | Atomic conditional statements (`UPDATE ... WHERE balance >= :amt`) | Prevent | P1 |
| Data | Transactions with `SELECT ... FOR UPDATE`; `SERIALIZABLE` with retry | Prevent | P1 |
| Schema | `UNIQUE` constraints on one-time actions; `CHECK (balance >= 0)` | Prevent | P1 |
| API | Idempotency keys stored under a unique index for payments and one-shot operations | Prevent | P1 |
| Distributed | Distributed locks (Redis `SET NX PX`, advisory locks) only where DB atomicity is impossible | Prevent | P2 |
| Testing | Concurrency integration tests in CI | Prevent | P1 |
| Monitoring | Constraint/serialization error spikes; reconciliation jobs | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List one-shot and limited operations: payments, transfers, refunds, voucher/coupon redemption, sign-up bonuses, inventory reservation, quota consumption.
- For each, trace the code path: is the check and the write in one atomic statement or transaction with appropriate locking?
- Review schema for missing uniqueness and check constraints.
- Identify state held in caches or external services where database atomicity does not apply.

### Phase 2 — Implement

1. **Atomic check-and-act** in one statement; enforce invariants in the schema.

```sql
UPDATE accounts SET balance = balance - :amt
 WHERE id = :id AND balance >= :amt;     -- 0 rows updated => reject
INSERT INTO redemptions (voucher_id, user_id) VALUES (:v, :u);
-- with: ALTER TABLE redemptions ADD CONSTRAINT uq_voucher UNIQUE (voucher_id);
ALTER TABLE accounts ADD CONSTRAINT chk_balance_nonneg CHECK (balance >= 0);
```

2. **Row locking inside a transaction** where logic is more complex (Python/SQLAlchemy example).

```python
from sqlalchemy import select
with session.begin():
    acct = session.execute(
        select(Account).where(Account.id == acct_id).with_for_update()
    ).scalar_one()
    if acct.balance < amount:
        raise InsufficientFunds()
    acct.balance -= amount
    session.add(Transfer(account_id=acct_id, amount=amount))
```

3. **Serializable isolation with retry** where multiple rows define the invariant.

```java
// Spring: retry on serialization failures (SQLSTATE 40001)
@Retryable(retryFor = ConcurrencyFailureException.class, maxAttempts = 3)  // retry must wrap the tx
@Transactional(isolation = Isolation.SERIALIZABLE)
public void redeem(long voucherId, long userId) {
    Voucher v = vouchers.findById(voucherId).orElseThrow();
    if (v.isRedeemed()) throw new AlreadyRedeemedException();
    v.markRedeemed(userId);
}
```

4. **Idempotency keys** for payments and one-shot operations, stored under a unique index; a duplicate key returns the original result instead of re-executing.

```sql
CREATE TABLE idempotency_keys (
  key        text PRIMARY KEY,
  user_id    bigint NOT NULL,
  response   jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
-- INSERT ... ON CONFLICT (key) DO NOTHING; if 0 rows inserted, return stored response
```

5. **Distributed locks** (Redis `SET key value NX PX 30000` with a unique token and safe release, or database advisory locks) only where database atomicity is not possible.
6. **Per-user concurrency limits** at the API gateway for sensitive endpoints as defense in depth.

### Phase 3 — Roll out

- **Pilot:** fix the highest-value operation (payments) and add its concurrency test.
- **Broad:** apply the pattern to every operation from the Phase 1 list; add constraints via migrations (clean existing duplicates first).
- **Enforce:** code review checklist item for check-then-act patterns; concurrency tests required for new one-shot endpoints.
- **Compatibility risks:** adding constraints fails if duplicates already exist; `SERIALIZABLE` increases retry rates; locks can cause contention or deadlocks. Rollback: migrations reversible; feature flags around new transaction logic.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of one-shot operations | Tech lead / AppSec | S |
| Atomic statements and constraints | Backend engineers / DBA | M |
| Idempotency key infrastructure | Platform / payments team | M |
| Concurrency tests in CI | QA / backend engineers | M |
| Reconciliation jobs | Data / finance engineering | M |

## 7. Verification and testing

- A concurrency integration test fires many parallel requests for the same one-time action and asserts exactly one success and consistent balances.

```python
# pytest + httpx against a test environment
import asyncio, httpx

async def test_voucher_single_redemption(base_url, auth_headers, voucher_id):
    async with httpx.AsyncClient(base_url=base_url, headers=auth_headers) as c:
        rs = await asyncio.gather(*[
            c.post(f"/vouchers/{voucher_id}/redeem") for _ in range(50)])
    assert sum(r.status_code == 200 for r in rs) == 1
    assert all(r.status_code in (200, 409) for r in rs)
```

- Schema check: verify `UNIQUE` and `CHECK` constraints exist (query `information_schema.table_constraints`).
- Code review checklist for read-then-write patterns outside transactions.
- Authorized, in-scope application security testing of business-logic races in a staging environment.

## 8. Detection and monitoring

- **Log sources:** database error logs, application logs, payment/ledger reconciliation outputs.
- **Key signals:** spikes in unique-constraint violations (PostgreSQL SQLSTATE 23505) or serialization failures (40001) on sensitive tables; many identical requests from one user within milliseconds; negative balances or duplicate redemptions found by reconciliation.

```spl
index=app sourcetype=app_json (sqlstate="23505" OR sqlstate="40001") endpoint IN ("/vouchers/*/redeem","/transfers")
| bin _time span=1m
| stats count by _time, user_id, endpoint
| where count >= 10
```

- **Expected false positives:** client retries after timeouts, double-clicks (idempotency handles these), batch jobs.

## 9. Incident response playbook

1. **Triage:** confirm via reconciliation which records are duplicated or invalid and which users are involved.
2. **Contain:** disable the affected endpoint or feature flag; suspend accounts clearly abusing it.
3. **Eradicate:** deploy the atomicity fix and constraint; clean duplicate records.
4. **Recover:** reverse fraudulent credits, re-run reconciliation until clean, restore the feature.
5. **Lessons learned:** add the concurrency test permanently; review similar endpoints for the same pattern.

## 10. Implementation checklist

- [ ] Inventory of one-shot and limited operations
- [ ] Each operation uses an atomic statement or locked transaction
- [ ] `UNIQUE` constraints on one-time actions
- [ ] `CHECK` constraints for non-negative balances and limits
- [ ] Idempotency keys under a unique index for payments and one-shot APIs
- [ ] `SERIALIZABLE` transactions retry on SQLSTATE 40001
- [ ] Distributed locks only where DB atomicity is impossible, with safe release
- [ ] Concurrency integration tests in CI
- [ ] Alerts on constraint/serialization error spikes
- [ ] Daily reconciliation for balances and redemptions

## 11. References

- OWASP Web Security Testing Guide: Business Logic Testing (including testing for race conditions)
- OWASP Transaction Authorization Cheat Sheet
- PostgreSQL documentation: Transaction Isolation; Explicit Locking (`SELECT ... FOR UPDATE`)
- MITRE CWE-362 and CWE-367
- Stripe API documentation: Idempotent requests (pattern reference)
