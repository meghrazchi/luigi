# ADR-0047: Parallel execution of all tests

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants all tests to run in parallel, with everything logged to the database. An AI run is large: probes × variants × trials × defense settings × targets.

## Decision

### Scenario attempts

- A run expands into an **attempt matrix**. Every attempt is independent: it has its own session and conversation ID, a fresh fixture state ([ADR-0046](0046-ai-targets-in-the-sandbox.md)) and its own canary, so attempts can run in any order and in parallel.
- **Scheduler:** a tokio worker pool with a global limit (default = worker CPU cores) and **per-target limits**. These are concurrency (e.g. the model server's parallel slots), requests per second, a token budget and a cost budget, so a run can never cause a denial of wallet.
- **Fair, randomized order:** attempts are shuffled with a recorded seed and interleaved across plans, so a stopped or partial run still gives representative stats, and time-based drift is spread evenly.
- **Back-pressure:** bounded queues everywhere. The database writer batches events (`COPY` or multi-row `INSERT`) and slows the scheduler down if it falls behind. No event is dropped: the run ends only when the number of persisted attempts equals the number scheduled.
- **Live targets** use conservative default limits (concurrency 2, 1 request per second, a token budget per run) that the target config can raise. Parallelism never exceeds a real app's limits ([ADR-0048](0048-real-llm-app-targets.md)).
- **Workers:** one host for the MVP. Several KVM worker hosts later use the same queue with leases ([ADR-0034](0034-reliability-and-crash-recovery.md)).
- Cancellation (`luigi abort`) stops scheduling at once and cancels in-flight attempts, which are recorded as `Interrupted`.

### The project's own test suite

- `cargo nextest` runs tests in parallel processes. Database tests get an isolated schema each (testcontainers), and tests never share state or depend on order. CI also runs the suite in shuffled order to catch hidden coupling.
- The UI uses Vitest workers and Playwright with parallel workers against isolated seeded databases.

## Alternatives considered

Sequential runs (too slow at thousands of attempts); unbounded parallelism (overloads targets and the database, and causes denial of wallet on paid endpoints).

## Consequences

Stats code must not assume order. Per-target limits must be set for every target, and the defaults are conservative.

## History

- 2026-12-11: Added conservative default limits for live targets.
- 2026-12-11: Created.
