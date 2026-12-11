# ADR-0020: Performance budgets

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants the engine to be very fast. Budgets turn that into testable numbers (values are engineering proposals).

## Decision

| Operation | Budget |
| --- | --- |
| Load and parse the full catalog (458 plans) | < 50 ms (release) |
| Validate one scenario manifest | < 1 ms |
| Sandbox boot from snapshot | < 300 ms p95 |
| Scheduler overhead per attempt (fake sandbox) | < 1 ms |
| Stats query over 1 M attempts | < 200 ms |
| CLI cold start (`luigi --help`) | < 30 ms |
| UI initial route | < 200 KB gzip, LCP < 1.5 s locally |
| Abort all sandboxes | < 2 s |
| Parallel throughput, mock LLM, one 8-core worker, including database writes | ≥ 300 attempts/s sustained |
| Database writer batch insert (p95) | < 20 ms |
| Run summary for 100 k attempts | < 1 s |
| Events lost under load | 0 (persisted count = scheduled count) |

Throughput with real local models depends on hardware, so it is measured and reported in every run summary rather than budgeted.

- Criterion benchmarks in CI fail on > 10% regression against the `develop` baseline.

## Alternatives considered

No budgets ('optimize later').

## Consequences

Benchmarks must be maintained; regressions are caught early.

## History

- 2026-12-11: Added budgets for parallel throughput, database writes and the run summary.
- 2026-12-11: Created.
