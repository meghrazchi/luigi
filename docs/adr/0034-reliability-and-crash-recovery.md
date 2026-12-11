# ADR-0034: Reliability and crash recovery

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

A crash mid-run can leave sandboxes running, live changes not rolled back, or runs stuck as running.

## Decision

- **Startup reconciliation:** on start, the server marks runs that have no live worker as `Interrupted`, the worker reaper destroys orphaned sandboxes, and pending live rollbacks are retried.
- **Idempotency:** every action and rollback step has an idempotency key, so retrying is safe. API mutations accept an `Idempotency-Key` header.
- **Graceful shutdown:** on SIGTERM, Luigi stops accepting work, lets attempts finish up to a deadline, then aborts and rolls back.
- **Resume:** `luigi run resume <run-id>` re-queues attempts that did not finish. Finished attempts are never re-run.
- **Workers:** heartbeats and leases. A lost worker's attempts are re-queued as new attempts, never duplicated.
- **Chaos tests:** killing the server, a worker or the database at random points must never leave a sandbox running or a live change without a rollback.

## Alternatives considered

Best effort (orphans and stuck state).

## Consequences

More states (`Interrupted`) in the model and UI.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
