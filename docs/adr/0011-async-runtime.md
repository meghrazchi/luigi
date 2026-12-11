# ADR-0011: Async runtime: tokio, at the edges only

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Sandboxes, HTTP, MCP and DB are I/O-heavy; the domain logic is not.

## Decision

- `tokio` (multi-thread) in adapters and interface crates; `luigi-core` stays synchronous and runtime-agnostic.
- Bounded channels, `Semaphore` for concurrency limits, `CancellationToken` for abort.

## Alternatives considered

async-std (unmaintained); smol (smaller ecosystem for axum/rmcp/sqlx).

## Consequences

Standard ecosystem compatibility; core remains simple to test.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
