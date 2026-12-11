# ADR-0010: Hexagonal architecture in a Cargo workspace

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

100% test coverage, swappable sandboxes and a later AI judge all need clear seams.

## Decision

- Crates: `luigi-core` (pure domain, sync, no I/O), `luigi-catalog`, `luigi-sandbox`, `luigi-judge`, `luigi-store`, `luigi-telemetry`, `luigi-api`, `luigi-mcp`, `luigi-cli`, `luigi-test-support`.
- Ports are traits in core (`SandboxPort`, `JudgePort`, `RepositoryPort`, `TelemetryPort`, `ClockPort`, `CatalogSourcePort`); adapters implement them.
- Dependencies point inward only, enforced in CI.

## Alternatives considered

Single crate (slow builds, no enforced boundaries); microservices (operational overhead for a local tool).

## Consequences

More crates to manage; much easier testing and parallel compilation.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
