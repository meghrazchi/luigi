# ADR-0021: Observability: tracing, OpenTelemetry, Prometheus, audit log

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants to monitor everything. The specific stack is an engineering proposal.

## Decision

- `tracing` with JSON logs and spans run → attempt → step; OTLP trace export (optional); Prometheus `/metrics`.
- Hash-chained audit log of every command, its trigger (CLI user, MCP client, UI session) and the safety decision.
- Guest telemetry (processes, syscalls, network attempts) captured as evidence.
- `/healthz`, `/readyz`, `luigi doctor`; sample Grafana dashboard and alert rules shipped in the repo.

## Alternatives considered

Logs only (no metrics/traces); a vendor SDK (lock-in).

## Consequences

Telemetry adds a small overhead; it is on by default for logs and metrics, and opt-in for OTLP export.

## History

- 2026-12-11: Created.
