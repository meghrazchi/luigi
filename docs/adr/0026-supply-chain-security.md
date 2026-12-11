# ADR-0026: Supply-chain security for Luigi itself

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

A security tool must not become a supply-chain risk.

## Decision

- Pinned toolchain; committed `Cargo.lock` and `pnpm-lock.yaml`; `cargo-deny` (advisories, licenses, bans, sources) and `pnpm audit` in CI.
- Renovate for updates with grouped, tested PRs.
- CycloneDX SBOM, reproducible builds where possible, cosign-signed release artifacts, signed tags.
- CI actions pinned by commit SHA; least-privilege CI tokens.

## Alternatives considered

—

## Consequences

Some maintenance overhead for update PRs.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
