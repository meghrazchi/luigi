# ADR-0016: Test policy: 100% coverage plus quality signals

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner requires 100% test coverage for everything.

## Decision

- Rust: `cargo llvm-cov` gates at 100% lines, functions and regions. UI: Vitest 100% thresholds.
- Coverage alone is not enough: mutation testing (`cargo-mutants`) on core crates, property tests, fuzzing for parsers, contract tests per port, Playwright E2E with axe, escape canaries.
- Exclusions only for generated code and tiny `main()` shims, listed with a reason in `coverage-exclusions.toml`.

## Alternatives considered

80–90% threshold (lets gaps grow); coverage only (does not prove tests assert anything).

## Consequences

Slower feature delivery; the hexagonal design keeps adapters thin, so 100% is reachable.

## History

- 2026-12-11: Created.
