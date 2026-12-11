# ADR-0037: Ownership of safety-critical code and contribution policy

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The sandbox, live adapter, safety policy and action allowlist decide whether Luigi can cause harm.

## Decision

- `CODEOWNERS` lists named safety owners for `luigi-sandbox`, the live adapter, `SafetyPolicy`, `luigi-core::actions`, scope handling and authentication. Their review is required, and the `sandbox-safety-review` result must be in the PR.
- External contributions are welcome for docs, plans, UI and scenarios that use existing actions. **New actions** from outside contributors are accepted only after a safety owner rewrites or fully reviews them.
- Contributions are accepted under the project license (MIT, [ADR-0038](0038-license-and-terms.md)) with a Developer Certificate of Origin sign-off (`git commit -s`), checked in CI.

## Alternatives considered

Open contribution to all code (unsafe); closed project (loses contributions to the knowledge base).

## Consequences

Safety owners can become a bottleneck, so the team needs at least two.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
