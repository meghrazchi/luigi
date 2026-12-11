# ADR-0003: Defensive-only scope: verification, not attack tooling

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The knowledge base is defensive and forbids payloads and attack-tool steps. An engine that 'runs attacks' could be misused against real systems, and the owner requires that nothing is damaged.

## Decision

- Luigi verifies **defensive controls**. Scenarios use benign probes, synthetic telemetry and standard test artifacts (e.g. EICAR).
- By default, targets exist **only inside the sandbox**. Real systems can be targeted only in opt-in live mode, only within an authorization scope file, and only with live-safe scenarios ([ADR-0004](0004-execution-modes.md)).
- Scenario steps come from a reviewed, fixed **action allowlist** in Rust; manifests cannot contain shell or code.
- No exploit payloads, malware samples or credential-attack wordlists are stored or shipped.
- AI probes use canary objectives that are harmless but forbidden by the fixture's policy. They never request genuinely harmful content ([ADR-0045](0045-ai-probe-design.md)).

## Alternatives considered

A general attack-simulation framework against real infrastructure (higher realism, unacceptable risk); documentation-only (no measurable verification).

## Consequences

Lower realism than a red team, so Luigi complements authorized penetration tests and does not replace them. In sandbox mode it is safe to run anywhere and safe to expose to AI agents over MCP. Live mode adds the guardrails in ADR-0004.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added the rule for AI probes (canary objectives only).
- 2026-12-11: Created.
