# ADR-0041: Accuracy review before writing a scenario

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The README says event IDs, CLI flags, policy keys and ATT&CK IDs in the plans were written from domain knowledge and are not verified. A scenario built on a wrong identifier gives a wrong verdict.

## Decision

- Before a plan gets its first scenario, a reviewer checks every identifier the scenario relies on (event IDs, config keys, rule fields) against current vendor documentation, and records `verified_by`, `verified_on` and sources in the scenario manifest.
- Corrections go into the plan markdown in the same PR, followed by `build_indexes.py` and `validate_docs.py`.
- Plans that have a verified scenario get a `Verified` badge in the catalog and UI.

## Alternatives considered

Trust the plans as written (wrong verdicts).

## Consequences

Slower scenario authoring, but each scenario is trustworthy.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
