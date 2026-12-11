# ADR-0035: Versioning and compatibility policy

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The scenario format, HTTP API, MCP tools, database schema and catalog all change over time, and the team's automations depend on them.

## Decision

- **Scenario manifests:** `schema_version`. Luigi reads the current and the previous version, and `luigi scenario migrate` upgrades files.
- **HTTP API:** `/api/v1/…`. Breaking changes go into a new major path, and the old one is kept for at least one minor release with `Deprecation` and `Sunset` headers.
- **MCP tools:** additive changes only within a major version. A breaking change gets a new tool name, and the old tool is marked deprecated in its description.
- **Database:** forward-only migrations ([ADR-0012](0012-postgresql-storage.md)); upgrades are tested from every supported previous version.
- **Catalog sync:** each scenario records the content hash of the plan section it was written from. When the plan changes, CI flags the scenario `needs-review`, and it reports `Inconclusive` until it has been reviewed.

## Alternatives considered

No versioning (breaks the team's automations).

## Consequences

Maintaining two versions for a while.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
