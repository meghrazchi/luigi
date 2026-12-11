# ADR-0007: CLI and MCP as first-class interfaces over one core

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants the app usable from a CLI and through MCP tools (for AI agents), plus a UI.

## Decision

- One application service in `luigi-core` holds all use cases. CLI, MCP and HTTP API are thin adapters that call it.
- Feature parity rule: a use case is done when it is reachable from CLI and MCP, and from the UI where it makes sense. A gap needs a written reason.
- Output vocabulary (IDs, outcome names, metric names) is identical on every interface.

- In team mode the CLI is a client of the server API (`luigi login`). In local mode the same commands talk to the local server. MCP over HTTP is served by the team server, with per-user OAuth ([ADR-0027](0027-team-deployment-and-access-control.md)).

## Alternatives considered

CLI-first with MCP wrapping the CLI binary (fragile parsing, double process); separate implementations (drift).

## Consequences

Every feature touches three thin layers; templates and the `add-interface-feature` skill keep this cheap.

## History

- 2026-12-11: Added the CLI-as-API-client model for team deployments.
- 2026-12-11: Created.
