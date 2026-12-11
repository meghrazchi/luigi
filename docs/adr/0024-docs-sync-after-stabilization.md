# ADR-0024: Sync docs with code after stabilization

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants documentation updated and synced with the code once a feature set stabilizes.

## Decision

- Features update their directly affected docs in the same PR.
- Every `release/*` branch has a **docs-sync** step: regenerate references (CLI, MCP tools, OpenAPI, config), review architecture, roadmap status and ADR statuses against the code, and update README stats.
- CI fails if generated references differ from what is committed.
- The `sync-docs` skill holds the checklist.

## Alternatives considered

Docs updated only at the end (drift); generated docs only (no narrative).

## Consequences

Release branches take slightly longer; docs stay accurate.

## History

- 2026-12-11: Created.
