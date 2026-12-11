# ADR-0015: UX principles: clear and simple

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants clear, uncomplicated UX that follows best practices.

## Decision

- One primary action per screen; at most 3 clicks from Overview to any primary journey.
- Same vocabulary as CLI/MCP; status shown in text and color.
- Safe by default: dry-run preview before running; abort always visible.
- Empty states and errors tell the user the next step.
- WCAG 2.2 AA, keyboard-first, light/dark, reduced motion.
- Every primary journey is usability-tested with at least 3 people before release.

## Alternatives considered

Feature-dense expert console (powerful but hard to learn).

## Consequences

Some advanced options live behind 'More' menus or the CLI.

## History

- 2026-12-11: Created.
