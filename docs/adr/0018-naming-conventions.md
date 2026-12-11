# ADR-0018: Naming conventions: descriptive names, no single characters

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner requires understandable names: no one-character variables or functions.

## Decision

- Rust API guidelines casing; identifiers at least 3 characters except a short allowlist (`id`, `io`, `ui`, `db`, `os`, `ok`).
- Verb-first function names, `is_/has_/should_/can_` booleans, unit suffixes or typed units, no `utils`/`misc` modules.
- Enforced by clippy `min_ident_chars`, `many_single_char_names` and `disallowed_names`, and by ESLint `id-length` and `id-denylist` in the UI.

## Alternatives considered

Convention by review only (inconsistent).

## Consequences

Slightly longer code; much easier to read for humans and AI agents.

## History

- 2026-12-11: Created.
