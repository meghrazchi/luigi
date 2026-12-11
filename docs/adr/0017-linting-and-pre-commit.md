# ADR-0017: Linting and pre-commit hooks with Lefthook

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants linting and pre-commit hooks. The tool choice (Lefthook) is an engineering proposal inside this decision.

## Decision

- Rust: rustfmt, clippy (pedantic + restriction lints from the standards), cargo-deny, cargo-machete. UI: ESLint, Prettier, tsc. Docs: markdownlint, `validate_docs.py`. General: typos, taplo, gitleaks, commitlint.
- Lefthook runs format, lint, typos and secrets on pre-commit; commit message lint on commit-msg; deny, tests and coverage on pre-push.
- CI runs the same checks plus heavier jobs. Hooks are never the only gate.

## Alternatives considered

`pre-commit` (Python framework; slower, extra runtime); husky (Node-centric).

## Consequences

Contributors install Lefthook once (`lefthook install`).

## History

- 2026-12-11: Created.
