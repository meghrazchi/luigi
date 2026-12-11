# ADR-0008: CLI framework: clap (derive)

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The CLI needs subcommands, completions, generated reference docs and good help text.

## Decision

- `clap` v4 with derive, `clap_complete` for shells, `clap-markdown` to generate `docs/reference/cli.md`.
- `indicatif` for progress (TTY only), `comfy-table` for tables, `owo-colors` respecting `NO_COLOR`.
- `--format table|json|csv` on every read command; documented exit codes.

## Alternatives considered

argh (fewer features); bpaf (smaller community).

## Consequences

Larger binary than minimal parsers; best ecosystem and docs.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
