# ADR-0002: Rust as the primary language

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The engine runs untrusted scenarios, manages sandboxes and must be fast and safe. The owner chose Rust.

## Decision

- All engine code (core, adapters, CLI, MCP, API, guest agent) is Rust, stable channel, edition 2024, pinned in `rust-toolchain.toml`.
- TypeScript is allowed only for the web UI (see [ADR-0014](0014-web-ui-stack.md)); Python only for the existing docs scripts.
- `unsafe` is forbidden in Luigi code.

## Alternatives considered

Go (GC pauses, weaker type system for domain modeling); Python (performance, packaging, runtime errors); C++ (memory safety).

## Consequences

Memory safety and performance without a GC; strong types for the domain. Slower compile times and a steeper learning curve, which the skills and standards offset.

## History

- 2026-12-11: Created.
