# ADR-0051: Crate module folder structure

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-12
- **Decider:** Owner ("follow best practices for folder structure"); layout proposed by engineering

## Context

After Phase 1, `luigi-core` had 20 modules and `luigi-catalog` had 9, all flat in `src/`. Phase 2 and Phase 3 will add ports, an orchestrator and adapters. A flat list hides which types belong together. It also produces repeated names such as `luigi_catalog::manifest_loader` and `luigi_catalog::manifest_validation`, where a folder would remove the repeated prefix.

The top-level repository layout already follows the [implementation plan](../engineering/implementation-plan.md#21-workspace-layout): `crates/`, `docs/`, `fuzz/`, `scripts/`, plus the planned `ui/`, `scenarios/`, `sandbox-images/`, `policies/` and `deploy/`. Planned folders are created by the phase that first needs them, not as empty placeholders.

## Decision

- Inside a crate, modules are grouped by subdomain into folders once a crate has more than about 8 modules, or when a group of related modules forms.
- Folder modules use the Rust 2018 style: `src/execution.rs` declares the children and documents the group, and the children live in `src/execution/`. `mod.rs` files are not used. Clippy enforces this with `mod_module_files = "deny"`.
- Module names do not repeat their parent: `manifests::loader`, not `manifests::manifest_loader`.
- A group module holds only its `//!` docs and `pub mod` lines. Items keep their full path (`luigi_core::execution::attempt::Attempt`); there are no glob re-exports, so every type has one name.
- Insta snapshots and proptest regression files follow the module path (`src/manifests/snapshots/`, `proptest-regressions/execution/attempt_matrix.txt`).

Layout after this ADR:

| Crate | Group | Modules |
| --- | --- | --- |
| `luigi-core` | `primitives` | `ids`, `content_hash`, `time`, `shuffle` |
| | `plans` | `plan`, `standards`, `severity` |
| | `scenarios` | `manifest` (was `scenario`), `ai_probe`, `actions`, `safety` |
| | `execution` | `mode` (was `execution_mode`), `run`, `attempt`, `attempt_coordinates`, `attempt_matrix`, `outcome` |
| | `results` | `evidence`, `verdict`, `finding` |
| `luigi-catalog` | `plans` | `loader`, `catalog`, `document`, `parser`, `controls_table`, `standards_line` |
| | `manifests` | `loader`, `schema`, `validation` |

Later groups follow the same rule. For example, `luigi-core` gets a `ports` group in Phase 2.

## Alternatives considered

- **Keep flat modules.** Simple now, but harder to navigate as Phase 2 and 3 add modules, and it keeps the repeated names.
- **`mod.rs` files.** They work, but they produce many editor tabs named `mod.rs`. Mixing both styles is worse than either, so one style is enforced.
- **Re-export everything at the crate root.** That gives shorter paths, but each type then has two names, and docs and errors show inconsistent paths.
- **Split `luigi-core` into more crates.** Not needed yet: the crate compiles fast and has no I/O. Revisit if compile times grow.

## Consequences

- Public paths changed before any external user existed (v0.2.0 is a pre-release), so there is no compatibility shim.
- The JSON Schema snapshot changed only in its doc-example paths.
- New modules must be placed in a group. Reviewers check this, and clippy rejects `mod.rs`.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-12: Created and implemented.
