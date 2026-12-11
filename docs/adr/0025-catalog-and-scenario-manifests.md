# ADR-0025: Markdown plans as the catalog; TOML scenario manifests

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

458 markdown plans already exist and are the knowledge base. Scenarios need a safe, declarative format.

## Decision

- The markdown plans stay the single source of truth for plan content. `luigi-catalog` parses them; parse errors fail CI.
- Scenarios live in `scenarios/<NN-category>/<NN-plan>/<name>.toml` with `schema_version`, `plan_id`, `control_ids`, `safety_class`, `sandbox_profile`, `steps` (allowlisted actions only), `expected`.
- Manifests and guest images are hashed in `scenarios.lock`; unknown hashes do not run.
- A JSON Schema is exported for editor validation.

- Each scenario records the content hash of the plan it was written from ([ADR-0035](0035-versioning-and-compatibility.md)) and its accuracy review (`verified_by`, `verified_on`, sources; [ADR-0041](0041-knowledge-base-accuracy-review.md)). Cloud scenarios declare `cloud_activity` classes ([ADR-0039](0039-cloud-provider-testing-rules.md)).

## Alternatives considered

YAML (implicit typing pitfalls); embedding scenarios in markdown (mixes concerns); scripting language scenarios (unsafe).

## Consequences

New capabilities need new Rust actions (slower, but reviewed and safe).

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added plan hash, accuracy review fields and cloud activity classes.
- 2026-12-11: Created.
