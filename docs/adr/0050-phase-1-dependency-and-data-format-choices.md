# ADR-0050: Phase 1 dependency and data-format choices

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the owner (2026-12-12)

## Context

Phase 1 builds the core domain types, the catalog parser and the AI test model (roadmap Phase 1). It needs its first real dependencies and several data formats that later phases rely on. ADR-0043 asked for a single time library choice, ADR-0025 and ADR-0035 define the manifest and hash rules, and ADR-0047 requires reproducible shuffling.

## Decision

Dependencies are declared once in `[workspace.dependencies]` and used with `{ workspace = true }`.

- **serde, serde_json** (`serde` with `derive`): data model and JSON Schema output.
- **toml** (version 1): scenario manifests (ADR-0025), with spans so errors carry line and column.
- **pulldown-cmark** (0.13, no default features, so no HTML renderer and no getopts): fence-aware detection of H1 and H2 headings. A benchmark run while planning measured about 14 ms in release for the full 6 MB catalog on a warm cache.
- The section 5 controls table is parsed line by line, not with the GFM table extension. GFM splits cells on unescaped pipes inside code spans, and `docs/attacks/15-cryptography-data/13-hash-length-extension.md` contains `H(key || data)`.
- **ulid** (version 3, no default features): IDs come only through `IdSourcePort`, so core stays pure and the `rand` crate is not pulled in (`cargo tree -p luigi-core -e normal` shows no `rand`). The crate's own `serde` feature does not compile without `std` (it uses `String` unqualified), and `std` pulls in `rand`. Newtypes therefore use `#[serde(try_from = "String", into = "String")]` and `#[schemars(with = "String")]`. `Ulid::from_parts`, `Ulid::from_string` and `Display` are available without `std`. `ulid::DecodeError` does not implement `std::error::Error` without `std`, so error enums store its message as a `String` field, not as a `#[source]`.
- **jiff** (version 1, features `std` and `serde`): this ADR makes the single choice ADR-0043 asked for: `jiff::Timestamp`, not chrono. It covers `Timestamp`, `civil::Date`, `SignedDuration` and RFC 3339 parsing and formatting.
- **schemars** (version 1): JSON Schema export (ADR-0025).
- **blake3**: content hashes are written as `blake3:<64 lowercase hex>`. Text is hashed after CRLF to LF normalization, and the plan content hash covers the whole plan file (ADR-0035).
- **thiserror** (version 2): typed errors with context.
- **proptest**, **insta** (`json` feature, JSON snapshots), **tempfile**: dev-dependencies only.
- **libfuzzer-sys**: only in `fuzz/`.

Rejected or deferred choices:

- No `rand` crate. Shuffling uses an in-house SplitMix64 plus Fisher-Yates with a frozen known-answer test, so a recorded seed reproduces the same order across dependency upgrades. Changing the algorithm needs a new ADR.
- No `criterion`. The 50 ms parse budget is a release-only integration test, `crates/luigi-catalog/tests/parse_budget.rs` with `#![cfg(not(debug_assertions))]`, so it adds no uncovered code.
- The `fuzz/` crate is excluded from the workspace and from coverage. It needs nightly: `cargo +nightly fuzz`.

Identifier formats:

- Run, attempt, evidence, verdict and finding IDs are ULID newtypes.
- Slug newtypes match `^[a-z0-9](?:[a-z0-9.-]{0,94}[a-z0-9])?$`.
- `PlanId` has the form `NN-category/NN-plan`.
- `ControlId` is a slug derived from the control text: lowercase ASCII alphanumerics, other runs become `-`, capped at 48 bytes at a `-` boundary, with `-2`, `-3` suffixes for duplicates within a plan. Plan tables carry no IDs. A changed control text changes the plan hash and flags needs-review anyway.

Manifest schema v1:

- `schema_version = 1`, `plan_content_hash`, and a required `[accuracy_review]` table (`verified_by`, `verified_on`, `sources`).
- `deny_unknown_fields` everywhere.
- An optional inline `[ai]` table: canary objective, probes with `technique_id`, OWASP LLM 2025 and ATLAS mapping, variants, benign controls, `trials` (default 10), `live_trials` (default 5), sampling parameters and defense settings.
- Loading separate `probes/*.toml` corpus files (ADR-0045) is deferred to Phase 3 and will reuse the same probe table shape.
- Writing the JSON Schema to a file is deferred to the CLI (Phase 4). Phase 1 provides the function and an insta snapshot.

## Alternatives considered

- **chrono** instead of jiff: not chosen. jiff has a stricter, simpler API for UTC instants and RFC 3339.
- **GFM table extension** for the controls table: not chosen, see the pipe-in-code-span case above.
- **`rand`** for shuffling: not chosen, output can change between versions.
- **ulid with `std` and `serde`**: not chosen, it pulls in `rand` and breaks core purity.
- **criterion** for the parse budget: not chosen, see above.

## Consequences

- Coverage experiment (stable 1.100.1, `#[coverage(off)]` is unstable): types with `#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]` and a `thiserror` enum showed no uncovered functions or regions under `cargo coverage`. This held even for an enum variant that was never constructed and never displayed. Derived impls are not counted, so derives need no extra tests. Hand-written code does count, including `TryFrom`, `From`, `Display` and `map_err` closures, so tests must exercise every such branch.
- The temporary `cargo-machete` ignores in the three crates were removed at the end of Phase 1; `cargo machete` passes without them.
- Cargo still prints "unused workspace dependency" warnings for `luigi-catalog` and `luigi-test-support` until another crate depends on them (Phase 3).
- Nightly is needed for fuzzing and formatting only.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-12: Accepted by the owner.
- 2026-12-11: Refined during Phase 1 implementation. Verified against the code:
  - Rust names differ from the spec where `min_ident_chars` rejects two-letter identifiers: `ControlPriority::Priority1..3` (labels stay `P1..P3`), `RunTrigger::WebUi` (wire form `ui`), `JudgeKind::AiModel` (wire form `ai`).
  - The `ScenarioManifest.ai` field keeps its two-letter name with a documented `allow`.
  - Action names are snake_case. `ContentHash` serializes as `blake3:<64 hex>`. `variant_content_hash` length-prefixes the turn and substitution counts.
  - Derive-coverage experiment confirmed on all three crates: derived impls need no extra tests, hand-written `TryFrom`, `From`, `Display` and `map_err` closures do. `cargo coverage` holds 100% lines, functions and regions.
  - Unquoted TOML dates are rejected by the manifest loader; dates must be quoted.
  - `ulid` is used without features and error enums store the decode message as a `String`, as decided.
  - The shuffle is a seeded SplitMix64 with the seed recorded on the run.
- 2026-12-11: Created.
