# Engineering standards

[← Engineering docs](README.md) · [Implementation plan](implementation-plan.md) · [Roadmap](roadmap.md) · [ADRs](../adr/README.md)

> **Status:** Proposed · **Last updated:** 2026-12-11

These rules apply to every line of code in the Luigi engine. Each rule links to the ADR that set it.
Phase 0 of the [roadmap](roadmap.md) creates the configuration files shown here.

---

## 1. Naming ([ADR-0018](../adr/0018-naming-conventions.md))

| Item | Rule | Good | Bad |
| --- | --- | --- | --- |
| Variables, parameters, fields | `snake_case`, full words, at least 3 characters, describes the content | `attempt_count`, `scenario_manifest` | `x`, `cnt`, `sm`, `data` |
| Functions | `snake_case`, verb first, says what it does | `load_catalog`, `validate_manifest` | `go`, `handle`, `do_it` |
| Booleans | `is_`, `has_`, `should_`, `can_` prefix | `is_dry_run`, `has_open_findings` | `dry`, `flag` |
| Types, traits, enums | `UpperCamelCase`, nouns; traits for ports end in `Port` | `AttemptRecord`, `SandboxPort` | `Data`, `Mgr` |
| Constants | `SCREAMING_SNAKE_CASE` with unit suffix | `DEFAULT_TIMEOUT_SECONDS` | `TIMEOUT` |
| Units | Use typed units (`Duration`, newtypes) or a suffix | `boot_latency: Duration`, `max_memory_bytes` | `latency`, `mem` |
| Closures and iterators | Named too — no single letters | `.map(\|attempt\| attempt.duration)` | `.map(\|a\| a.d)` |
| Crates and modules | `luigi-<area>` crates, `snake_case` modules | `luigi-sandbox`, `network_isolation` | `utils`, `misc`, `helpers` |
| Files (TS) | `PascalCase.tsx` components, `camelCase.ts` modules | `FindingsTable.tsx` | `ft.tsx` |
| Branches | `feature/<issue>-<slug>`, `release/<semver>`, `hotfix/<semver>` | `feature/42-sandbox-pool` | `wip`, `test2` |

Allowed short names: only the well-known ones listed in `clippy.toml` (`id`, `io`, `ui`, `db`, `os`, `ok`). The clippy threshold is inclusive: `min-ident-chars-threshold = 2` rejects names of 2 characters or fewer (except the allowlist), so 3-character names such as `run` pass.
Clippy enforces this with `min_ident_chars`, `many_single_char_names` and `disallowed_names`.

## 2. Rust practices

- **Safety:** `#![forbid(unsafe_code)]` in every crate. No `unwrap`/`expect`/`panic!`/`todo!` outside tests (clippy denies them).
- **Errors:** libraries use `thiserror` enums with context fields. Binaries map them to user messages with a "what to do next" hint. Never `Box<dyn Error>` in public APIs.
- **Types:** newtypes for IDs (`RunId`, `AttemptId`). Make invalid states unrepresentable (typestate for sandbox lifecycle: `Created → Booted → Running → Collected → Destroyed`).
- **Async:** tokio only at the edges (adapters, interfaces). `luigi-core` is sync and pure, which makes it trivial to test at 100%.
- **Concurrency:** bounded channels and `Semaphore` for back-pressure; never unbounded queues; cancellation via `CancellationToken`.
- **Ports and adapters:** every external dependency (sandbox, DB, clock, randomness, network, AI) sits behind a trait with a fake in `luigi-test-support`.
- **Dependencies:** each new dependency needs a reason in the PR. `cargo-deny` checks licenses, advisories, duplicates and banned crates.
- **Public API:** every public item has a doc comment with an example (doc tests count toward coverage).
- **Module layout:** group modules by subdomain into folders (`src/execution.rs` declares and documents the group, the children live in `src/execution/`). No `mod.rs`, no repeated prefixes (`manifests::loader`, not `manifests::manifest_loader`), no glob re-exports ([ADR-0051](../adr/0051-crate-module-folder-structure.md)).

### Workspace lints (`Cargo.toml`)

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "deny"
unused_must_use = "deny"
unreachable_pub = "deny"

[workspace.lints.clippy]
pedantic = { level = "deny", priority = -1 }
nursery = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "deny"          # output goes through the CLI renderer only
min_ident_chars = "deny"
many_single_char_names = "deny"
disallowed_names = "deny"
indexing_slicing = "deny"
arithmetic_side_effects = "deny"
as_conversions = "deny"
large_futures = "deny"
missing_errors_doc = "deny"
mod_module_files = "deny"      # `name.rs` + `name/`, never `mod.rs`
```

### `clippy.toml`

```toml
min-ident-chars-threshold = 2
allowed-idents-below-min-chars = ["id", "io", "ui", "db", "os", "ok"]
disallowed-names = ["foo", "bar", "baz", "tmp", "data", "temp", "val", "obj"]
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-indexing-slicing-in-tests = true
```

### `rustfmt.toml`

```toml
edition = "2024"
max_width = 100
imports_granularity = "Crate"
group_imports = "StdExternalCrate"
```

(`imports_granularity` and `group_imports` need nightly rustfmt. CI runs `cargo +nightly fmt --check` for formatting only. The build itself stays on pinned stable.)

## 3. Testing ([ADR-0016](../adr/0016-test-coverage-policy.md))

| Level | Tool | Where |
| --- | --- | --- |
| Unit | `cargo nextest` | Next to the code (`#[cfg(test)] mod tests`) |
| Property | `proptest` | Parsers, policies, stats aggregation |
| Snapshot | `insta` | CLI output, parsed catalog, MCP schemas, OpenAPI |
| Contract | Shared test suite per port, run against the fake **and** the real adapter | `luigi-test-support::contracts` |
| Integration | Real PostgreSQL via `testcontainers` (isolated schema per test), real sandbox (KVM runners) | `crates/*/tests/` |
| Fuzz | `cargo-fuzz` | Markdown parser, manifest parser, guest-agent protocol; nightly, 25 h per target ([ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md)) |
| Mutation | `cargo-mutants` (core, catalog, judge) | Nightly CI; surviving mutants are bugs in tests ([how to run](mutation-and-fuzz-testing.md)) |
| Safety | Escape canaries | Required CI job on KVM runner |
| UI unit | Vitest + Testing Library | `ui/src/**/*.test.tsx` |
| UI E2E + a11y | Playwright + `@axe-core/playwright` | `ui/e2e/` |
| Benchmarks | Criterion | `crates/*/benches/` |

**Coverage gate:** `cargo llvm-cov nextest --workspace --fail-under-lines 100 --fail-under-functions 100 --fail-under-regions 100`.
UI: Vitest `coverage.thresholds = { lines: 100, functions: 100, branches: 100, statements: 100 }`.
The only allowed exclusions are generated code and `main()` shims of under 10 lines. Each one is listed in
`coverage-exclusions.toml` with a reason and reviewed in the PR.

In the workspace, run the gate as `cargo coverage`, a cargo alias in `.cargo/config.toml` for the command above. It
applies the exclusions only through `--ignore-filename-regex`, mirrored by `coverage-exclusions.toml`
([ADR-0049](../adr/0049-phase-0-tooling-conventions.md)).

Test naming: `<unit>_<condition>_<expected>`, e.g. `validate_manifest_with_shell_action_is_rejected`.
Tests use the Arrange / Act / Assert structure, and every test has one reason to fail.

## 4. Linting and hooks ([ADR-0017](../adr/0017-linting-and-pre-commit.md))

### `lefthook.yml`

```yaml
pre-commit:
  parallel: true
  commands:
    rust-format:
      glob: "*.rs"
      run: cargo +nightly fmt --all -- --check
    rust-lint:
      glob: "*.rs"
      run: cargo clippy --workspace --all-targets --all-features -- -D warnings
    typos:
      run: typos {staged_files}
    secrets:
      run: gitleaks protect --staged --redact
    ui-lint:
      root: "ui/"
      glob: "*.{ts,tsx}"
      run: pnpm eslint {staged_files} && pnpm prettier --check {staged_files}
    markdown:
      glob: "*.md"
      run: markdownlint-cli2 {staged_files} && python3 scripts/validate_docs.py
    toml:
      glob: "*.toml"
      run: taplo fmt --check {staged_files}

commit-msg:
  commands:
    conventional:
      run: pnpm commitlint --edit {1}

pre-push:
  parallel: false
  commands:
    deny:
      run: cargo deny check
    unused-deps:
      run: cargo machete
    tests-and-coverage:
      run: cargo llvm-cov nextest --workspace --fail-under-lines 100 --fail-under-functions 100 --fail-under-regions 100
    ui-tests:
      root: "ui/"
      run: pnpm vitest run --coverage
```

The canonical config is the root `lefthook.yml`, adapted per [ADR-0049](../adr/0049-phase-0-tooling-conventions.md):
gitleaks 8.30 syntax (`gitleaks git --pre-commit --staged`), UI jobs skipped until `ui/` exists, `cargo coverage`
for the coverage gate, and doc tests on pre-push. If the example above and the root file differ, the root file wins.

Hooks are a fast local mirror of CI. They are never a replacement for it: CI runs the same checks plus mutation,
fuzz, canary, E2E and benchmark jobs.

## 5. Security ([ADR-0019](../adr/0019-security-baseline.md), [ADR-0026](../adr/0026-supply-chain-security.md))

- Threat model (STRIDE) for the supervisor, guest agent, API and MCP server. Reviewed each release.
- The API and MCP HTTP server bind to `127.0.0.1` by default, need a random bearer token, set strict CORS, and send CSP and security headers.
- Validate all input at the boundary (serde with `deny_unknown_fields`, size limits). Use parameterized SQL only (`sqlx` with compile-time checked queries against PostgreSQL). Least-privileged database roles, SCRAM auth, and TLS (`verify-full`) outside localhost ([ADR-0012](../adr/0012-postgresql-storage.md)).
- Secrets come from environment variables or the OS keychain. They are never logged (`secrecy::SecretString`) and never sent to the AI judge.
- Pinned toolchain, `Cargo.lock` committed, `cargo-deny` advisories in CI, Dependabot or Renovate for updates, SBOM per release, signed tags and artifacts (Sigstore/cosign).
- Guest agent: no network, static binary, accepts only typed messages over vsock, with a fixed message-size limit.

## 6. Performance ([ADR-0020](../adr/0020-performance-budgets.md))

- Measure before optimizing. Every budget has a Criterion benchmark or a load test.
- Avoid allocation on hot paths (`&str`/`Cow`, `SmallVec` where measured). Load the catalog once and share it with `Arc`.
- PostgreSQL: a sized connection pool, prepared statements, batched inserts (`COPY` or multi-row `INSERT`) for events, monthly partitions with BRIN time indexes, an index for every stats filter, materialized views for dashboards, and `statement_timeout` per role. Check every new query with `EXPLAIN ANALYZE` on seeded data.
- Keep a warm pool of snapshot-restored microVMs. Run attempts in parallel up to `min(cores, configured)`.
- Release profile: `lto = "fat"`, `codegen-units = 1`, `panic = "abort"` (binaries), `strip = true`.
- UI: route-level code splitting, virtualized tables for 458+ rows, a bundle budget of 200 KB gzip for the initial route.

## 7. UI/UX ([ADR-0015](../adr/0015-ux-principles.md))

- One primary action per screen. Show status in words *and* color, never color alone.
- Show progress for anything over 300 ms. Destructive or long actions show what will happen first (dry-run preview).
- Empty states explain the next step. Error messages say what happened, why and how to fix it.
- Use the same words as the CLI and MCP: outcome names, IDs and metric names are identical everywhere.
- Accessibility: WCAG 2.2 AA, full keyboard support, visible focus, `prefers-reduced-motion`, light and dark themes from one token set.

## 8. Time, identity and untrusted content

- **Time** ([ADR-0043](../adr/0043-time-zones.md)): store and compute in UTC (`timestamptz`), and read time only through `ClockPort`. Show it in the user's zone with UTC on hover; JSON is always ISO 8601 UTC. Every schedule or window carries an IANA zone, and has property tests across DST changes.
- **Authorization** ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)): every new endpoint, CLI command and MCP tool declares its required role and is added to the generated authorization matrix test. The UI never enforces access itself.
- **Untrusted content** ([ADR-0029](../adr/0029-untrusted-content-and-prompt-injection.md)): anything that comes from a target is `UntrustedText`. Never interpolate it into prompts, tool descriptions, shell, SQL or HTML without escaping.

## 9. Git flow and commits ([ADR-0023](../adr/0023-git-flow-and-versioning.md))

```text
main      ──●────────────●──────────●──  tags vX.Y.Z only
             \          / \        /
release/x.y   \     ●──●   \      /       stabilize + docs sync
               \   /        \    /
develop   ──●───●──●──●──────●──●──
              \   /    \    /
feature/*      ●─●      ●──●
hotfix/x.y.z  (from main → main + develop)
```

- Commit format: `type(scope): summary`. Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `security`.
- One logical change per PR. Squash-merge features into `develop`. Use merge commits for `release/*` and `hotfix/*` into `main` and back into `develop`.
- A PR that makes a decision must include its ADR.
- Every commit carries a DCO sign-off (`git commit -s`). Changes to safety-critical paths need a safety owner's review ([ADR-0037](../adr/0037-code-ownership-and-contributions.md)).
