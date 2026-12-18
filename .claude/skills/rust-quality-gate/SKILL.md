---
name: rust-quality-gate
description: Run and fix the full local quality gate for the Luigi Rust workspace and UI, covering formatting, clippy with naming lints, cargo-deny, tests, 100% coverage, mutation and docs validation. Use before committing or opening a PR, when hooks or CI fail, or when asked to check code quality, naming, performance or security practices.
---

# Quality gate

Run these in order and fix every failure. Never lower a threshold, add `#[allow(...)]` or add a coverage exclusion just to pass. If an exception is truly needed, explain it in the PR and add it to `coverage-exclusions.toml` or put a reason comment next to the `allow`.

Database-backed tests need Docker running (testcontainers starts PostgreSQL). After changing any query, run `cargo sqlx prepare --workspace` and commit `.sqlx/`.

```bash
cargo +nightly fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check
cargo machete
cargo llvm-cov nextest --workspace --fail-under-lines 100 --fail-under-functions 100 --fail-under-regions 100
cargo test --doc --workspace
typos
python3 scripts/validate_docs.py
# UI changes only
(cd ui && pnpm tsc --noEmit && pnpm eslint . && pnpm vitest run --coverage)
# core/catalog/judge changes: mutation testing runs in the nightly Linux CI job only (ADR-0067);
# never run cargo-mutants on a Mac (an unbounded mutant can exhaust memory). Listing is safe:
cargo mutants --list --in-diff <(git diff develop...HEAD)
# hot path changes
cargo bench -p <crate> -- --save-baseline current
```

## Manual review checklist
- Names: descriptive, at least 3 characters, verb-first functions, `is_/has_` booleans, units in names or types.
- No `unwrap`/`expect`/`panic`/`todo` outside tests; errors carry context and a hint.
- No unbounded channels or queues, no blocking calls in async code, and no work inside locks that could be done outside them.
- No allocations or clones in loops on hot paths without a reason.
- Inputs validated at boundaries; no secrets in logs; SQL is parameterized and compile-time checked; new queries checked with `EXPLAIN ANALYZE`; new migrations only move forward and are tested on existing data.
- Every public item documented, with an example.
