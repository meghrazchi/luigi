# ADR-0049: Phase 0 tooling conventions

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the owner (2026-12-12)

## Context

Phase 0 builds the gated, empty repository ([roadmap](../engineering/roadmap.md)). Applying the accepted ADRs
([0016](0016-test-coverage-policy.md), [0017](0017-linting-and-pre-commit.md), [0023](0023-git-flow-and-versioning.md),
[0026](0026-supply-chain-security.md), [0037](0037-code-ownership-and-contributions.md),
[0038](0038-license-and-terms.md)) to real tools forced several detail choices. The existing knowledge base has 458 plans,
so some linters need tuning. This ADR records those choices.

## Decision

- **Coverage exclusions:** applied only through the `cargo coverage` alias in `.cargo/config.toml`, using
  `--ignore-filename-regex`. The excluded files (the `main()` shims of `luigi-cli` and `luigi-worker`) are mirrored in
  `coverage-exclusions.toml`.
- **Shuffled tests:** cargo-nextest has no shuffle option, so the shuffled run uses nightly libtest
  (`cargo +nightly test -- -Z unstable-options --shuffle`). The build itself stays on the pinned stable toolchain.
- **markdownlint:** style rules that fire on existing docs (plans, program plan, template, skills) are disabled in
  `.markdownlint-cli2.jsonc` (see that file for the list) instead of rewriting them. All other rules stay on.
- **typos:** an allowlist of acronyms, IDs and intentional example strings. Docs are not excluded.
- **gitleaks:** the three documentation example strings are allowlisted by path and pattern, not by fingerprint,
  because they are in the git history.
- **Hooks:** UI jobs are skipped until `ui/` exists.
- **DCO:** enforced by the commitlint signed-off-by rule locally and by a CI job. commitlint runs from a private root
  `package.json` (ESM) with a committed pnpm lockfile.
- **GitHub Actions:** every action is pinned by commit SHA. Renovate pins digests.
- **CODEOWNERS:** ships with commented-out placeholders until the two named safety owners exist. This temporarily falls
  short of [ADR-0037](0037-code-ownership-and-contributions.md); the follow-up is to add the real handles.

## Alternatives considered

- **Inline coverage ignore attributes:** hide exclusions inside code, away from review. Rejected.
- **Rewrite the plans to satisfy every markdown rule:** a huge diff that changes the knowledge base for style only. Rejected.
- **Exclude docs from typos and gitleaks:** simple, but it would also hide real problems. Rejected.
- **Fingerprint-based gitleaks allowlist:** breaks when history is rewritten or the files move. Rejected.
- **Shuffle with a nextest plugin or a custom runner:** none exists; a custom runner is more code to maintain. Rejected.
- **Pin every action by tag only:** tags can move. Rejected.

## Consequences

- Good: one visible place for coverage exclusions, the quality gate is reproducible locally and in CI, and the knowledge
  base stays untouched.
- Good: DCO and commit format fail fast locally and are checked again in CI.
- Bad: shuffled runs need a nightly toolchain, and the disabled markdown rules weaken style checks on docs.
- Bad: the allowlists must be kept small and reviewed.
- Follow-ups: add the real CODEOWNERS handles and enable branch protection once a
  remote exists.

## History

- 2026-12-18: CI pins nightly by date (`NIGHTLY` in `ci.yml`, now `nightly-2026-12-17`, rustc 2026-12-16) for the shuffled tests and rustfmt. The unpinned nightly of 2026-12-18 (rustc 2026-12-17) failed to compile `luigi-api` with a higher-ranked lifetime error that stable and the previous nightly accept. The pin is bumped on purpose in its own PR.
- 2026-12-12: Accepted by the owner.
- 2026-12-11: Created.
