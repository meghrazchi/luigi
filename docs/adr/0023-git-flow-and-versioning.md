# ADR-0023: Git flow, Conventional Commits and SemVer

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants to follow git flow.

## Decision

- Branches: `main` (tagged releases), `develop` (integration), `feature/<issue>-<slug>`, `release/<semver>`, `hotfix/<semver>`.
- Features squash-merge into `develop` as each one is finished.
- `main` only changes when the owner says a release is ready. Then a `release/*` branch is cut from `develop`, merged into `main` (tagged) and merged back into `develop`. `hotfix/*` follows the same path. A finished roadmap phase does not by itself trigger a release; the phase versions in the roadmap are targets.
- Conventional Commits enforced by commitlint; SemVer; changelog generated with git-cliff.
- `main` and `develop` are protected: PR only, green CI, one review, no force push.

## Alternatives considered

Trunk-based development (faster, but not what the owner chose); GitHub flow.

## Consequences

More merges and branches; clear release stabilization window, which [ADR-0024](0024-docs-sync-after-stabilization.md) uses for docs sync.

## History

- 2026-12-11: Created.
- 2026-12-12: First release. Phase 0 was never tagged on its own, so `v0.2.0` is the first tag and contains Phases 0 and 1; `v0.1.0` is skipped. Tags are annotated, not signed, until the owner sets up a signing key; then they become signed (`git tag -s`). Branch protection is not yet enabled on GitHub.
- 2026-12-12: Owner decision: merge finished work into `develop`, and merge into `main` only when the owner says a release is ready.
- 2026-12-16: Second release. Phases 2a, 2b, 3, 4 and 5 were finished on `develop` without their own releases, so `v0.6.0` bundles them; `v0.3.0` to `v0.5.0` are skipped. The minor version follows the latest finished phase (Phase 5). The tag is annotated, not signed, as no signing key is set up yet. Branch protection is still not enabled on GitHub.
- 2026-12-20: Third release, the MVP. `v0.7.0` bundles Phases 4b, 6, 2c-1 and 2c-2 with the engineering checks of the MVP gate ([ADR-0071](0071-mvp-release-before-owner-run-checks.md)); the minor version follows the latest finished phase (Phase 6). From this release `ui/package.json` carries the release version as well as `Cargo.toml`.
