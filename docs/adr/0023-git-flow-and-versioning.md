# ADR-0023: Git flow, Conventional Commits and SemVer

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants to follow git flow.

## Decision

- Branches: `main` (tagged releases), `develop` (integration), `feature/<issue>-<slug>`, `release/<semver>`, `hotfix/<semver>`.
- Features squash-merge into `develop`; `release/*` and `hotfix/*` merge into `main` (tagged) and back into `develop`.
- Conventional Commits enforced by commitlint; SemVer; changelog generated with git-cliff.
- `main` and `develop` are protected: PR only, green CI, one review, no force push.

## Alternatives considered

Trunk-based development (faster, but not what the owner chose); GitHub flow.

## Consequences

More merges and branches; clear release stabilization window, which [ADR-0024](0024-docs-sync-after-stabilization.md) uses for docs sync.

## History

- 2026-12-11: Created.
