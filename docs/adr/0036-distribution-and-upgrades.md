# ADR-0036: Distribution and upgrades

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The team needs a server deployment. Users need the CLI on their machines.

## Decision

- **Server:** OCI container image (distroless, non-root, signed) and a **Helm chart**. Sandbox workers are a separate image for KVM nodes.
- **CLI:** Homebrew tap (macOS) and a static Linux binary for v1.0; `.deb`/`.rpm` packages only if someone asks. All are signed with cosign, and checksums are published.
- **Platforms:** server and workers on Linux x86_64/aarch64. The CLI on Linux and macOS. Windows hosts are deferred together with Windows targets ([ADR-0028](0028-target-platform-coverage.md)).
- **Upgrades:** `luigi db migrate` runs as a Helm pre-upgrade job, the server refuses to start on schema mismatch, and the upgrade path is tested from each supported previous version. There is no auto-update; the team controls versions.

## Alternatives considered

Single binary only (doesn't fit team server operations); SaaS (not wanted: the tool holds sensitive evidence).

## Consequences

Container and Helm maintenance.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Trimmed v1.0 packaging to container images, Helm, Homebrew and a static Linux binary.
- 2026-12-11: Created.
