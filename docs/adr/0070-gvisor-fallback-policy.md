# ADR-0070: gVisor is a rootless, automatic and labelled fallback

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decider:** Project owner

## Context

[ADR-0005](0005-sandbox-technology.md) names gVisor as the fallback where KVM is not available. Phase 2c-3
([ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md)) builds it. Three questions are open: how much privilege
`runsc` gets, whether Luigi falls back to it by itself, and whether runs on it count for the MVP gate.

## Decision

**(a) Rootless only.**

- `runsc` runs rootless with no network and the `systrap` platform.
- The agent is the container process: an unprivileged user, no capabilities, `noNewPrivileges`, a read-only root,
  tmpfs scratch and no host mounts. It talks over the child's standard input and output.
- Unprivileged user namespaces are allowed by an AppArmor profile shipped in `sandbox-images/host/`, not by a global
  sysctl.
- There is never a sudo rule for `runsc`: a Luigi-written configuration passed to a root `runsc` would be
  root-equivalent.

**(b) Automatic and labelled.**

- With `LUIGI_SANDBOX_BACKEND=auto` (the default), Luigi uses Firecracker when KVM works and gVisor otherwise.
- The backend is recorded in the run's target profile and shown in every output (CLI, MCP, API and UI).
- A backend the person names explicitly is never replaced.

**(c) Only Firecracker runs count for the MVP gate.** gVisor runs are real results, but the MVP gate's category runs
and canaries must pass on Firecracker.

## Alternatives considered

- **Opt-in only.** Safer against surprise, but a host without KVM would then fall back to loopback with no isolation.
  An automatic fallback to a real sandbox, labelled, is better.
- **Root `runsc` through sudo.** Rejected as root-equivalent.
- **Defer gVisor.** It leaves hosts without KVM with no sandbox.

## Consequences

- CI gains a `sandbox (gvisor)` job on x86_64 and arm64, with no KVM needed.
- Without delegated cgroups, the limits come from the gVisor Sentry and are weaker than Firecracker's. The doctor
  reports this.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-24: [ADR-0079](0079-gvisor-backend-runsc-pinning-bundle-and-limits.md) records how `runsc` is pinned and
  installed, the OCI bundle, the limits mapping, the image reuse and the canaries that apply.
- 2026-12-17: Created.
