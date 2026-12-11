# ADR-0005: Sandbox technology: Firecracker microVM, gVisor fallback

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

[ADR-0004](0004-execution-modes.md) requires strong isolation. The owner develops on macOS; CI and production are Linux.

## Decision

- Primary: **Firecracker** microVMs started through `jailer` (separate kernel, minimal device model, snapshot restore in ~100–300 ms).
- Fallback where KVM is unavailable: **gVisor** (`runsc`) OCI sandbox with `--network=none`.
- macOS: the supervisor runs inside a Linux VM managed by **Lima** (Virtualization.framework), with nested virtualization when available and gVisor otherwise.
- Both adapters implement `SandboxPort` and must pass the same contract and canary suites. An in-memory fake implements it for unit tests.

- Guests are Linux only for now. Windows guests need a QEMU/KVM sandbox type and Windows licenses, so they are deferred ([ADR-0028](0028-target-platform-coverage.md)). The port and guest-agent protocol carry `os_family` so the path stays open.
- In team mode, sandboxes run on dedicated KVM worker hosts ([ADR-0027](0027-team-deployment-and-access-control.md)).

## Alternatives considered

Docker/runc only (shared kernel); QEMU full VMs (slow boot, large attack surface); Kata Containers (more moving parts); WASM/wasmtime (cannot run real OS services like sshd, PAM, auditd).

## Consequences

Linux+KVM needed for the strongest mode; CI needs KVM-enabled runners. Two adapters to maintain.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Recorded Windows as deferred, added `os_family`, and added team worker hosts.
- 2026-12-11: Created.
