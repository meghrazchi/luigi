# ADR-0053: Host support messages and `luigi doctor` results

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-12
- **Decider:** Owner ("if the OS does not support it, it should get a proper message: short and clear, on support,
  requirements and anything else that might happen"); details by engineering

## Context

The first version of `luigi doctor` (Phase 2a) checked KVM, root and egress. Its explanations were long and used
internal terms such as "Phase 2b", and it exited `1` on macOS even though macOS runs the demo targets. People need to
see quickly whether their host is supported, what Luigi needs, and what to do next, for every common case: unsupported
system or CPU, missing or blocked KVM, containers, root, low disk and few cores.

## Decision

- Every check result has a short `summary`. Only checks that did not pass add a `requirement` ("Needs") and a `fix`
  ("Fix"). No roadmap or phase names appear in user messages; unreleased features are "not in this version yet".
- Checks, in order: `platform` (OS and CPU architecture), `kvm`, `non-root`, `disk-space`, `cpu-cores`,
  `egress-deny`.
- **Status meaning:** `pass` = fine; `warn` = limited or not checked, but nothing blocks this host; `fail` = something
  this host should run is blocked.
- **Platform support:** Linux on x86_64 or aarch64 is full support. macOS is demo targets only (`warn`). Windows
  (ADR-0028), other systems and other Linux architectures `fail`, with WSL2 or a Linux host as the fix.
- **KVM:** a missing device is `warn` outside Linux and `fail` on Linux. Containers, permission denied (the `kvm`
  group) and other open errors each get their own message and fix.
- **Resources:** free space where Luigi runs: below 2 GiB `fail`, below 10 GiB `warn`. Fewer than 2 cores `warn`.
- **Capabilities:** the report ends with what the host can run (demo targets, sandbox runs), each with a state (ready,
  host ready but not in this version, needs a fix, not supported here) and a short reason. Any future command that
  needs a capability uses the same states and reasons when it refuses to run.
- **Exit codes:** `0` when no check fails, `1` when any check fails, `2` for usage or output errors. So macOS exits `0`.
- The user guide [system requirements](../guides/system-requirements.md) lists the support matrix, the requirements
  and the common problems with their fixes, using the same wording as the messages.

## Alternatives considered

- **Keep missing KVM as `fail` everywhere.** It is technically true, but it tells macOS users their host is broken
  when it runs everything that host can run.
- **Long explanations per check.** Hard to scan; the guide carries the detail instead.
- **A separate "unsupported" status.** A fourth status adds little; `warn` plus the capability list says the same thing.

## Consequences

- Scripts can rely on the JSON fields `host`, `checks[].requirement`, `checks[].fix` and `capabilities`.
- New checks must follow the same message rules and get a row in the guide's problem table.
- The doctor output is part of the docs sync on each release (ADR-0024).

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-12: Amended by ADR-0054 (m): it adds the firecracker, jailer, guest-image and sudo checks between cpu-cores and egress-deny.
- 2026-12-12: Created and implemented.
