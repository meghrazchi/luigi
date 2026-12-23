# ADR-0076: Guest frames are read on confined threads under a thread-scoped seccomp filter

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decider:** Project owner (approved 2026-12-22)

## Context

Roadmap item 2c-4 asks for a thread-scoped `seccompiler` filter on the supervisor's guest-I/O threads and a canary
that Firecracker's own seccomp is on. [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md) (h) already
decided the library (`seccompiler`, Apache-2.0 or BSD-3-Clause; `libseccomp` is LGPL), that the filter covers the
threads that read guest frames and not the whole process (`no_new_privs` on the process would break the
sudo-started jailer, [ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md)), and that a canary checks
Firecracker's filter. This ADR records the details.

Before this change, guest frames were read on whatever thread called the `ExecutionTargetPort`: the hello in
`BrokeredSession::open`, every action in `run_action` and the goodbye in `end`. That thread also runs the model
broker, which for a local-model run talks to the model guest, and the rest of the attempt. Guest bytes are untrusted
([ADR-0029](0029-untrusted-content-and-prompt-injection.md)), and decoding them (`read_frame` and the JSON of `GuestMessage`) is
the widest attack surface the supervisor has. The console log is guest output too, but it is copied as opaque,
capped bytes and never decoded.

## Decision

**(a) Which threads.** Every step that reads guest frames runs on its own short-lived thread named
`luigi-guest-io` (`luigi_sandbox::guest_session::guest_io_thread`):

- the hello (`BrokeredSession::open`), each action (`BrokeredSession::run_action`) and the goodbye
  (`BrokeredSession::end`), for the fixture guests and for every session of the model guest;
- the thread is a scoped thread that ends with its step, so no filtered thread is ever reused for other work.

The model broker stays on the calling thread. The guest-I/O thread hands each model call over a channel and waits
for the answer, so the broker can reach the model guest without widening the filter (that nested session gets its
own guest-I/O thread). The action watchdog, `limit_io` and the interrupt handle are set up on the calling thread
before the guest-I/O thread starts. Connecting to the guest (the hybrid-vsock `CONNECT` line, which Firecracker
answers, not the guest) stays on the calling thread.

**(b) The allowlist.** The filter is an allowlist built with `seccompiler` from `libc::SYS_*` numbers, for x86_64
and aarch64 (`seccomp_filter::ALLOWED_SYSCALLS`):

| Purpose | System calls |
| --- | --- |
| Frames on the connection (a Unix socket, pipes for gVisor in 2c-3); panic text on standard error | `read`, `readv`, `recvfrom`, `recvmsg`, `write`, `writev`, `sendto`, `sendmsg` |
| A connection whose hello failed | `close` |
| The allocator | `brk`, `munmap`, `mremap`, `madvise`; `mmap` and `mprotect` only without `PROT_EXEC` |
| Channels, locks and clocks | `futex`, `sched_yield`, `clock_gettime`, `nanosleep`, `clock_nanosleep` |
| Random hash-map keys | `getrandom` |
| The end of the thread, and an abort | `rt_sigprocmask`, `sigaltstack`, `rt_sigreturn`, `restart_syscall`, `exit`, `exit_group` |

So a guest-I/O thread cannot open files, start processes or threads, make or connect sockets, send signals, trace,
change privileges, install another filter or make memory executable. A unit test keeps a list of calls that must
never be allowed (`open`, `openat`, `execve`, `clone`, `clone3`, `socket`, `connect`, `kill`, `tgkill`, `ptrace`,
`prctl`, `seccomp`, `ioctl`, `mount`, `bpf`, `rt_sigaction` and others), and Linux tests prove that a confined
thread is refused a file, a process, a thread and sockets but still moves frames, allocates and uses channels.

**(c) What a refused call does.** Every call outside the allowlist fails with `EPERM`
(`SeccompAction::Errno`). The Rust code sees an I/O error, the step fails with fixed text and the guest is stopped,
as for any broken session. A refused call does not kill the thread or the process: killing a thread leaves Rust
locks and join handles broken, and killing the process would end every parallel attempt (ADR-0047) because of one
guest.

**(d) How it is installed.** `seccompiler::apply_filter` sets `no_new_privs` and the filter on the calling thread
only, without `SECCOMP_FILTER_FLAG_TSYNC`. The rest of the process, and the jailer that the supervisor starts
through sudo, are not affected. Luigi code stays free of `unsafe`; the `unsafe` system calls live inside
`seccompiler`.

**(e) Failure: fail closed.** When the filter cannot be built or installed, the step fails before it reads a byte
from the guest, with a hint: the error names `CONFIG_SECCOMP_FILTER`, x86_64 or aarch64, and a container or service
policy that must allow `seccomp` and `prctl`. There is no switch to run without the filter on Linux.
`seccomp_filter::verify_confinement` proves on a host that a confined thread is refused an `open`.

**(f) Other systems.** On macOS the guest-I/O thread runs the same way without a filter: macOS has no seccomp, and
no guest runs there today (only the in-memory targets and the tests). The Lima path (2c-3) runs guests inside a
Linux VM, where the filter applies.

**(g) Canaries.** The KVM suite (`sandbox-kvm-suite canaries`) gains two canaries:

- `firecracker-seccomp-on`: the running VMM's command line has no `--no-seccomp` or `--seccomp-filter`, and every
  thread in `/proc/<pid>/task/*/status` shows `Seccomp: 2`. A unit test also checks that the jailer command and the
  sudoers rule never carry `--no-seccomp`, `--seccomp-filter` or `--seccomp-level`.
- `supervisor-io-confined`: while a guest holds an action, every `luigi-guest-io` thread of the suite's process
  shows `Seccomp: 2`.

**(h) Dependencies.** `seccompiler` 0.5 and `libc` 0.2 (already in the lock file through other crates) are direct
dependencies of `luigi-sandbox` on Linux only. `deny.toml` already allows both licences.

## Alternatives considered

- **A filter on the whole process (`TSYNC`).** Rejected in ADR-0068 (h): `no_new_privs` would stop sudo from
  starting the jailer, and the process also needs files, sockets and processes.
- **One long-lived filtered thread per session.** Fewer thread starts, but it needs a request loop and a shutdown
  protocol per session. A thread per step costs tens of microseconds against actions that take milliseconds to
  minutes.
- **The broker on the filtered thread.** The local-model broker connects to the model guest and other brokers may
  use the network, so the filter would have to allow sockets, which defeats it.
- **`KillProcess` or `KillThread` on a refused call.** See (c).
- **A JSON policy file (`seccompiler` `json` feature).** Names instead of numbers, but it adds serde to the filter
  path and is checked only at run time; the `libc` constants are checked when the code compiles.
- **Also confining the console copy.** The console is copied, not decoded; confining it would need `open`.

## Consequences

- A memory-safety or logic bug in frame decoding can no longer reach files, processes, sockets or new executable
  memory from the supervisor.
- Each step starts one thread and compiles a small filter. The thread is visible as `luigi-guest-io`.
- A host or container that forbids `seccomp` or `prctl` cannot run guests until it allows them. The error says so.
- A new system call needed by the frame path (a new libc or Rust release) shows up as failed steps with fixed text
  in the Linux tests and the `sandbox (kvm)` job, and must be added here and in `ALLOWED_SYSCALLS`.
- The gVisor adapter (2c-3) reuses the shared session code and so gets the same confinement.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-22: Accepted: the project owner approved the engineering proposal.
- 2026-12-22: Created.
