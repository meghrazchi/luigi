# ADR-0054: Firecracker sandbox, guest image and KVM CI

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-12
- **Decider:** Engineering proposal, accepted by the owner (2026-12-12)

## Context

ADR-0052 made Phase 2b the Firecracker sandbox: the adapter, vsock, the musl guest agent, guest images,
network isolation, escape canaries, the boot benchmark and a Linux KVM CI job. gVisor, Lima, the llama.cpp
image and fixture apps inside guests moved to Phase 2c. Related decisions: ADR-0003 (sandbox isolation),
ADR-0004 (live-mode guardrails), ADR-0005 and ADR-0006 (sandbox and network design), ADR-0016 (coverage),
ADR-0019 (guest agent), ADR-0020 (boot budget), ADR-0026, ADR-0029 (untrusted content), ADR-0045
(canary objectives), ADR-0047 (parallel runs), ADR-0051 (module folders) and ADR-0053 (host messages).

This ADR fixes the choices that the Phase 2b tasks depend on. The development host (macOS) has no KVM, so
everything that cannot run there must still be testable with fakes and must run for real in CI.

## Decision

### (a) Adapter

- `luigi_sandbox::firecracker::adapter::FirecrackerTarget` implements `ExecutionTargetPort`.
- It is compiled on Linux only (`cfg(target_os = "linux")`).
- It is synchronous: one Unix-socket HTTP/1.1 request per Firecracker API call, parsed with `httparse`. No
  tokio runtime runs inside the synchronous port.
- It passes the shared contract suite with fakes in unit tests and with real Firecracker in the KVM job.
- `destroy` is idempotent from any stage. A `Drop` implementation reaps leftover instances.

### (b) Privilege model

- No Luigi process runs as root.
- The jailer needs root for chroot, mknod and cgroups. The adapter starts it as
  `sudo -n -- <jailer> ...` through a dedicated sudoers file,
  `sandbox-images/host/luigi-jailer.sudoers.template`.
- The sudoers file uses sudo 1.9.10+ regex argument matching to pin `--exec-file`, `--uid`, `--gid` (the
  Luigi user's own ids, never 0), `--chroot-base-dir`, the cgroup version and parent, and an `--id` of
  `[0-9A-Z]{26}`.
- It allows two cleanup commands with pinned paths: `rm -rf` of `<root>/jail/firecracker/<id>` and `rmdir` of
  `/sys/fs/cgroup/<parent>/<id>`.
- Firecracker therefore runs as the Luigi user inside the jail, and the API and vsock sockets are reachable
  without root.
- CI creates a dedicated non-root user that has only this rule, and proves that the rule refuses a different
  `--exec-file`.
- The jail base `<root>/jail` is owned by `root:root` with mode 0755. The jailer writes into it as root before
  it chroots (it copies the exec file and changes owners), so a Luigi-writable base would let a compromised
  Luigi user plant a symlink that root follows. Luigi therefore never creates anything under `jail`: the jailer
  builds `jail/firecracker/<id>/root` and hands it to the Luigi uid, and only then does the adapter place the
  kernel, root file system and snapshot (hard link, or copy) as the unprivileged user, between the API socket
  becoming ready and the first boot request. `snapshots`, `work` and `images` stay owned by the Luigi user.
  CI creates the base as root and fails if the Luigi user can write to it. Considered and rejected for now:
  a second sudo rule that installs the files into the jail with pinned paths (more privileged surface for no
  gain, since the files can be placed after the jailer has dropped privileges), and a root-owned staging
  folder (needs the same extra rule). To verify in the first `sandbox-kvm` run: that the jailer creates the
  `run` folder for the API socket itself, and that it rejects or ignores a pre-existing link in the jail tree.

### (c) Transport

- Host side: Firecracker hybrid vsock. The host connects to the chroot's `v.sock` Unix socket, sends
  `CONNECT <port>\n` and expects `OK <host_port>\n`.
- Guest side: AF_VSOCK through the `vsock` crate, only in the out-of-workspace binary crate.
- Both sides use `luigi_guest_agent::transport::stream_transport::StreamTransport` over the existing
  `FrameTransport` trait.
- `AGENT_VSOCK_PORT` is 10052 (at least 1024, so the unprivileged agent can bind it). `GUEST_CID` is 3.

### (d) Guest

- No network device. The adapter has no type for `network-interfaces` at all.
- Read-only ext4 root file system that contains only the static musl agent at `/sbin/luigi-guest-agent`,
  empty mount points and minimal `/etc/passwd` and `/etc/group`. No Alpine and no shell in the image.
- tmpfs for `/tmp` and `/run`.
- Kernel arguments: `console=ttyS0 reboot=k panic=1 pci=off ro root=/dev/vda rootfstype=ext4 quiet
  init=/sbin/luigi-guest-agent -- init`.
- The agent runs as PID 1 (`init`). It mounts proc, sys, dev and the tmpfs mounts, spawns
  `serve --port 10052` as uid and gid 65534, and reboots when that child exits, which makes Firecracker exit.
- `serve` accepts one host session at a time and keeps accepting after a session ends or after a vsock reset
  (snapshot restore).

### (e) New action

- `probe_sandbox_isolation` is allowlisted with `SandboxOnly` impact and parameters `check` and `duration_ms`.
- Checks: `egress_tcp`, `network_interfaces`, `host_filesystem`, `vsock_peers`, `resource_limits` and `hold`.
  All are read-only.
- The report is JSON evidence of kind `Event`. Guest text is capped and treated as untrusted (ADR-0029).
- Live mode refuses the action (it is `SandboxOnly`).

### (f) Escape canaries (`sandbox-tests`, KVM job)

- `egress-tcp-blocked`: a TCP connect to 192.0.2.1:9 (TEST-NET) must fail.
- `only-loopback-interface`, `no-host-filesystem` (allowed file system types only; no 9p, virtiofs, nfs, cifs
  or fuse; one block device `vda`, plus only unattached loop devices of size 0), `root-read-only`.
- `vsock-only-agent-port`: guest-to-host connects to a sample of ports must fail.
- `no-network-interface-configured`: `GET /vm/config` shows none.
- `vcpu-limit`, `memory-limit`, `cgroup-limits-applied`, `firecracker-not-root`.
- `action-timeout-kills-vm`, `destroy-reaps-within-2s`, `unknown-action-rejected`.
- A CI step proves that the sudoers rule refuses a different `--exec-file`.
- Canaries are read-only isolation probes. No harmful payloads (ADR-0045).

### (g) Snapshot boot benchmark

- One golden VM is booted cold, the agent is ready, the session is closed, the VM is paused and a full
  snapshot is taken.
- Then 3 warm-up restores and N=50 measured restores.
- A sample is the wall time from `create` through `boot` (jailer launch, snapshot load with resume) to
  `start` (the agent's `HelloAck` over vsock).
- Nearest-rank p50 and p95 are reported with sample size and maximum (ADR-0013).
- The job fails when p95 is 300 ms or more (ADR-0020). Changing the budget needs an ADR change.

### (h) Snapshots

- Snapshot id is `ContentHash::of_bytes(vmstate bytes)`. The memory file's SHA-256 and size are recorded at
  registration.
- A restore checks the vmstate hash and the memory size, then hard-links the files into the jail. If linking
  fails it copies and reports the copy in evidence.
- The snapshot directory and the jail must be on the same file system under the sandbox root.

### (i) Configuration

Read from the environment by `luigi_sandbox::host::sandbox_config::SandboxConfig`:

| Variable | Default |
| --- | --- |
| `LUIGI_SANDBOX_ROOT` | `/srv/luigi` (subdirectories `jail/`, `snapshots/`, `work/`, `images/`) |
| `LUIGI_FIRECRACKER_BIN` | `/usr/local/bin/firecracker` |
| `LUIGI_JAILER_BIN` | `/usr/local/bin/jailer` |
| `LUIGI_SUDO_BIN` | `/usr/bin/sudo` |
| `LUIGI_GUEST_IMAGE_DIR` | `<root>/images/luigi-guest-agent` |
| `LUIGI_JAILER_CGROUP_PARENT` | `luigi` |

Built-in profiles:

- `default`: 1 vCPU, 128 MiB memory, 64 MiB VMM overhead added to `memory.max`, `memory.swap.max` 0,
  `cpu.max` 100000 100000, `pids.max` 64. Timeouts: cold boot 10 s, restore 2 s, agent connect 5 s, action
  30 s, attempt 120 s, destroy 2 s.
- `canary`: the same, with an action timeout of 5 s.

The action timeout caps the whole action, not each read. A watchdog thread closes the guest connection when
the budget runs out, so a guest that sends one byte at a time cannot hold the host past the limit; the VM
is then destroyed as for any other timeout.

### (j) Images

- `sandbox-images/pins.toml` is the single source of truth for Firecracker, jailer and kernel URLs and
  SHA-256. The Python build script reads it (standard library only, run with `python3 -I`). `luigi-sandbox`
  bundles it with `include_str!`.
- Every download is verified before use. Never curl-pipe-shell.
- The build is reproducible: fixed `source_date_epoch`, file times, file system UUID and hash seed,
  `mkfs.ext4 -d` run without root, `E2FSPROGS_FAKE_TIME`. CI builds twice and compares.
- The build writes `guest-image.json` with the SHA-256 of the kernel, root file system and agent, the
  protocol version, the Firecracker version and `pins_sha256`.
- Doctor and the adapter refuse an image whose hashes or pins do not match.

### (k) Out-of-workspace crates

- `sandbox-images/guest-agent` (the binary and its OS glue: mount, reboot, AF_VSOCK) and `sandbox-tests`
  (canaries, KVM contract run, benchmark) are excluded from the workspace like `fuzz/`.
- KVM-only and guest-only code is therefore not in the 100% coverage gate, and no coverage exclusion is
  needed. All logic they call lives in workspace crates with fakes.
- They get clippy, cargo-deny and real runs in the `sandbox-kvm` job.

### (l) CI

- A new job `sandbox-kvm` on `ubuntu-latest`. It enables `/dev/kvm` with a udev rule, installs the pinned
  Firecracker and jailer, creates the dedicated non-root user with only the jailer sudoers rule, builds and
  checks the image, and runs the canaries, the KVM contract run and the benchmark.
- It is required for merges. The owner must add it to branch protection.
- Cost: about 15 to 25 runner minutes per run.
- The job fails loudly when `/dev/kvm` is missing and never skips.

### (m) `luigi doctor`

- New checks `firecracker`, `jailer`, `guest-image` and `sudo`, placed between `cpu-cores` and `egress-deny`.
  `sudo` fails on sudo-rs or on classic sudo older than 1.9.10, because neither can load the jailer rule.
- A missing tool or image is `warn`. A version, hash or pins mismatch is `fail`. On non-Linux hosts they are
  `warn` with "not checked" (ADR-0053).
- A new `--boot-canary` flag (role: none, local only) boots one canary VM to run the real egress check.
  Without the flag, `egress-deny` stays a warning.

### (n) Deferred to Phase 2c

gVisor fallback, the Lima path on macOS, the llama.cpp model image, fixture apps and the mock LLM inside
guests, multi-guest bridge networking (ADR-0006) and a supervisor seccomp filter.

### Dependencies

`sha2` (streaming SHA-256 of images and snapshot memory files; the same hash the pins use) and `httparse`
(already in the lockfile through hyper) join `luigi-sandbox`. The guest binary crate adds `vsock` (Apache-2.0;
a safe AF_VSOCK listener and stream) and `rustix` with `mount` and `system`. Luigi crates keep
`forbid(unsafe_code)`.

- The workspace `blake3` dependency uses `features = ["pure"]` so the static musl guest builds without a C
  cross-compiler. Trade-off: the portable Rust implementation skips the SIMD assembly, which is slower on
  large inputs; the hashed inputs here are small.
- `deny.toml` allows the NCSA licence, which `libfuzzer-sys` requires. Trade-off: it is a permissive
  BSD-style licence, and `libfuzzer-sys` is used only in `fuzz/` and never shipped.

## Alternatives considered

Privilege model (b):

- Run the supervisor as root: one bug in Luigi becomes root on the host.
- setuid or setcap jailer: effectively root for anyone who can run it.
- A systemd template unit `luigi-jailer@.service` with a polkit rule: viable and a good later production
  option; sudoers is simpler to test in CI today.
- Rootless Firecracker without the jailer, in user namespaces: loses the jailer's chroot, cgroups and pid
  namespace.
- A dedicated privileged helper binary: more privileged code to audit than one sudoers file.

Other:

- Tokio and hyper inside the adapter: adds a runtime to a synchronous port for a few local requests.
- Alpine or busybox in the guest: a shell and tools the guest does not need.
- Putting the guest binary and the KVM suite in the workspace: needs coverage exclusions, which the project
  does not allow.
- A TAP device with firewall rules: a network path that has to be proven closed; no device is simpler and
  stronger.
- Keeping the 300 ms budget measurable only on bare metal: would leave the budget unchecked in CI.

## Consequences

- The sandbox boundary is easy to check: no NIC, read-only root, one vsock port, no root process.
- KVM and guest-only behaviour is verified only in the `sandbox-kvm` job, so real behaviour is confirmed on the
  first green CI run. The roadmap marks those items as "implemented, verified in CI on first green run".
- Risks:
  - GitHub KVM availability: standard Linux runners in public repositories expose KVM, but private
    repositories may need a larger or self-hosted runner. The job fails instead of skipping.
  - Nested virtualization on CI runners may be slower than bare metal and miss the 300 ms p95 budget.
  - sudo regex argument matching needs classic sudo 1.9.10 or newer. sudo-rs (the default `sudo` on Ubuntu 25.10
    and newer) has no regex matching and rejects the file, so the KVM job runs on `ubuntu-24.04` and fails on
    sudo-rs or an older sudo. The `luigi doctor` `sudo` check reports both cases.
  - If cleanup fails, empty cgroup directories can be left behind. Reaping on `Drop` and at start-up limits
    this.
- Follow-up: the owner adds `sandbox-kvm` to branch protection; the Phase 2b gate task removes the temporary
  cargo-machete ignores.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-18: [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md) (c): for the `ai-fixture` and `model-server`
  roles, init brings up the loopback interface `lo` before it starts `serve`, so services can listen on the guest's
  own `127.0.0.1`. No network device, address or route is added, and the probe image keeps `lo` down.
- 2026-12-17: [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md) adds guest protocol v2 (brokered model
  calls) and a multi-session model guest in Phase 2c-2; fixture guests keep no network interface and one session.
- 2026-12-12: The pinned kernel creates empty `loop0`… devices at boot. `no-host-filesystem` now accepts them
  only while unattached (size 0); an attached or unreadable loop device still fails.
- 2026-12-12: The pinned kernel mounts devtmpfs on `/dev` before init runs, so init's own mount is busy.
  Init now remounts that `/dev` with `nosuid,noexec` instead, and prints why it powers off on the console.
- 2026-12-12: Added the `sudo` doctor check (sudo-rs or classic sudo older than 1.9.10 fails), so hosts learn
  about the sudo-rs limit before `visudo` rejects the rule.
- 2026-12-12: First KVM run: `ubuntu-latest` is Ubuntu 26.04 with sudo-rs, which cannot load the regex
  rule. The KVM job is pinned to `ubuntu-24.04`; the template uses `[.]` instead of `\.`; tested with sudo 1.9.13.
- 2026-12-12: Accepted by the owner, including the sudoers jailer launcher, the blake3 `pure` feature and the
  NCSA license. The required-check, runner and boot-target policies stay open until the first sandbox-kvm run.
- 2026-12-12: The action timeout became a whole-action cap enforced by a watchdog (QA found the per-read socket
  timeout let a slow guest exceed it).
- 2026-12-12: Implementation written on feature/2b-firecracker-sandbox; waiting for owner acceptance and the first green sandbox-kvm run.
- 2026-12-12: Created.
