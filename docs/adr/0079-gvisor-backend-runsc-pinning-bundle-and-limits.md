# ADR-0079: gVisor backend: runsc pinning, OCI bundle, limits and image reuse

[← ADR index](README.md)

- **Status:** Proposed
- **Date:** 2026-12-24
- **Decider:** Engineering proposal: needs owner approval

## Context

[ADR-0070](0070-gvisor-fallback-policy.md) decided that gVisor is a rootless, automatic and labelled
fallback for hosts without KVM. Phase 2c-3 in the [roadmap](../engineering/roadmap.md) builds it. ADR-0070 leaves
these questions open:

- how `runsc` is installed and pinned
- what the OCI bundle Luigi writes looks like
- which Firecracker limits gVisor can enforce without delegated cgroups
- how the guest images are reused
- which escape canaries apply

The backend must also be reusable by the later macOS path. There, a Lima Linux VM runs Firecracker when the Mac has
nested virtualization, and gVisor inside the Lima VM when it does not.

## Decision

**(a) One pinned runsc release, installed by the build script into a root-owned folder.**

- `sandbox-images/gvisor-pins.toml` pins one gVisor release (`20261214.0`). For each architecture it records the URL
  of the release archive, the archive's SHA-256, and the SHA-256 of every file Luigi installs from it: `runsc` and
  the helpers in `gvisor-bin/`. `runsc` starts those helpers and refuses to run without them. The file is separate
  from `pins.toml`, because every guest image records the hash of `pins.toml`, and a gVisor upgrade must not force
  an image rebuild.
- `python3 -I sandbox-images/build-guest-image.py fetch-gvisor --arch ARCH --dest DIR` downloads over https only,
  checks the archive hash and extracts only the pinned member names (no links, no other files). It checks each
  extracted file's hash and deletes a file that does not match.
- The install folder is `/usr/local/lib/luigi-gvisor`, owned by root and not writable by the Luigi user.
  `LUIGI_RUNSC_BIN` defaults to `/usr/local/lib/luigi-gvisor/runsc`. A package manager is not used: the gVisor apt
  repository is not pinned by hash.
- The doctor check `runsc` requires two things. The first line of `runsc --version` must equal the pinned
  `version_line`, and every pinned file must match its hash. `GvisorTarget::from_environment` refuses to start
  otherwise. There is never a sudo rule for `runsc` (ADR-0070 a).
- At pin time, the archive hashes were checked against the `.sha512` files that gVisor publishes. An upgrade edits
  `gvisor-pins.toml`, and the `sandbox (gvisor)` CI job must pass.

**(b) The OCI bundle and the agent transport.**

- Each target owns `<LUIGI_SANDBOX_ROOT>/gvisor/<ULID>/` and removes it when it is dropped. Each sandbox has its own
  `work/<instance id>/` folder with `bundle/config.json`, the `runsc` state folder `state/` and `sandbox.log`. The
  sandbox log holds the standard error of `runsc` and the agent, and it is untrusted (ADR-0029).
- `runsc` runs with `--root <state> --rootless --network=none --platform=systrap --ignore-cgroups --overlay2=none
  --host-uds=none --host-fifo=none`, with a cleared environment and a fixed `PATH`.
- `config.json` sets:
  - the agent process: user and group 65534, an empty environment, `noNewPrivileges` and empty capability sets
  - the arguments `/sbin/luigi-guest-agent serve --stdio`, plus the `ai-fixture` role and fixture name for fixture
    targets, plus `--model brokered` for `.local` targets
  - a read-only root and the host name `luigi-guest`
  - mounts: `proc`, a 64 KiB tmpfs `/dev`, a read-only `sysfs`, a 16 MiB tmpfs `/tmp` and a 1 MiB tmpfs `/run`
  - no bind mounts
  - the pid, network, ipc, uts and mount namespaces. `--rootless` adds the user namespace.
- The agent talks over a Unix socket pair. One end is the standard input and output of `runsc run`. The other end
  uses the same stream transport as Firecracker's hybrid vsock. So the shared guest session code applies unchanged:
  the hello timeout, action budgets, the watchdog and the seccomp-confined guest-I/O threads (ADR-0076).
- To stop a sandbox, Luigi runs `runsc kill --all <id> KILL` and waits for `runsc run` to end. Then it runs
  `runsc delete --force <id>`, and kills `runsc run` itself if it is still alive. Then it removes the folder. Every
  sandbox starts fresh: there are no snapshots.

**(c) Limits: what gVisor enforces without delegated cgroups.** Each limit comes from the attempt's limits profile:

| Limit | How it is applied on gVisor |
|-------|-----------------------------|
| Memory | `RLIMIT_AS` = profile memory + overhead, per process. The Sentry still reports the host's memory. |
| Processes | `RLIMIT_NPROC` = the profile's `pids_max` |
| Open files | `RLIMIT_NOFILE` = 1024 |
| CPU time | `RLIMIT_CPU` = the attempt timeout in seconds; core dumps off (`RLIMIT_CORE` = 0) |
| Scratch space | tmpfs sizes as in (b) |
| Time | the shared boot, connect, action and attempt timeouts and the watchdog, as on Firecracker |
| CPU count, total memory | not enforced. `linux.resources` is written but ignored with `--ignore-cgroups`. |

The doctor check `gvisor-limits` passes when KVM works (gVisor is then not used). Otherwise it warns that the limits
are weaker than Firecracker's, as ADR-0070 requires.

**(d) Image reuse: the same guest images, no new image.**

- For the `guest-agent` and `ai-guest` recipes, the build script also writes the static agent binary as
  `luigi-guest-agent` next to `guest-image.json`. It is the same binary that is in `rootfs.ext4`, and the manifest
  already records its SHA-256 (`agent.sha256`), so the manifest format does not change. `verify` checks the copy
  when it is present.
- The gVisor backend builds one small read-only root file system per image, once per target. It holds the agent at
  `/sbin/luigi-guest-agent` (mode 0555), `/etc/passwd`, `/etc/group` and the empty mount points. It hashes the
  installed copy against the manifest, and a mismatch asks for a rebuild. Mounting `rootfs.ext4` would need root or
  a loop device, so it is not done.

**(e) Scope.**

- The model guest (`model-server`, `--model local`) stays Firecracker-only. Its weights drive would need a host
  mount, and its 4 GiB of memory cannot be enforced without cgroups. `luigi run --model local` on gVisor is refused
  like on loopback.
- The network-interfaces probe reads `/proc/net/dev` when `/sys/class/net` does not exist, as under gVisor.

**(f) Selection and doctor.**

- The doctor adds the checks `runsc`, `user-namespaces` and `gvisor-limits`, and the capability `gvisor-runs`. That
  capability needs a non-root user, `runsc`, user namespaces, the guest image and the AI guest image.
- `user-namespaces` reads `user.max_user_namespaces`, `kernel.unprivileged_userns_clone` and
  `kernel.apparmor_restrict_unprivileged_userns`. When AppArmor restricts user namespaces, it also checks that the
  `luigi-gvisor` profile is loaded. Only root can read the list of loaded profiles, and Luigi never runs as root,
  so a normal user checks that `/etc/apparmor.d/luigi-gvisor` defines the profile instead. If the profile is
  installed but not loaded, runsc cannot create its user namespace and refuses to start, so this fallback fails
  closed. The profile is `sandbox-images/host/luigi-gvisor.apparmor`: it grants `userns` to the install folder
  only, and the fix never turns the host-wide restriction off.
- `luigi run` with `LUIGI_SANDBOX_BACKEND=auto` takes Firecracker when `sandbox-runs` is ready, then gVisor when
  `gvisor-runs` is ready, then loopback. A named backend is never replaced (ADR-0070 b).

**(g) The macOS path reuses the backend unchanged.** The gVisor backend has no macOS code. The later Lima task runs
Luigi's Linux side inside the Lima VM, where this backend works as on any Linux host. If `runsc` ever has to be
started from outside the VM, `ContainerLauncher` is the seam to change: it is the only code that starts processes.

**(h) Canaries on gVisor.** `sandbox-gvisor-suite canaries` runs these canaries, each in its own sandbox:

- `egress-tcp-blocked`, `only-loopback-interface`, `vsock-only-agent-port`
- `no-host-filesystem`: the bundle has only `proc`, `tmpfs` and `sysfs` mounts, and the guest sees no other host
  share and no block device. Under gVisor the root shows as `9p` and `/dev` as `dev`.
- `root-read-only`
- `runsc-network-none`: the flags of `runsc run`
- `runsc-not-root`: every runsc process
- `gvisor-sentry-seccomp-on`
- `process-limits-configured`: the rlimits of the running bundle
- `action-timeout-kills-sandbox`, `destroy-reaps-within-2s`, `unknown-action-rejected`, `supervisor-io-confined`

These Firecracker canaries do not apply and are printed as `SKIP` lines with the reason:

- `vcpu-limit` and `memory-limit`: the Sentry reports host values
- `cgroup-limits-applied`: there are no cgroups
- `no-network-interface-configured`: there is no VM configuration. `runsc-network-none` replaces it.
- `firecracker-not-root` and `firecracker-seccomp-on`: there is no Firecracker process. `runsc-not-root` and
  `gvisor-sentry-seccomp-on` replace them.
- the snapshot boot benchmark and the clock-jump check: there are no snapshots

The execution-target contract and the fixture-defense contract run unchanged.

## Alternatives considered

- **Install `runsc` from the gVisor apt repository.** Easier to update, but the package is not pinned by hash, and
  it installs a containerd shim that Luigi does not use.
- **Pin `runsc` only.** Rejected: `runsc` starts the `gvisor-bin/` helpers, so an unpinned helper would run
  unchecked.
- **Mount `rootfs.ext4` read-only as the root.** It needs root or a loop device, and runsc rootless cannot mount it.
- **A separate gVisor image recipe.** It doubles the images to build and verify. The agent binary is the only part
  gVisor needs.
- **The agent over a Unix socket bind-mounted into the sandbox.** It needs a host mount and `--host-uds`. Standard
  input and output need neither.
- **Run the model guest on gVisor.** Rejected for now: it needs a host mount for the weights, and its memory cannot
  be capped without cgroups.

## Consequences

- Hosts without KVM get a real sandbox instead of loopback, labelled `gvisor` in every output.
- The limits on gVisor are weaker (c), and the doctor says so. MVP gate runs still need Firecracker (ADR-0070 c).
- Images built before this change have no agent copy. They still boot on Firecracker, but gVisor asks for a rebuild.
- CI gains the `sandbox (gvisor)` job on x86_64 and arm64 runners, with no KVM needed.
- The later Lima task can reuse the backend unchanged (g).

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-24: Created.
