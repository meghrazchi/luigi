# ADR-0080: On macOS, sandboxes run in a Lima VM, with Firecracker inside

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Decider:** Project owner ("Lima VM, Firecracker inside"); details by engineering

## Context

[ADR-0005](0005-sandbox-technology.md) says that on macOS the supervisor runs inside a Linux VM managed by Lima, with
nested virtualization when available and gVisor otherwise. The roadmap item "Lima path on macOS" (Phase 2c-3,
[ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md)) asked for the decision to be recorded when the work starts.
macOS has no KVM, so today `luigi doctor` reports macOS as "demo targets only" ([ADR-0053](0053-host-support-messages.md))
and runs there take the loopback backend, labelled "no VM isolation".

Apple added nested virtualization to Virtualization.framework in macOS 15, on Apple M3 and later chips. Lima exposes it
as `nestedVirtualization: true` with `vmType: vz` (Lima 1.1 and later). Inside such a VM, `/dev/kvm` exists, so the
existing Firecracker backend ([ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md)) can run unchanged.

## Decision

**(a) One Lima VM, Firecracker inside.** On macOS, Luigi's sandboxes run inside one Lima Linux VM, the instance
`luigi-sandbox`. When the Mac supports nested virtualization (Apple M3 or later, macOS 15 or later), the VM is created
with `vmType: vz` and `nestedVirtualization: true`, and the Firecracker backend runs inside it. Macs without nested
virtualization (Apple M1 and M2, and Intel Macs) use the gVisor backend ([ADR-0070](0070-gvisor-fallback-policy.md))
inside the same VM. The backend is labelled in every output as today; Lima adds the words "inside the Lima VM".

**(b) Lima comes from Homebrew, and Luigi never installs it.** Lima is installed with `brew install lima`. Luigi looks
for `limactl` (`LUIGI_LIMACTL_BIN`, else the `PATH`), reads `limactl --version`, and needs Lima 2.3.0 or later (the
first release with `networkOpts.hostLoopback`). When it is missing or too old, Luigi says so and prints the command to
run. It never runs `brew`, never downloads Lima, and never changes the user's own Lima instances.

**(c) Detection.** Luigi reads the macOS version (`/usr/bin/sw_vers -productVersion`) and the chip
(`/usr/sbin/sysctl -n machdep.cpu.brand_string`). Nested virtualization is "available" only for an Apple chip of the
M3 generation or later on macOS 15 or later. Anything Luigi cannot read or parse counts as "not available", with the
reason shown, so an unknown Mac takes the gVisor path instead of failing inside the VM.

**(d) The instance template.** The template is checked in at `sandbox-images/lima/luigi-sandbox.yaml` and bundled into
the binary. Its rules, each checked by a unit test:

- **Pinned image:** Ubuntu 26.04 LTS cloud images for `aarch64` and `x86_64` from a dated release folder, each with its
  `sha256` digest. Lima refuses an image whose digest does not match.
- **No host mounts:** `mounts: []`. Artifacts go into the VM with `limactl copy`, and Luigi verifies them inside the
  VM with the existing image catalog before use ([ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md)).
- **No port forwards:** two `ignore` rules cover every TCP and UDP port on every guest address. Only Lima's own SSH
  (over vsock with `vz`) stays, which `limactl shell` needs.
- **Isolated networking:** no `networks` (no vmnet), `networkOpts.hostLoopback: false` (the guest cannot reach the
  Mac's loopback services), no proxy variables (`propagateProxyEnv: false`), no SSH agent or X11 forwarding, no
  containerd, no Rosetta. A system provision script installs an nftables policy that drops every new outbound
  connection from the VM except on loopback; a readiness probe checks that the policy is loaded, so `limactl start`
  fails when it is not. Firecracker guests inside keep their own rules (no NIC by default).
- **Sizes:** 4 CPUs, 8 GiB memory, 40 GiB disk (sparse). The image is about 0.9 GB to download.

**(e) Luigi's own Lima home.** Every `limactl` call sets `LIMA_HOME` to a directory Luigi owns (`LUIGI_LIMA_HOME`, else
`~/.luigi/lima`). The user's `default.yaml` and `override.yaml` in `~/.lima` therefore cannot add mounts or forwards to
Luigi's VM, and Luigi's instance never shows up among the user's.

**(f) Lifecycle through a port, idempotent and bounded.** Luigi runs `limactl`, `sw_vers` and `sysctl` only through
`HostCommandPort` (in `luigi-core`, with a scripted fake in `luigi-test-support`), so unit tests never need Lima. Every
call has a timeout and a bounded output, and a command that runs over its timeout is killed. The operations are
idempotent: `start` creates the instance only when it is missing and starts it only when it is not running; `stop`
and `delete` do nothing for an instance that is already stopped or missing. Time limits: `limactl list`, `--version`
and `shell` checks 30 seconds; `create` 2 minutes; `start` 15 minutes (the first start downloads the image); `stop`
3 minutes; `delete` 2 minutes. Creating needs 10 GiB free in the Lima home.

**(g) Choosing the backend inside the VM.** The choice follows [ADR-0070](0070-gvisor-fallback-policy.md) (b):

- With `LUIGI_SANDBOX_BACKEND=auto`, Firecracker when the Mac has nested virtualization and the running VM shows
  `/dev/kvm`; gVisor otherwise.
- A backend the person names is used only when it is available, never replaced.
- `loopback` is not a Lima backend: it needs no VM.

**(h) How the engine reaches the backend.** The engine reaches the guest agent through `limactl shell` (SSH over
vsock), which runs the in-VM side and carries its standard input and output. That stream carries the existing guest
agent frames ([ADR-0054](0054-firecracker-sandbox-guest-image-and-kvm-ci.md)) unchanged: for gVisor, the in-VM side is
`runsc` running `luigi-guest-agent serve --stdio`, as on Linux; for Firecracker, it is a relay that copies bytes between
the stream and the guest's vsock socket without reading them. The host reads the frames with the same session code and
the same limits as on Linux, so Lima adds no new trust in target content
([ADR-0029](0029-untrusted-content-and-prompt-injection.md)). The command is built from fixed program paths and validated
arguments, never from scenario or target data.

**(i) Interfaces.** `luigi lima status|start|stop|delete` manages the VM (`status` needs `viewer`; the others
`runner`), and `luigi doctor` on macOS adds a `lima` check. Both use the same words. They stay CLI only for now, like
`doctor`: they manage a VM on the machine where the CLI runs.

**(j) Only Firecracker runs count for the MVP gate**, as before ([ADR-0070](0070-gvisor-fallback-policy.md) c), and the
gate runs on Linux CI. Runs inside Lima are real results with the backend label.

## Alternatives considered

- **Docker Desktop's VM.** Shared with the user's containers, configured outside Luigi, and no nested virtualization.
- **A QEMU VM managed by Luigi.** More code to own, slower without HVF nesting, and no gain over Lima.
- **Running the whole `luigi` CLI inside the VM.** Simpler, but the database, the keychain and the user's files are on
  the Mac; the VM would need mounts and access to the Mac's loopback, which (d) forbids.
- **Installing Lima automatically.** Rejected by the owner: tools are installed by the person, with Homebrew.
- **gVisor only on macOS.** Weaker isolation than Firecracker on the Macs that can nest.

## Consequences

- M3 and later Macs get microVM isolation; older Macs get gVisor inside a VM, which is still a VM boundary from the Mac.
- The person installs Lima once with Homebrew; the first `luigi lima start` downloads about 0.9 GB.
- The gVisor-in-Lima path needs the gVisor adapter ([ADR-0070](0070-gvisor-fallback-policy.md)). Until it is in the
  build, choosing it fails with "the gVisor backend is not available in this build" and a hint.
- `luigi run` does not route through Lima yet. That needs the in-VM side of (h): the gVisor adapter's standard input
  and output transport, and the Firecracker relay. It is the remaining roadmap item of the Lima path.
- CI has no macOS runner with nested virtualization, so the Lima integration test is opt-in
  (`LUIGI_LIMA_INTEGRATION=1` and `limactl` present) and runs on a developer's Mac.
- A new Ubuntu image means a new pin and digest in the template, with this ADR's history updated.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-24: Created.
