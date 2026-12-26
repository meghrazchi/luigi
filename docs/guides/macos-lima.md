# Sandboxes on macOS with Lima

[← Documentation](../README.md) · Decision: [ADR-0080](../adr/0080-macos-lima-vm-with-firecracker-inside.md) ·
[System requirements](system-requirements.md)

macOS has no KVM, so Luigi runs its sandboxes inside one Linux VM managed by [Lima](https://lima-vm.io/), the
instance `luigi-sandbox`. On a Mac with nested virtualization, the Firecracker backend runs inside that VM; on other
Macs, the gVisor backend does.

> **In this version:** `luigi lima` creates, starts, stops and deletes the VM, and `luigi doctor` shows its state.
> `luigi run` does not use the VM yet: runs on macOS still take the loopback backend, labelled "no VM isolation".
> On Macs without nested virtualization, the gVisor backend is not in this build yet, and `luigi lima status` says so.

## Which backend your Mac gets

| Mac | macOS | Backend inside the VM |
| --- | --- | --- |
| Apple M3 or later | 15 or later | Firecracker (microVM isolation) |
| Apple M3 or later | 14 or older | gVisor (user-space kernel isolation) |
| Apple M1 or M2 | any | gVisor |
| Intel | any | gVisor |

`LUIGI_SANDBOX_BACKEND` works as on Linux: `auto` (the default) takes Firecracker when it can run inside the VM and
gVisor otherwise; a backend you name is used only when it is available, never replaced. `loopback` needs no VM.

## Set it up

1. **Install Lima with Homebrew.** Luigi never installs it for you:

   ```sh
   brew install lima
   ```

   Luigi needs Lima 2.3.0 or later (`limactl --version`). To upgrade: `brew upgrade lima`.

2. **Check the Mac.** `luigi lima status` changes nothing and shows Lima, the Mac, the VM and the backend:

   ```text
   Lima     limactl 2.3.1 (limactl)
   Mac      macOS 26.2 on Apple M4: nested virtualization available
   VM       luigi-sandbox not created (Lima home /Users/you/.luigi/lima)
   Backend  Firecracker inside the Lima VM, microVM isolation
   Next     Run `luigi lima start` (the first start downloads about 0.9 GB).
   ```

3. **Start the VM.** The first start creates it from Luigi's template and downloads the pinned Ubuntu image (about
   0.9 GB; Luigi needs 10 GiB free in the Lima home). Later starts take seconds.

   ```sh
   luigi lima start
   ```

4. **Check again.** `luigi doctor` now shows the `lima` check as `PASS`.

`luigi lima stop` stops the VM and `luigi lima delete` deletes it with its disk. Each command does nothing when there
is nothing to do, so running it twice is safe. Add `--format json` for scripts. The commands are in the
[CLI reference](../reference/cli.md#luigi-lima).

## How the VM is isolated

The template is checked in at [`sandbox-images/lima/luigi-sandbox.yaml`](../../sandbox-images/lima/luigi-sandbox.yaml)
and bundled into Luigi. Unit tests check each of these rules:

- **Pinned image:** Ubuntu 26.04 LTS from a dated release folder, with its SHA-256 digest. Lima refuses an image that
  does not match.
- **No host mounts:** the VM sees none of your files.
- **No port forwards:** no port of the VM is reachable from the Mac. Lima's own SSH, over vsock, stays for
  `limactl shell`.
- **No network out:** no vmnet network, no access to the Mac's loopback services, no proxy settings, no SSH agent or
  X11 forwarding. A firewall policy inside the VM drops every new outbound connection; `limactl start` fails when it
  is not loaded.
- **Luigi's own Lima home:** Luigi runs `limactl` with `LIMA_HOME` set to `~/.luigi/lima` (or `LUIGI_LIMA_HOME`), so
  your own Lima settings and instances are not touched, and `limactl list` without that variable does not show
  Luigi's VM.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `LUIGI_LIMACTL_BIN` | `limactl` from the `PATH` | The `limactl` to use |
| `LUIGI_LIMA_HOME` | `~/.luigi/lima` | Luigi's Lima home: the VM's disk lives here |

## Common problems

| Message | Cause | Fix |
| --- | --- | --- |
| `` Lima is not installed (`limactl` was not found) `` | Lima is missing, or `LUIGI_LIMACTL_BIN` points elsewhere | `brew install lima`, or correct `LUIGI_LIMACTL_BIN` |
| `Lima … is older than 2.3.0, which Luigi needs` | An old Lima | `brew upgrade lima` |
| `Lima's version could not be read` | A broken Lima install | `brew reinstall lima` |
| `only … GiB is free in …; creating the Lima VM needs 10 GiB` | Not enough space in the Lima home | Free space, or set `LUIGI_LIMA_HOME` to a folder on a bigger disk |
| `the Lima VM luigi-sandbox is broken` | Lima reports the VM broken, for example after its disk was removed | `luigi lima delete`, then `luigi lima start` |
| `` `limactl start --tty=false luigi-sandbox` failed: … `` | The start failed; the text after the colon is Lima's last message | Read Lima's message. If it names the egress policy probe, delete and start again, and report it if it repeats |
| `… did not finish within … seconds and was stopped` | `limactl` hung, often on a slow first download | Run the command again |
| `no nested virtualization: …, so the backend inside the Lima VM would be gVisor, but the gVisor backend is not available in this build` | A Mac without nested virtualization, and a Luigi without the gVisor backend | Update Luigi when a version with gVisor is out, or use an Apple M3 or later Mac on macOS 15 or later |
| `Firecracker cannot run inside the Lima VM (…)` | `LUIGI_SANDBOX_BACKEND=firecracker` on a Mac without nested virtualization, or the VM shows no `/dev/kvm` | Set `LUIGI_SANDBOX_BACKEND=auto`, or use an Apple M3 or later Mac on macOS 15 or later |
| `Lima is only used on macOS` | `luigi lima` on Linux | Nothing to do: Linux runs sandboxes directly. Run `luigi doctor` |

## Try it end to end

A developer test creates, starts, checks, stops and deletes the real VM. It is not part of the normal test run: it
downloads about 0.9 GB and needs Lima. Run it on a Mac with at least 20 GB free:

```sh
LUIGI_LIMA_INTEGRATION=1 cargo test -p luigi-sandbox --test lima_integration -- --nocapture
```

Its Lima home is a new folder `lt-<pid>` under `LUIGI_LIMA_TEST_PARENT` (default `/tmp`); it refuses to
run when that folder exists, and deletes the VM and only that folder at the end.
