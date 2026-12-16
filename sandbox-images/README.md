# Luigi sandbox images

[← Repository](../README.md)

This folder holds what Luigi needs to boot sandbox guests: the pinned Firecracker, jailer and guest
kernel downloads, the build recipe for the guest root file system, the build script, and the guest agent
binary crate (`guest-agent/`). See [ADR-0054](../docs/adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md).

## Layout

- `pins.toml`: URLs and SHA-256 of every downloaded artifact, the Firecracker and kernel versions, the fixed
  build time (`source_date_epoch`), the file system UUID and the directory hash seed. The single source of
  truth. `luigi-sandbox` bundles it with `include_str!`.
- `build-guest-image.py`: fetches and builds (Python 3.11+ standard library only, no shell, no `curl | sh`).
- `guest-agent-rootfs.toml`: the root file system recipe (folders, two account files and the agent).
- `guest-agent/`: the static musl guest agent. It is outside the Cargo workspace.
- `tests/`: unit tests of the pure functions of the build script.
- `host/`: the jailer sudoers template.

## What the image contains

- A read-only ext4 root file system of 32 MiB. It holds the static agent at `/sbin/luigi-guest-agent` (mode
  0555), empty mount points (`/proc`, `/sys`, `/dev`, `/tmp`, `/run`, `/snapshot`) and minimal `/etc/passwd`
  and `/etc/group`.
- No shell and no other binary. The login shell field in `/etc/passwd` points at a file that does not exist.
- No network device. The guest talks to the host only over vsock.
- The pinned Firecracker CI guest kernel (6.1, with `CONFIG_VIRTIO_VSOCKETS`).

## Prerequisites

- Linux (the build runs `mkfs.ext4` and a musl cross target; CI and the Linux container are the supported
  places). macOS can only run the unit tests.
- Python 3.11 or newer.
- `e2fsprogs` 1.47 or newer (`mkfs.ext4 -d` populates the file system without root).
- `rustup` with the target `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`, for the agent. On a
  host of the other architecture, pass a prebuilt `--agent-binary`.
- Network access to the hosts in `pins.toml` (only when something must be downloaded).

## Commands

Always run the script as `python3 -I sandbox-images/build-guest-image.py ...`. Exit codes: 0 success,
1 failure, 2 usage error.

- `fetch-firecracker --arch {x86_64,aarch64} --dest DIR` downloads the pinned release archive, verifies its
  SHA-256, and extracts exactly `firecracker` and `jailer` to `DIR/firecracker` and `DIR/jailer` (mode 0755).
  CI uses this.
- `build --arch ARCH --out DIR [--agent-binary PATH] [--cache DIR] [--check-reproducible]` downloads and
  verifies the kernel (`--cache` keeps it between runs and re-verifies it), builds the agent with
  `cargo build --locked --release --target <arch>-unknown-linux-musl` unless `--agent-binary` is given,
  checks that the agent is static (no `PT_INTERP` program header), stages the root file system, builds
  `DIR/rootfs.ext4`, copies the kernel to `DIR/vmlinux` and writes `DIR/guest-image.json`.
  `--check-reproducible` builds the ext4 twice from the same staging folder and fails when the hashes differ.
- `verify --dir DIR` recomputes the hashes against the manifest and the pins.

The manifest (`guest-image.json`, format version 1) records the image name, the architecture, the Firecracker
version, `pins_sha256` (the SHA-256 of the raw `pins.toml` bytes), the kernel and root file system hashes, and
the agent hash with its protocol version. `luigi doctor` and the adapter refuse an image that does not match
(`crates/luigi-sandbox/src/images/manifest.rs` reads it). The protocol version comes from running the agent
with `--version` when its architecture matches the Linux host. For another architecture the script reads
`PROTOCOL_VERSION` from `crates/luigi-guest-agent/src/protocol/messages.rs`, which is the same constant the
agent is compiled with.

## Downloads are pinned

Every download is an `https` URL from `pins.toml` with a size cap of 200 MiB and a timeout. It is written to
a fresh temporary folder and its SHA-256 is checked before anything uses it. A mismatch deletes the file and
fails the build. A hash of 64 zeros is a placeholder: the script refuses it with `pins.toml is not filled in`.
Redirects to anything but `https` are refused. The archive is read only for its two expected member names.

## Updating the pins

1. Pick the new Firecracker release. Copy the SHA-256 of both `firecracker-vX.Y.Z-<arch>.tgz` files from the
   release's published `.sha256.txt` assets, and set the two URLs and `firecracker.version` (no leading `v`).
2. Pick the guest kernel from the Firecracker CI artifacts that the release's getting-started guide uses. Set
   both kernel URLs and `kernel.version`. Download each kernel once in a disposable Linux container, compute
   its SHA-256 and set it. Check that the embedded kernel config (or the guide's config file) has
   `CONFIG_VIRTIO_VSOCKETS=y`. The CI artifact bucket may rotate old files, so check that the URLs still
   resolve.
3. Keep `schema_version`, `source_date_epoch`, `filesystem_uuid` and `hash_seed` fixed unless the image
   format changes on purpose.
4. Bump the Firecracker version that `luigi doctor` expects, run `build --check-reproducible` and `verify`, and
   run the `luigi-sandbox` tests. Because `pins_sha256` changes, every image built from the old pins is
   refused until it is rebuilt.

## Reproducibility

The same pins, the same agent binary and the same builder user give a byte-identical `rootfs.ext4`. The build
fixes the file times (`source_date_epoch`), the modes, the file system UUID and hash seed and the label, sets
`E2FSPROGS_FAKE_TIME` and `SOURCE_DATE_EPOCH`, and uses its own `mke2fs.conf` so the file system features do
not depend on the distribution. Files are created in sorted order, and the times are reset right before each
mkfs run because reading the tree moves the access times. mkfs also copies each file's change time, which
cannot be set from user space, so the build then uses `debugfs` to set every change time to `source_date_epoch`.
`--check-reproducible` proves this on every CI run.
Without root, the file owners come from the builder's user id (only the root folder is forced to 0:0), so
compare hashes only between builds by the same user. The agent binary itself is not promised to be
bit-identical across machines (paths and toolchains can differ); the manifest records its hash.

## Tests

```sh
python3 -I -m unittest discover -s sandbox-images/tests
```
