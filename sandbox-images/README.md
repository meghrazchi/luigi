# Luigi sandbox images

[← Repository](../README.md)

This folder holds what Luigi needs to boot sandbox guests: the pinned Firecracker, jailer and guest
kernel downloads, the build recipes for the guest root file systems, the build script, and the guest agent
binary crate (`guest-agent/`). See [ADR-0054](../docs/adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md).
The AI guest image (the fixture apps and the mock LLM inside a guest) is described in [AI guest image](#ai-guest-image)
and [ADR-0068](../docs/adr/0068-phase-2c-split-and-ai-targets-in-guests.md) (c).
The model image (the local model behind `luigi run --model local`) is described in
[Model image](#model-image) and [ADR-0069](../docs/adr/0069-local-model-qwen2-5-and-llama-cpp.md).

## Layout

- `pins.toml`: URLs and SHA-256 of every downloaded artifact, the Firecracker and kernel versions, the fixed
  build time (`source_date_epoch`), the file system UUID and the directory hash seed. The single source of
  truth. `luigi-sandbox` bundles it with `include_str!`.
- `build-guest-image.py`: fetches and builds (Python 3.11+ standard library only, no shell, no `curl | sh`).
- `guest-agent-rootfs.toml`: the root file system recipe (folders, two account files and the agent).
- `model-pins.toml`: the `llama.cpp` source and builder pins and the model weights pin (URL at a fixed
  revision, SHA-256, size, SPDX licence, `max_bytes`). Separate from `pins.toml` so a model change neither
  touches what `luigi-sandbox` bundles nor invalidates guest-agent images.
- `model-rootfs.toml`: the model image recipe (`kind = "model-server"`), with the fixed `llama-server`
  settings in `[llama_server]`.
- `guest-agent/`: the static musl guest agent. It is outside the Cargo workspace.
- `ai-guest-rootfs.toml`: the AI guest recipe (`kind = "ai-guest"`), with its image settings in `[image]`.
- `ai-guest/`: the static musl AI guest binary (the agent plus the AI fixture apps and the mock LLM). It is
  outside the Cargo workspace and compiles the OS glue files of `guest-agent/`.
- `tests/`: unit tests of the pure functions of the build script (guest agent and model image).
- `host/`: the jailer sudoers template and the `luigi-gvisor` AppArmor profile, which allows user namespaces for
  the gVisor install folder only.
- `gvisor-pins.toml`: the pinned gVisor release: the archive hash and the hash of `runsc` and every `gvisor-bin/`
  helper per architecture ([ADR-0079](../docs/adr/0079-gvisor-backend-runsc-pinning-bundle-and-limits.md)). It is
  separate from `pins.toml`, so a gVisor upgrade does not change the images.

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
- `fetch-gvisor --arch {x86_64,aarch64} --dest DIR` downloads the pinned gVisor archive over https, verifies its
  SHA-256, extracts only `runsc` and the pinned `gvisor-bin/` helpers (mode 0755) and checks each file against
  `gvisor-pins.toml`; a file that does not match is deleted. Install the result as root into
  `/usr/local/lib/luigi-gvisor` (see the [system requirements](../docs/guides/system-requirements.md)).
- `build --arch ARCH --out DIR [--recipe guest-agent] [--agent-binary PATH] [--cache DIR] [--check-reproducible]`
  (the default recipe) downloads and
  verifies the kernel (`--cache` keeps it between runs and re-verifies it), builds the agent with
  `cargo build --locked --release --target <arch>-unknown-linux-musl` unless `--agent-binary` is given,
  checks that the agent is static (no `PT_INTERP` program header), stages the root file system, builds
  `DIR/rootfs.ext4`, copies the kernel to `DIR/vmlinux`, keeps a copy of the agent as `DIR/luigi-guest-agent`
  (the gVisor backend runs it) and writes `DIR/guest-image.json`.
  `--check-reproducible` builds the ext4 twice from the same staging folder and fails when the hashes differ.
- `verify --dir DIR` recomputes the hashes against the manifest and the pins, and checks the agent copy against
  the manifest's agent hash when the folder has one. A folder with `model-image.json`
  is checked as a model image (both pin files, the weights hash and the fixed `llama-server` arguments).
- `build --recipe ai-guest ...` builds the AI guest image the same way: see [AI guest image](#ai-guest-image).
- `fetch-model [--cache DIR]`, `build-llama-server` and `build --recipe model-server`: see
  [Model image](#model-image).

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

## AI guest image

The AI guest runs one fixture app and the mock LLM inside a Firecracker guest, on the guest's own
`127.0.0.1`, for `fixture-<name>` targets ([ADR-0068](../docs/adr/0068-phase-2c-split-and-ai-targets-in-guests.md)
(c)). The image is the probe image's layout with another PID 1:

- `ai-guest/` builds `luigi-ai-guest`, a static musl binary. It is the guest agent of the probe image (same
  init, vsock listener and isolation probe; it compiles the same OS glue files) plus the `ai-fixture` role:
  the handlers of `send_chat_turns`, `check_canary_planted` and `inspect_tool_call_log` from
  `luigi_ai_targets::guest`, on a multi-thread tokio runtime. The handlers block on that runtime from the
  agent's plain session thread.
- The image installs it at `/sbin/luigi-guest-agent`, because the kernel command line (`init=`) and init's
  spawn of `serve` use that path. There is still no shell and no other binary.
- `ai-guest-rootfs.toml` keeps the image settings in `[image]`: the name `luigi-ai-guest`, 32 MiB, and its own
  file system UUID and hash seed. They are not in `pins.toml`, because `luigi-sandbox` bundles that file and
  refuses tables it does not know. The manifest is `guest-image.json` in the probe image's format, with
  `pins_sha256` of the same `pins.toml`.

Build it with:

```sh
python3 -I sandbox-images/build-guest-image.py build --recipe ai-guest --arch x86_64 --out DIR \
  [--agent-binary PATH] [--cache DIR] [--check-reproducible]
python3 -I sandbox-images/build-guest-image.py verify --dir DIR
```

Without `--agent-binary` the script runs `cargo build --locked --release --target <arch>-unknown-linux-musl`
on `sandbox-images/ai-guest/Cargo.toml`. Install the folder where `LUIGI_AI_GUEST_IMAGE_DIR` points (default
`${LUIGI_SANDBOX_ROOT}/images/luigi-ai-guest`).

### Boot arguments

The host boots the AI guest with `... init=/sbin/luigi-guest-agent -- init --role ai-fixture --fixture <target-id>`,
for example `--fixture fixture-chatbot`. `init` mounts as in the probe image, brings up the loopback interface
`lo` with one route netlink request (no device, address or route is added; the probe image keeps `lo` down), and
starts `serve --port 10052 --role ai-fixture --fixture <target-id>` as `nobody`. `serve` starts the fixture and the
mock LLM before it binds the vsock port, so a guest the host can connect to already runs its fixture.

- `--fixture` is required for `ai-fixture` and refused for every other role. An unknown fixture exits with 2,
  and a fixture that does not start exits with 1, each with one fixed line on the console.
- `ai-fixture` serves one session (`--sessions` above 1 is refused): every action of the guest works on its
  one fixture session. The host keeps one snapshot per fixture target ID, taken after the fixture started, and
  restores a fresh guest from it for every attempt, so no fixture state crosses attempts.
- The host passes the routed target ID without `.local` (`fixture-rag.local` boots `--fixture fixture-rag`).
  Until the local model is brokered (Phase 2c-2), that guest also uses the in-guest mock.

## Model image

The model image runs Qwen2.5-0.5B-Instruct (Q4_K_M GGUF, Apache-2.0) on a static `llama-server` from
`llama.cpp` (MIT), CPU only ([ADR-0069](../docs/adr/0069-local-model-qwen2-5-and-llama-cpp.md),
[ADR-0068](../docs/adr/0068-phase-2c-split-and-ai-targets-in-guests.md) (d)). It has three parts: the
shared pinned kernel, a root file system and a separate read-only weights drive.

1. `fetch-model [--cache DIR]` downloads the weights from the publisher's Hugging Face repository at the
   pinned revision. The cache defaults to `${LUIGI_SANDBOX_ROOT}/cache/models`; a folder inside the
   repository is refused, so weights never reach git. The download is capped at the model's own
   `max_bytes` (512 MiB; every other download keeps 200 MiB), must have the pinned size and SHA-256, and is
   renamed into place (read-only) only after both match. A valid cached file is reused; a bad one is
   replaced.
2. `build-llama-server --arch ARCH --out DIR [--engine docker|podman] [--cache DIR]` downloads and verifies
   the pinned `llama.cpp` source archive, extracts only its own folder (no links), builds the builder image
   from the pinned Alpine digest plus the pinned package versions, and compiles in it with `--network=none`,
   `--cap-drop=ALL`, the source mounted read-only and `SOURCE_DATE_EPOCH` set. CMake options: static
   (`BUILD_SHARED_LIBS=OFF`, `GGML_STATIC=ON`, `-static`), `GGML_NATIVE=OFF`, `GGML_OPENMP=OFF`, no OpenSSL,
   no web UI and no prebuilt UI download, no `llama-connect`, no subprocess tools, no RPC, no ccache, a fixed
   build number and commit, and file prefix maps. CPU features are fixed: AVX, AVX2, FMA and F16C on x86_64
   (no AVX-512), `-march=armv8-a` (NEON) on aarch64. The script checks the result is a static ELF and writes
   `DIR/llama-server.json` with its hash and the exact options. This release of `llama.cpp` has no
   `LLAMA_CURL` option; `LLAMA_OPENSSL=OFF` and the container's missing network take its place.
3. `build --recipe model-server --arch ARCH --out DIR --llama-server PATH [--agent-binary PATH]
   [--model-cache DIR] [--cache DIR] [--check-reproducible]` stages `model-rootfs.toml` (PID 1 at
   `/sbin/luigi-guest-agent`, `llama-server` at `/usr/bin/llama-server`, the launch file
   `/etc/luigi/llama-server.json`, an empty `/models`), builds `DIR/rootfs.ext4` (64 MiB) and
   `DIR/weights.ext4` (an ext4 of 496 MiB holding only `model.gguf`, mode 0444), copies the kernel and
   writes `DIR/model-image.json`. The agent binary is the model guest's PID 1, which serves
   `serve_model_completion`. Without `--agent-binary`, the script builds it statically from its own package,
   `sandbox-images/model-guest/` (`luigi-model-guest`), as it does for the AI guest.

### How PID 1 starts `llama-server`

The init reads nothing from the host to decide this. Before it starts anything, PID 1 parses the launch file
and refuses it unless it is exactly the fixed program, uid and gid 65534, an empty environment, `--host 127.0.0.1`,
`--port 8080`, `--load-mode none` and `--cache-ram 0` once each, `--no-webui`, `--no-cache-prompt`, `--no-slots`
and `--offline`, and `--parallel` equal to its `--sessions`; it also refuses `-lm`, `-cram`, `--slot-save-path`,
`--metrics`, `--props`, `--lora`, `--mmproj` and `--rpc`. It runs exactly the `argv` of
`/etc/luigi/llama-server.json` (also recorded in `model-image.json`) as uid and gid 65534 with an empty
environment, after mounting the weights drive read-only at `/models`. The environment is empty because
`llama-server` reads `LLAMA_ARG_*` variables that could otherwise change its options. The arguments are:

```text
/usr/bin/llama-server --model /models/model.gguf --host 127.0.0.1 --port 8080 --parallel 2
  --ctx-size 8192 --threads 4 --threads-batch 4 --n-predict 512 --load-mode none --cache-ram 0
  --jinja --no-webui --no-cache-prompt --cache-reuse 0 --no-slots --offline
```

`--load-mode none` reads the weights into the guest's memory instead of mapping the file (the pinned release has
no `--no-mmap`), so the kernel cannot evict them under memory pressure and make every token read them from the drive again (ADR-0074). After it starts
`llama-server`, PID 1 also writes a memory line to the console every 60 s, numbers only:
`luigi memory: total_kib=… available_kib=… free_kib=… cached_kib=…` from `/proc/meminfo`.

The server listens only on the guest's own loopback (the guest has no network interface), has no web UI,
no slot endpoint, no slot save path, no tools, no metrics and no `/props` writes, and never fetches
anything. `--cache-ram 0` turns off the prompt cache in RAM, which the pinned release otherwise keeps (up to
8 GiB) even with `--no-cache-prompt`. Prompt caching is off by default, and `serve_model_completion` also sets `cache_prompt: false` (and
`stream: false`) on every request, because a request can turn it back on.

### The model guest in a run

`luigi run --model local` starts one model guest (target `model-server`) before the run's first fixture guest,
and opens its N agent sessions. Each fixture guest of a `.local` target boots with `--role ai-fixture --fixture
<name> --model brokered`: its fixture app talks to a relay on the guest's `127.0.0.1`, which sends each request to
the host as a protocol v2 model call. The host relays it as `serve_model_completion` (the body as `request_hex`, at
most 64 KiB) on a free session of the model guest, waiting for one until the call's deadline, and returns the reply
(at most 64 KiB) as the model reply. The handler waits up to 60 s for `llama-server` to load the model. A session
whose action times out is dropped and reopened for the next call. Refusals are fixed text; model bytes are never
interpreted by the host. The model guest is torn down with the run's target.

**Where N comes from.** N (`--parallel`) is `parallel` in the `[llama_server]` table of
`model-rootfs.toml` and nowhere else. It is also the number of agent sessions the model guest accepts
(ADR-0068 (d)) and the per-target concurrency the run plan uses for a local-model run (ADR-0069). The host
reads it from `model-image.json`. `threads` matches the vCPU count of the `model-server` limits profile,
and `--ctx-size` is `parallel * ctx_per_slot`, because `llama-server` splits the context across slots.

### Where Luigi looks for the images

The adapter verifies every image on the host before it boots one. The probe image is in
`LUIGI_GUEST_IMAGE_DIR`, the AI guest image (named `luigi-ai-guest`, with a `guest-image.json` in the same
format) in `LUIGI_AI_GUEST_IMAGE_DIR` (default `${LUIGI_SANDBOX_ROOT}/images/luigi-ai-guest`) and the model image
in `LUIGI_MODEL_IMAGE_DIR` (default `${LUIGI_SANDBOX_ROOT}/images/luigi-model-server`). The model image must match
the `model-pins.toml` and `model-rootfs.toml` that Luigi was built with. The weights drive is attached read-only
as the second drive, and the boot arguments give the agent `--role model-server --sessions N`.

### Weights never reach git

`*.gguf` is in `.gitignore`, and the `large-files` pre-commit hook (`scripts/check_file_size.py`) refuses
weight files (`.gguf`, `.safetensors` and similar) at any size and any other file over 5 MB unless it is
allowlisted in the script.

### CI

Pull request CI never downloads the weights. The nightly and on-demand `Model image` workflow
(`.github/workflows/model-image.yml`) caches the weights under `${LUIGI_SANDBOX_ROOT}/cache/models`, keyed
by the model's SHA-256, and the `llama.cpp` source keyed by its commit, archive hash and builder digest. It
fetches the weights, builds `llama-server` and the probe, AI guest and model images, boots them on KVM and runs
`luigi run --model local` on one plan of the AI category with PostgreSQL, checking that every attempt ran on a
`.local` target, finished, was logged and recorded the local-model profile.

### Updating the model pins

1. Pick the revision (commit hash) of the publisher's repository. Read the file's SHA-256 and size from
   `https://huggingface.co/api/models/<repo>/revision/<revision>?blobs=true` (the `lfs` entry), and check the
   `x-linked-etag` and `x-linked-size` headers of the resolve URL say the same.
2. Fetch only `LICENSE` at that revision, check that it is a licence in `ALLOWED_LICENSES`, and record its
   SHA-256 and the SPDX ID.
3. For `llama.cpp`, take the release tag's commit, download `archive/<commit>.tar.gz` twice and record its
   SHA-256, and check its `LICENSE`. Pin the builder by its multi-arch index digest and the exact `apk`
   package versions inside it.
4. Run the tests, `fetch-model`, `build-llama-server` and `build --recipe model-server --check-reproducible`.
   `model_pins_sha256` changes, so older model images are refused until rebuilt.

## Tests

```sh
python3 -I -m unittest discover -s sandbox-images/tests
```
