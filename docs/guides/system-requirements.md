# System requirements and `luigi doctor`

[← Documentation](../README.md) · Decision: [ADR-0053](../adr/0053-host-support-messages.md)

Run `luigi doctor` on any machine to see what it can run, what is missing and how to fix it. By default it changes
nothing on the host and sends no network traffic, except one read-only session to the database when
`LUIGI_DATABASE_URL` is set. Only `--boot-canary` starts a sandbox. All commands are listed in the
[CLI reference](../reference/cli.md).

## Where Luigi runs

| Host | Demo targets (mock LLM and practice apps) | Sandbox runs |
| --- | --- | --- |
| Linux, x86_64 or aarch64, with KVM | Yes | Yes, after setup (see [Set up sandbox runs on Linux](#set-up-sandbox-runs-on-linux)): `luigi run` then runs every attempt in a Firecracker guest |
| Linux without KVM (VM, cloud instance, container) | Yes | In gVisor sandboxes after the gVisor setup (see [Set up gVisor sandboxes](#set-up-gvisor-sandboxes-linux-without-kvm)), with weaker limits; or enable KVM, then the Firecracker setup |
| macOS, Apple silicon or Intel | Yes | Not in this version: `luigi lima` already manages the Lima VM that sandbox runs will use (see [Sandboxes on macOS with Lima](macos-lima.md)); until then use a Linux host or VM |
| Windows | Not yet: use WSL2 or a Linux host | Not yet |
| Other systems or CPUs | No | No |

## Requirements

- **A normal user account.** Luigi refuses to run as root.
- **Disk:** at least 2 GiB free; 10 GiB for sandbox images and a local model.
- **CPU:** 2 or more cores, so attempts run in parallel. One core works, but slowly.
- **For sandbox runs:** Linux with hardware virtualization and read/write access to `/dev/kvm`.
- **Firecracker and the jailer** at the pinned version (1.18.0 today; `sandbox-images/pins.toml` is the source of truth).
- **The guest images**, built from the pinned kernel: the probe image (the guest agent) and the AI guest image (the
  fixture apps and the mock model). The local model image is only needed for `luigi run --model local`.
- **A jailer sudoers rule.** The jailer needs root to set up its chroot and cgroups. Luigi never runs as root, so a narrow rule lets your user start the jailer and nothing else.
- **For storing runs:** PostgreSQL 17 or newer, named by `LUIGI_DATABASE_URL` (password optionally in
  `LUIGI_DATABASE_PASSWORD`) and migrated with `luigi db migrate`. A host that is not local needs `sslmode=verify-full`.
  For development: `docker compose up -d postgres`.

## Set up sandbox runs on Linux

Do this once per host, as your normal user. Use `sudo` only where shown. The decisions are in
[ADR-0054](../adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md); the image details are in
[`sandbox-images/README.md`](../../sandbox-images/README.md).

1. **KVM access.** Put your user in the `kvm` group: `sudo usermod -aG kvm $USER`, then log out and back in. The udev rule
   `sandbox-images/host/99-luigi-kvm.rules` is only for CI runners; do not install it on a shared host.
2. **Firecracker and the jailer.** Download the pinned release (the script checks its SHA-256), then install both files:

   ```sh
   python3 -I sandbox-images/build-guest-image.py fetch-firecracker --arch x86_64 --dest /tmp/luigi-firecracker
   sudo install -o root -g root -m 0755 /tmp/luigi-firecracker/firecracker /usr/local/bin/firecracker
   sudo install -o root -g root -m 0755 /tmp/luigi-firecracker/jailer /usr/local/bin/jailer
   ```

   Use `--arch aarch64` on an Arm host.
3. **The guest image.** Needs Python 3.11 or newer, `e2fsprogs` 1.47 or newer and the musl Rust target:

   ```sh
   python3 -I sandbox-images/build-guest-image.py build --arch x86_64 --out /srv/luigi/images/luigi-guest-agent
   ```

   The image has no shell and no network device. If you set `LUIGI_GUEST_IMAGE_DIR`, build into that folder instead.
   Then build the AI guest image, which runs the fixture apps and the mock model inside each guest; see
   [AI guest image](../../sandbox-images/README.md#ai-guest-image) for the exact command:

   ```sh
   python3 -I sandbox-images/build-guest-image.py build --recipe ai-guest --arch x86_64 --out /srv/luigi/images/luigi-ai-guest
   ```

   Without it, `luigi run` takes the loopback backend (no VM isolation). If you set `LUIGI_AI_GUEST_IMAGE_DIR`, build
   into that folder instead.
4. **The sandbox folder.** Create `/srv/luigi` (or the folder in `LUIGI_SANDBOX_ROOT`) and give it to your user, with the
   sub-folders `snapshots`, `work` and `images`: `sudo install -d -o $USER -g $USER /srv/luigi /srv/luigi/snapshots /srv/luigi/work /srv/luigi/images`.
   The `jail` folder must belong to root, because the jailer writes into it as root before it drops privileges. If your
   user could write there, it could plant a link that root then follows: `sudo install -d -o root -g root -m 0755 /srv/luigi/jail`.
   Luigi creates nothing in `jail`; the jailer builds each instance's folder and Luigi only adds its image files after the jailer has handed that folder over.
5. **The jailer sudoers rule.** Render `sandbox-images/host/luigi-jailer.sudoers.template` by replacing `@LUIGI_USER@`,
   `@UID@`, `@GID@` (never 0), `@SANDBOX_ROOT@`, `@JAILER_BIN@`, `@FIRECRACKER_BIN@` and `@PARENT_CGROUP@` (default `luigi`).
   Each `.` inside a path must be written as `\.`. The `.github/workflows/ci.yml` job `sandbox (kvm)` shows a working `sed`
   rendering. Check the file, then install it:

   ```sh
   visudo -cf rendered-luigi-jailer.sudoers
   sudo install -o root -g root -m 0440 rendered-luigi-jailer.sudoers /etc/sudoers.d/luigi-jailer
   ```

   It needs classic sudo 1.9.10 or newer. Ubuntu 25.10 and newer ship sudo-rs as `sudo`; sudo-rs cannot match
   arguments with patterns, so `visudo` rejects the file. Switch the host to classic sudo first. The rule is narrow on purpose: sudo allows only the jailer with the exact argument shape
   Luigi uses (your own uid and gid, the sandbox folder, fixed limits), plus `rm -rf` of one jail folder and `rmdir` of one
   cgroup folder. Any other command or argument is refused.
6. **Check it.** `luigi doctor` should show PASS for `firecracker`, `jailer`, `guest-image`, `ai-guest-image` and
   `sudo`, and `Sandbox runs` as `yes`. Then run `luigi doctor --boot-canary` once. From now on `luigi run` uses
   Firecracker guests (`LUIGI_SANDBOX_BACKEND=auto`); set `LUIGI_SANDBOX_BACKEND=firecracker` to make a problem with
   the host an error instead of a run on loopback.

### Settings

All are optional environment variables. A path must be absolute. An empty value counts as set and is rejected.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LUIGI_SANDBOX_ROOT` | `/srv/luigi` | Folder with `jail/`, `snapshots/`, `work/` and `images/` |
| `LUIGI_FIRECRACKER_BIN` | `/usr/local/bin/firecracker` | Firecracker binary |
| `LUIGI_JAILER_BIN` | `/usr/local/bin/jailer` | Jailer binary |
| `LUIGI_SUDO_BIN` | `/usr/bin/sudo` | `sudo` used to start the jailer |
| `LUIGI_RUNSC_BIN` | `/usr/local/lib/luigi-gvisor/runsc` | The pinned gVisor `runsc`; its `gvisor-bin/` helpers must be next to it |
| `LUIGI_GUEST_IMAGE_DIR` | `<sandbox root>/images/luigi-guest-agent` | Folder with the guest image |
| `LUIGI_AI_GUEST_IMAGE_DIR` | `<sandbox root>/images/luigi-ai-guest` | Folder with the AI guest image (fixture apps); checked when it exists |
| `LUIGI_MODEL_IMAGE_DIR` | `<sandbox root>/images/luigi-model-server` | Folder with the local model image; checked when it exists |
| `LUIGI_JAILER_CGROUP_PARENT` | `luigi` | Parent cgroup name: 1 to 32 characters from `a-z`, `0-9`, `-` and `_` |

## Set up gVisor sandboxes (Linux without KVM)

Without KVM, `luigi run` can still isolate every attempt: in a rootless gVisor sandbox (`runsc`), with no network
and a read-only root ([ADR-0070](../adr/0070-gvisor-fallback-policy.md),
[ADR-0079](../adr/0079-gvisor-backend-runsc-pinning-bundle-and-limits.md)). `runsc` never runs as root and needs
no sudo rule. Its limits are weaker than Firecracker's: memory, processes, open files and CPU time are capped per
process, but the CPU count and total memory are not. Runs that count for the MVP gate still need Firecracker. The
local model (`--model local`) needs Firecracker too.

1. **The pinned `runsc`.** Download the pinned gVisor release (the script checks the archive and every file against
   `sandbox-images/gvisor-pins.toml`), then install `runsc` and its `gvisor-bin/` helpers into a folder only root
   can write:

   ```sh
   python3 -I sandbox-images/build-guest-image.py fetch-gvisor --arch x86_64 --dest /tmp/luigi-gvisor
   sudo install -d -o root -g root -m 0755 /usr/local/lib/luigi-gvisor /usr/local/lib/luigi-gvisor/gvisor-bin
   sudo install -o root -g root -m 0755 /tmp/luigi-gvisor/runsc /usr/local/lib/luigi-gvisor/runsc
   sudo install -o root -g root -m 0755 /tmp/luigi-gvisor/gvisor-bin/* /usr/local/lib/luigi-gvisor/gvisor-bin/
   ```

   Use `--arch aarch64` on an Arm host.
2. **User namespaces for `runsc` only.** Ubuntu 23.10 and newer restrict unprivileged user namespaces. Do not turn
   the restriction off; load the shipped AppArmor profile, which allows them for the install folder only:

   ```sh
   sudo install -o root -g root -m 0644 sandbox-images/host/luigi-gvisor.apparmor /etc/apparmor.d/luigi-gvisor
   sudo apparmor_parser -r /etc/apparmor.d/luigi-gvisor
   ```

3. **The guest images and the sandbox folder.** The same two images as for Firecracker (step 3 above), built with
   this version of the build script: gVisor runs the agent copy it keeps next to `guest-image.json`. Create
   `/srv/luigi` (or the folder in `LUIGI_SANDBOX_ROOT`) and give it to your user.
4. **Check it.** `luigi doctor` should show PASS for `runsc`, `user-namespaces`, `guest-image` and `ai-guest-image`,
   a WARN for `gvisor-limits`, and `gVisor sandbox runs` as `yes`. From now on `luigi run` uses gVisor when
   Firecracker is not ready (`LUIGI_SANDBOX_BACKEND=auto`); set `LUIGI_SANDBOX_BACKEND=gvisor` to make a problem an
   error instead of a run on loopback. Every output shows the backend.

## Reading the output

Each check prints one line. Checks that did not pass add a **Needs** line and a **Fix** line.

- **PASS:** fine.
- **WARN:** limited or not checked, but nothing blocks this host. For example, macOS runs demo targets only.
- **FAIL:** something this host should run is blocked; follow the Fix line.

Then **What you can run here** lists each capability as `yes` or `no` with a short reason, and a **Result** line sums
up. The exit code is `0` when nothing fails, `1` when something needs fixing, and `2` for usage or output errors. Use
`luigi doctor --format json` in scripts.

On Linux, `doctor` also checks the pinned `firecracker` and `jailer`, the `guest-image`, `ai-guest-image` and
`model-image`, `sudo`, the pinned `runsc`, `user-namespaces` and `gvisor-limits`, and reports `egress-deny`.
`gVisor sandbox runs` is `yes` when `runsc`, `user-namespaces`, `guest-image` and `ai-guest-image` pass; `luigi run`
uses gVisor when sandbox runs (Firecracker) are not ready. `gvisor-limits` warns when KVM is not usable, because the
gVisor limits are weaker. On other systems these checks print `not checked`. `Sandbox runs`
is `yes` when all of them pass, except `model-image` (only `--model local` needs it) and `egress-deny`, which only
must not fail; `luigi run` then uses Firecracker. By default `doctor` changes nothing and starts no sandbox, so `egress-deny`
is `not checked` on Linux too. Add `--boot-canary` to start one short-lived sandbox, check that it cannot reach the
network, and destroy it. It needs the four checks above to pass first, and it is the only case where `doctor` creates
anything.

Last, the `database` check connects to the database in `LUIGI_DATABASE_URL` and reads the server version, the
migration level, the three Luigi roles and whether the session uses TLS. It changes nothing. Without
`LUIGI_DATABASE_URL` it is a warning (`no database configured`), so a host without a database still exits `0`.

On macOS, the `lima` check comes last. It reads `limactl --version`, the macOS version, the chip and, when Lima is
ready, the `luigi-sandbox` VM ([ADR-0080](../adr/0080-macos-lima-vm-with-firecracker-inside.md)). It changes nothing.
It passes when the VM runs with a backend inside, fails when Lima reports the VM broken, and warns otherwise. The
details are in [Sandboxes on macOS with Lima](macos-lima.md).

## Common problems

| Message | Cause | Fix |
| --- | --- | --- |
| `KVM not found` | Virtualization is off, or the VM has no nested virtualization | Turn on VT-x/AMD-V in firmware and load the `kvm` module; on a cloud VM, enable nested virtualization or use bare metal |
| `KVM is not available inside this container` | The container has no `/dev/kvm` | Start it with `--device /dev/kvm`, or run Luigi on the host |
| `KVM exists, but this user may not use it` | The user is not in the `kvm` group | `sudo usermod -aG kvm $USER`, then log out and back in |
| `KVM could not be opened: …` | Another hypervisor holds KVM, or the device is broken | Stop the other hypervisor, then run `luigi doctor` again |
| `running as root` | Luigi was started with `sudo` or as root | Run it as a normal user; grant KVM through the `kvm` group |
| `only … free` | Less than 2 GiB free where Luigi runs | Free space, or run Luigi from a disk with more room |
| `… is not supported yet` (Windows) | Windows targets need a license and come later ([ADR-0028](../adr/0028-target-platform-coverage.md)) | Use WSL2 or a Linux host |
| `not checked: sandbox runs need Linux` (`firecracker`, `jailer`, `guest-image`, `ai-guest-image`, `model-image`, `sudo`, `egress-deny`) | This host is not Linux, so nothing is run or read | Nothing to do for demo targets. Use a Linux host for sandbox runs |
| `runsc not found at …` | gVisor is not installed, or `LUIGI_RUNSC_BIN` points elsewhere | Install the pinned release (see [Set up gVisor sandboxes](#set-up-gvisor-sandboxes-linux-without-kvm)), or set the variable |
| `runsc reports …, but the pinned release is required` / `runsc at … does not match the pins` | Another gVisor release, or a changed file | Install the pinned release with `fetch-gvisor` |
| `AppArmor restricts user namespaces and the luigi-gvisor profile is not loaded` | Ubuntu restricts user namespaces for programs without a profile | Load `sandbox-images/host/luigi-gvisor.apparmor` (see above); do not turn the restriction off |
| `AppArmor restricts user namespaces and the luigi-gvisor profile is not installed` | `/etc/apparmor.d/luigi-gvisor` is missing (a normal user cannot read the loaded profiles, so the doctor checks the file) | Install and load `sandbox-images/host/luigi-gvisor.apparmor` (see above) |
| `unprivileged user namespaces are turned off on this host` | A sysctl turns user namespaces off for every user | Allow them (`user.max_user_namespaces` above 0), or use a host with KVM |
| `Firecracker not found at …` / `jailer not found at …` | The binary is not at the default path or the path in `LUIGI_FIRECRACKER_BIN` / `LUIGI_JAILER_BIN` | Install the pinned release (see above), or set the variable |
| `Firecracker … found, but … is required` / `jailer … found, but … is required` | The installed version is not the pinned one | Install the pinned release (see above) |
| `Firecracker at … could not be run` / `jailer at … could not be run` | The file is not executable, is built for another CPU, or did not print its version | Check that the file is executable and built for this CPU |
| `guest image not found in …` | The image is not built, or `LUIGI_GUEST_IMAGE_DIR` points to the wrong folder | Build it with `sandbox-images/build-guest-image.py`, or set `LUIGI_GUEST_IMAGE_DIR` |
| `guest image file … does not match its recorded hash` | A file in the image changed after the build | Rebuild the image. Do not run sandbox tests with this one |
| `guest image was built for another Luigi version` | The image was built from other pins, another Firecracker version or another agent protocol | Rebuild the image with this version |
| `guest image record in … cannot be read` | `guest-image.json` is damaged or unreadable | Rebuild the image |
| `AI guest image not found in … (sandbox runs use loopback, no VM isolation)` | The AI guest image is not built, or `LUIGI_AI_GUEST_IMAGE_DIR` points to the wrong folder | Build it with `sandbox-images/build-guest-image.py build --recipe ai-guest`, or set `LUIGI_AI_GUEST_IMAGE_DIR` |
| ``model image not found in … (only `--model local` needs it)`` | The local model image is not built | Nothing to do unless you run the local model; build it with `--recipe model-server`, or set `LUIGI_MODEL_IMAGE_DIR` |
| `AI guest image file … does not match its recorded hash` / `model image file …` | A file in the image changed after the build | Rebuild the image. Do not run sandbox tests with this one |
| `AI guest image was built for another Luigi version` / `model image …` | The image was built from other pins, another Firecracker version or another agent protocol | Rebuild the image with this version |
| `… holds the image …, not the AI guest image` / `… not the model image` | The folder holds another image, such as the probe image | Build the right image into the folder, or correct the setting |
| `AI guest image record in … cannot be read` / `model image record …` | The image record is damaged or unreadable | Rebuild the image |
| `sudo-rs … found, but the jailer rule needs classic sudo` | The host's `sudo` is sudo-rs (the default on Ubuntu 25.10 and newer), which cannot load the jailer rule | Install classic sudo 1.9.10 or newer and make it the system sudo, or set `LUIGI_SUDO_BIN` to it |
| `sudo … found, but 1.9.10 or newer is required` | Classic sudo is too old for the jailer rule | Update sudo, or set `LUIGI_SUDO_BIN` to a newer one |
| `sudo not found at …` / `sudo at … did not report its version` | sudo is missing, or `LUIGI_SUDO_BIN` points to something else | Install classic sudo, or correct `LUIGI_SUDO_BIN` |
| A setting message, for example `LUIGI_SANDBOX_ROOT must be an absolute path, but it is …`, or `sandbox runs must not use the root account; run Luigi as a normal user` (on `firecracker`) | A `LUIGI_*` setting is wrong, or Luigi runs as root | Correct the setting it names, or run as a normal user. The `jailer`, `guest-image`, `ai-guest-image`, `model-image` and `sudo` rows then say `not checked: the firecracker check failed first` |
| `the built-in version list cannot be read: …` (on `firecracker`) | A bug in this build of Luigi | Report it |
| `not checked: run luigi doctor --boot-canary to check` (`egress-deny`) | Linux, and the canary sandbox was not asked for | Run `luigi doctor --boot-canary` |
| `not checked: the canary sandbox did not start: …` (`egress-deny`) | `--boot-canary` could not create, boot or probe the sandbox; the text after the colon says why | Fix the firecracker, jailer or guest-image check first, then run again |
| `sandboxes can reach the network` | Sandbox isolation is broken | Do not run sandbox tests; report it as a security bug ([SECURITY.md](../../SECURITY.md)) |
| `no database configured, so it was not checked` (`database`) | `LUIGI_DATABASE_URL` is not set | Set it (for development: `postgres://luigi@localhost:5432/luigi` with `docker compose up -d postgres`), then run `luigi db migrate` |
| `the database settings are invalid` (`database`) | The URL cannot be parsed, or a host that is not local has no `sslmode=verify-full` | Follow the Fix line: correct the URL or add `sslmode=verify-full` |
| `cannot connect to PostgreSQL at …` (`database`) | The server is not running, or the user name, password or TLS settings are wrong | Start the server and check `LUIGI_DATABASE_URL` and `LUIGI_DATABASE_PASSWORD` |
| `cannot read the database state at …` (`database`) | The user may log in but not read the schema | Use one of the Luigi roles (`luigi_app`, `luigi_readonly`) or the database owner |
| `` Lima not installed (`…` not found) `` (`lima`) | Lima is missing on this Mac | `brew install lima`, then `luigi lima start` |
| `Lima limactl … is older than 2.3.0` (`lima`) | An old Lima | `brew upgrade lima`, then `luigi lima start` |
| `luigi-sandbox not created (Lima home …)` / `luigi-sandbox stopped (…)` (`lima`) | The VM is not running | `luigi lima start` (the first start downloads about 0.9 GB) |
| `luigi-sandbox is broken: …` (`lima`) | Lima reports the VM broken | `luigi lima delete`, then `luigi lima start` |
| `… the gVisor backend is not available in this build` (`lima`) | A Mac without nested virtualization (older than Apple M3 or macOS 15), and a Luigi without the gVisor backend | Update Luigi when a version with gVisor is out, or use an Apple M3 or later Mac on macOS 15 or later |
| `PostgreSQL … is not ready for Luigi` (`database`) | The server is older than 17, the schema is behind or ahead of this Luigi, or the roles are missing | Follow the Fix line: upgrade PostgreSQL, run `luigi db migrate` as the database owner, or upgrade Luigi |
