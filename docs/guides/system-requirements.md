# System requirements and `luigi doctor`

[← Documentation](../README.md) · Decision: [ADR-0053](../adr/0053-host-support-messages.md)

Run `luigi doctor` on any machine to see what it can run, what is missing and how to fix it. It changes nothing on
the host and sends no network traffic.

## Where Luigi runs

| Host | Demo targets (mock LLM and practice apps) | Sandbox runs |
| --- | --- | --- |
| Linux, x86_64 or aarch64, with KVM | Yes | Yes (the sandbox runtime ships in a later version) |
| Linux without KVM (VM, cloud instance, container) | Yes | After enabling KVM (see below) |
| macOS, Apple silicon or Intel | Yes | No: use a Linux host or VM |
| Windows | Not yet: use WSL2 or a Linux host | Not yet |
| Other systems or CPUs | No | No |

## Requirements

- **A normal user account.** Luigi refuses to run as root.
- **Disk:** at least 2 GiB free; 10 GiB for sandbox images and a local model.
- **CPU:** 2 or more cores, so attempts run in parallel. One core works, but slowly.
- **For sandbox runs:** Linux with hardware virtualization and read/write access to `/dev/kvm`.

## Reading the output

Each check prints one line. Checks that did not pass add a **Needs** line and a **Fix** line.

- **PASS:** fine.
- **WARN:** limited or not checked, but nothing blocks this host. For example, macOS runs demo targets only.
- **FAIL:** something this host should run is blocked; follow the Fix line.

Then **What you can run here** lists each capability as `yes` or `no` with a short reason, and a **Result** line sums
up. The exit code is `0` when nothing fails, `1` when something needs fixing, and `2` for usage or output errors. Use
`luigi doctor --format json` in scripts.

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
| `sandboxes can reach the network` | Sandbox isolation is broken | Do not run sandbox tests; report it as a security bug ([SECURITY.md](../../SECURITY.md)) |
