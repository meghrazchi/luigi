# Syscall / IOCTL fuzzing and abuse

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Driver vulnerabilities](04-driver-vulnerabilities.md), [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md), [Race conditions / TOCTOU](02-race-conditions-toctou.md), [Integer overflow / underflow](../01-memory-corruption/06-integer-overflow-underflow.md), [Out-of-bounds read](../01-memory-corruption/09-out-of-bounds-read.md)
> **Standards:** CWE-20 (Improper Input Validation), CWE-782 (Exposed IOCTL with Insufficient Access Control), CWE-367 / MITRE ATT&CK T1068 (Exploitation for Privilege Escalation)

## 1. Summary

System calls and driver IOCTLs are where untrusted user-space data crosses into the kernel. Handlers that trust a user-supplied length or pointer, skip a permission check, or read the same user value twice (double-fetch) give attackers a kernel memory bug or a privileged operation; coverage-guided fuzzers find these bugs at scale, for defenders and attackers alike. The control that matters most is **disciplined boundary handling in kernel and driver code** (copy once, validate the copy, check capabilities), verified by **continuous fuzzing** and backed by **restricting who can reach each interface** (device permissions, seccomp, SELinux ioctl allowlists).

## 2. How the attack works

System calls and driver IOCTLs accept structured input from user space. If a handler mishandles malformed or unexpected input — missing a bounds check, trusting a user-supplied length or pointer — an attacker reaches a memory bug inside the kernel. Fuzzers systematically find these.

The syscall and IOCTL boundary is where untrusted userspace data crosses into the kernel, so classic mistakes are deadly:

- trusting a user-supplied length (leading to overflow or out-of-bounds read);
- dereferencing a user pointer without `copy_from_user`;
- a **double-fetch**, where a value is read from user memory twice and changes in between (a race between validation and use);
- dispatching unknown or privileged ioctl commands without checking the caller's capability.

Coverage-guided fuzzers like syzkaller mutate syscall sequences and arguments to drive the kernel into these paths automatically, which is how a large share of modern kernel CVEs are found. Attackers use the same approach against third-party drivers that receive far less fuzzing than core kernel code.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Local process opens device or calls syscall"] --> A2["Sends malformed struct, length or pointer"]
  A2 --> A3["Handler trusts length or fetches twice"]
  A3 --> A4["Kernel memory bug or privileged op"]
  A4 --> A5["Privilege escalation or info leak"]

  C1["Device node perms, udev MODE and GROUP"] -.blocks.-> A1
  C2["Seccomp allowlists and SELinux allowxperm ioctl"] -.blocks.-> A1
  C3["Reject unknown cmd via _IOC_TYPE, _IOC_NR, _IOC_SIZE"] -.blocks.-> A2
  C4["Copy once with copy_from_user, validate copy"] -.blocks.-> A3
  C5["check_add_overflow, struct_size, capable"] -.blocks.-> A3
  C6["syzkaller with KASAN, KCOV, UBSAN in CI"] -.blocks.-> A4

  D1["Detect: type=SECCOMP audit records"] -.observes.-> A1
  D2["Detect: AVC ioctl denials, Oops naming driver"] -.observes.-> A4
```

## 4. Threat model

- **Preconditions:** Local code execution; the target syscall, socket family or device node is reachable from the attacker's context (device permissions, container seccomp profile, LSM policy); the handler contains a validation flaw.
- **Assets at risk / impact:** Kernel memory corruption leading to root, kernel information disclosure (defeating KASLR), denial of service (kernel panic), direct abuse of privileged driver functionality (for example physical memory or MSR access).
- **Affected environments:** Linux kernels and in-tree/out-of-tree drivers, Android vendor drivers, Windows kernel drivers (IRP_MJ_DEVICE_CONTROL handlers), macOS IOKit user clients; organizations that develop their own drivers or kernel modules.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Kernel/driver code | Copy user data once (`copy_from_user()`, `get_user()`, `memdup_user()`) and validate only the copy | Prevent | P1 |
| Kernel/driver code | Overflow-safe sizes (`check_add_overflow()`, `array_size()`, `struct_size()`) | Prevent | P1 |
| Kernel/driver code | Reject unknown ioctl numbers; `capable()` checks for privileged commands | Prevent | P1 |
| Windows drivers | `ProbeForRead`/`ProbeForWrite` in `__try`, copy METHOD_NEITHER buffers, `IoCreateDeviceSecure` with restrictive SDDL | Prevent | P1 |
| Development | Continuous syzkaller/kAFL fuzzing with KASAN, KCOV, UBSAN; Driver Verifier | Prevent | P1 |
| Production kernel | `CONFIG_KFENCE` sampling memory-error detector | Detect | P3 |
| Access control | udev device permissions | Prevent | P1 |
| Access control | Seccomp allowlists (container default profile, systemd `SystemCallFilter=`) | Prevent | P1 |
| Access control | SELinux ioctl allowlisting (`allowxperm ... ioctl`) | Prevent | P2 |
| Monitoring | SECCOMP audit, AVC denials, Oops/BUG naming driver | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate device nodes and their permissions: `find /dev -type c -perm -o+rw` (world-accessible character devices are top priority).
- List in-house and third-party kernel modules (`lsmod`, `modinfo <mod>`) and Windows drivers; identify which expose ioctls to unprivileged users.
- For in-house drivers, review every ioctl handler for: direct user pointer dereference, double-fetch, unchecked length arithmetic, missing `capable()`.
- Check which services run without seccomp (`grep Seccomp /proc/*/status`), and whether containers use the runtime default profile.
- Determine whether a fuzzing pipeline exists and what coverage it achieves.

### Phase 2 — Implement

1. **Kernel/driver code rules:** copy user data in exactly once into a kernel buffer and validate only that copy; use overflow helpers for lengths; reject unknown ioctl numbers by checking `_IOC_TYPE`/`_IOC_NR`/`_IOC_SIZE`; check `capable()` for privileged commands.

```c
static long dev_ioctl(struct file *f, unsigned int cmd, unsigned long arg) {
    struct my_req req;
    if (_IOC_TYPE(cmd) != MY_MAGIC || cmd != MY_IOCTL_SET) return -ENOTTY;
    if (copy_from_user(&req, (void __user *)arg, sizeof(req))) return -EFAULT;
    if (req.len > MY_MAX_LEN) return -EINVAL;   /* validate the kernel copy only */
    if (!capable(CAP_SYS_ADMIN)) return -EPERM;
    return do_set(&req);
}
```

   For variable-length payloads, compute size safely and duplicate once:

```c
size_t sz;
if (check_mul_overflow(hdr.count, sizeof(struct item), &sz) || sz > MY_MAX_BYTES)
    return -EINVAL;
items = memdup_user(u64_to_user_ptr(hdr.items_ptr), sz);
if (IS_ERR(items)) return PTR_ERR(items);
/* never re-read hdr.count from user memory after this point */
```

2. **Windows drivers:** use `ProbeForRead`/`ProbeForWrite` inside `__try/__except`, copy METHOD_NEITHER buffers before use, prefer METHOD_BUFFERED, create device objects with `IoCreateDeviceSecure` and a restrictive SDDL (for example SYSTEM and Administrators only), set `FILE_DEVICE_SECURE_OPEN`, and test under Driver Verifier.
3. **Fuzz continuously in CI:** syzkaller (or kAFL) on kernels built with `CONFIG_KASAN`, `CONFIG_KCOV`, `CONFIG_UBSAN`; write syzkaller syscall descriptions for each in-house ioctl. Enable `CONFIG_KFENCE` in production for low-overhead sampling.

```text
# Test kernel fragment for fuzzing builds
CONFIG_KCOV=y
CONFIG_KCOV_ENABLE_COMPARISONS=y
CONFIG_KASAN=y
CONFIG_KASAN_INLINE=y
CONFIG_UBSAN=y
CONFIG_DEBUG_INFO=y
CONFIG_KFENCE=y
```

4. **Reduce who can reach each interface:**

```text
# /etc/udev/rules.d/60-mydev.rules
KERNEL=="mydev[0-9]*", SUBSYSTEM=="mydev", MODE="0660", GROUP="mydev-users"
```

```ini
[Service]
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @raw-io @module
SystemCallArchitectures=native
DevicePolicy=closed
DeviceAllow=/dev/mydev0 rw
```

5. **SELinux ioctl allowlisting** for confined domains using extended permissions (`allowxperm <domain> <type>:chr_file ioctl { <allowed command numbers> };`), so that only listed command numbers reach the driver.
6. Keep container runtimes on their default seccomp profile (Docker/containerd), and set `seccompProfile: RuntimeDefault` in Kubernetes.

### Phase 3 — Roll out

- **Pilot:** tighten device permissions and seccomp filters on one service per team, in audit/log mode first where available (`SystemCallLog=` in newer systemd, or seccomp `SCMP_ACT_LOG`).
- **Broad:** roll out per service after a clean observation window; add syzkaller descriptions for every driver before release.
- **Enforce:** block driver releases with open fuzzing crashes; require security review for new ioctls.
- **Compatibility risks:** over-tight seccomp filters break services on library upgrades (new syscalls such as `clone3`, `openat2`); device-permission changes can break tools run by users who relied on world access.
- **Rollback:** revert the service drop-in or udev rule (`udevadm control --reload && udevadm trigger`).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| ioctl handler review and fixes | Kernel/driver developers | L |
| syzkaller/kAFL pipeline | Kernel QA / security engineering | L |
| udev permissions | OS engineering | S |
| Seccomp and SELinux policy | Service owners with security engineering | M |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- CI shows syzkaller coverage for each driver's handlers with no open crash reports; track coverage trend per release.
- `ls -l /dev/<node>` shows the restrictive mode and group.
- `grep Seccomp /proc/<pid>/status` reports `2` (filter mode) for confined services; `systemd-analyze security <unit>` reflects syscall filtering.
- Unit/integration tests per ioctl: oversized length, integer-overflowing count, unknown command number, and unprivileged caller each return the expected error (`-EINVAL`, `-ENOTTY`, `-EPERM`).
- Windows: run the driver under Driver Verifier with I/O verification during HLK/system tests.
- Authorized, in-scope fuzzing of your own drivers only, on dedicated test machines.

## 8. Detection and monitoring

**Log sources:** auditd (SECCOMP, AVC records), kernel log, EDR, test-kernel sanitizer output.

**Key signals:** in test kernels, KASAN/UBSAN/KFENCE reports in dmesg; in production, seccomp violation records (type=SECCOMP), SELinux AVC denials for `ioctl`, kernel Oops/BUG messages naming the driver, unusual processes opening sensitive device nodes.

```text
# Splunk SPL: seccomp kills and ioctl AVC denials by process
index=linux sourcetype=linux_audit (type=SECCOMP OR (type=AVC "denied" "ioctl"))
| eval kind=if(type="SECCOMP","seccomp","selinux_ioctl")
| stats count values(syscall) as syscalls values(ioctlcmd) as cmds by host, comm, exe, kind
| where count > 5
```

**Expected false positives:** software updates that start using a new syscall not in the allowlist; legitimate tools probing device capabilities with unsupported ioctls (they receive `ENOTTY` and may log AVCs).

## 9. Incident response playbook

1. **Triage:** identify the process, driver and ioctl/syscall from the audit record or oops; determine whether the caller is legitimate software.
2. **Contain:** kill and quarantine the process; if a driver flaw is suspected, unload/blacklist the module or tighten device permissions immediately; isolate the host if an oops followed by privilege changes is seen.
3. **Eradicate:** rebuild the host if kernel compromise is plausible; remove the vulnerable driver version.
4. **Recover:** deploy the patched driver or kernel; restore normal device permissions only after validation.
5. **Lessons learned:** add a fuzzing reproducer or unit test for the bug; extend seccomp/SELinux policy to remove the reach the attacker used.

## 10. Implementation checklist

- [ ] Inventory world-accessible device nodes and drivers with user-reachable ioctls
- [ ] Review handlers for single-fetch, length checks and `capable()`
- [ ] Use overflow helpers for all size arithmetic
- [ ] Windows drivers use `IoCreateDeviceSecure`, probe and copy buffers, pass Driver Verifier
- [ ] syzkaller/kAFL with KASAN/KCOV/UBSAN running in CI
- [ ] KFENCE enabled in production kernels
- [ ] udev rules set restrictive `MODE`/`GROUP`
- [ ] Seccomp filters on services and `RuntimeDefault` for containers
- [ ] SELinux ioctl allowlists for confined domains with device access
- [ ] Negative-path unit tests per ioctl
- [ ] Alerts on SECCOMP, ioctl AVC denials and driver oopses
- [ ] Release gate: no open fuzzing crashes

## 11. References

- Linux kernel documentation: "Seccomp BPF", "Kernel Address Sanitizer (KASAN)", "KFENCE", "ioctl based interfaces" (`Documentation/driver-api/ioctl.rst`)
- syzkaller project documentation
- Microsoft Learn: "Driver security checklist", "Driver Verifier", "IoCreateDeviceSecure"
- SELinux Project: ioctl extended permissions (`allowxperm`)
- systemd.exec(5): `SystemCallFilter=`, `DevicePolicy=`
- CWE-782, CWE-20
