# Kernel buffer overflows and use-after-free

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Use-after-free (UAF)](../01-memory-corruption/03-use-after-free-uaf.md), [Heap overflow](../01-memory-corruption/02-heap-overflow.md), [Heap grooming / feng shui](../02-exploitation-techniques/06-heap-grooming-feng-shui.md), [Syscall / IOCTL fuzzing and abuse](03-syscall-ioctl-fuzzing-and-abuse.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-787 (Out-of-bounds Write), CWE-416 (Use After Free), CWE-119 / MITRE ATT&CK T1068 (Exploitation for Privilege Escalation) / CAPEC-100 (Overflow Buffers)

## 1. Summary

Kernel buffer overflows and use-after-free bugs are the same memory-corruption classes found in user space, but they occur inside the component that enforces every security boundary on the host. A single reachable bug lets an unprivileged process become root or disable security modules, turning any local foothold (a web shell, a compromised container) into full system compromise. The control that matters most is **fast kernel patching (including live patching)**, backed by a hardened kernel build and a reduced reachable attack surface so that unpatched bugs are harder to reach and exploit.

## 2. How the attack works

The same memory-corruption bug classes described earlier occur in kernel code. Because the kernel is the enforcement boundary itself, corrupting its memory lets an attacker escalate from an unprivileged process to kernel-level control, bypassing all user-space protections.

Kernel heap exploitation targets the slab/slub caches. A favorite technique is to free a victim object and reclaim its slot with a controllable object of the same cache size (heap spraying with structures such as `msg_msg` or pipe buffers), then drive a corrupted function pointer or list operation. The payoff is usually to overwrite the current process's credentials structure to grant root, or to flip a flag that disables a security module. A userspace-only foothold becomes full system compromise, which is why kernel bugs command the highest exploit prices.

Stages, conceptually:

1. **Reach** — the attacker needs a code path to the buggy subsystem (a syscall, ioctl, socket family, filesystem, or namespace-gated feature).
2. **Trigger** — the bug corrupts adjacent slab memory or leaves a dangling pointer.
3. **Shape** — the heap is groomed so a controlled object occupies the freed or overflowed slot.
4. **Leak** — a kernel pointer is disclosed to defeat KASLR.
5. **Hijack** — a function pointer or list operation is redirected.
6. **Escalate** — credentials are overwritten or a security flag is cleared.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Unprivileged local process"] --> A2["Reach vulnerable subsystem"]
  A2 --> A3["Trigger overflow or UAF in slab cache"]
  A3 --> A4["Groom heap to reclaim freed slot"]
  A4 --> A5["Leak kernel pointer to defeat KASLR"]
  A5 --> A6["Hijack function pointer or list op"]
  A6 --> A7["Overwrite creds - root"]

  C1["Seccomp, userns restriction, module blacklist"] -.blocks.-> A2
  C2["Patching and live patching"] -.blocks.-> A3
  C3["Freelist hardening, random kmalloc caches, slab_nomerge"] -.blocks.-> A4
  C4["kptr_restrict, dmesg_restrict, KASLR"] -.blocks.-> A5
  C5["CFI, SMEP, SMAP, LIST_HARDENED"] -.blocks.-> A6
  C6["init_on_free, BUG_ON_DATA_CORRUPTION, panic_on_oops"] -.blocks.-> A6

  D1["Detect: Oops, BUG, usercopy, SLUB reports"] -.observes.-> A3
  D2["Detect: UID becomes 0 outside setuid or sudo"] -.observes.-> A7
```

## 4. Threat model

- **Preconditions:** Code execution as any local user or inside a container; a reachable vulnerable kernel path (often exposed via unprivileged user namespaces, unusual socket families, or loadable filesystem/network modules); an unpatched kernel.
- **Assets at risk / impact:** Full host compromise (root, kernel code execution), disabling of LSMs (SELinux/AppArmor) and EDR, credential theft from memory, container-to-host escape and therefore all co-tenant workloads, persistence via rootkits.
- **Affected environments:** Linux servers, desktops, Android, container hosts and Kubernetes nodes; equivalent bug classes exist in Windows (pool corruption) and macOS/XNU kernels. Multi-tenant hosts and CI runners are highest risk.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch management | Prompt kernel updates plus live patching (kpatch, Canonical Livepatch, SUSE Live Patching) | Prevent | P1 |
| Kernel build | KSPP options: `CONFIG_RANDOMIZE_BASE`, `CONFIG_STACKPROTECTOR_STRONG`, `CONFIG_HARDENED_USERCOPY`, slab freelist hardening, `CONFIG_CFI_CLANG` | Prevent | P1 |
| Boot parameters | `init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on` | Prevent | P2 |
| Attack surface | Restrict unprivileged user namespaces, blacklist unused modules, `kernel.modules_disabled=1` | Prevent | P1 |
| Info-leak controls | `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.perf_event_paranoid=2` | Prevent | P2 |
| Service sandboxing | systemd `SystemCallFilter=`, `ProtectKernelModules=`, `RestrictNamespaces=`; container seccomp | Prevent | P1 |
| Crash policy | `kernel.panic_on_oops=1`, `CONFIG_BUG_ON_DATA_CORRUPTION` | Prevent/Respond | P2 |
| Logging | Kernel log forwarding to SIEM with Oops/BUG/usercopy alerting | Detect | P1 |
| EDR / auditd | Detect UID transitions to 0 outside sanctioned paths | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory kernel versions across the fleet (`uname -r`, CMDB, or config-management facts) and map them to distro security trackers for open kernel CVEs.
- Collect `/boot/config-$(uname -r)`, `/proc/cmdline` and relevant sysctls; run `kernel-hardening-checker` against each to produce a gap list.
- Identify hosts that run untrusted code (container hosts, CI runners, shared shell hosts) — these get the strictest profile.
- List loaded modules (`lsmod`) and compare against what each role actually needs.
- Check whether unprivileged user namespaces are enabled (`sysctl user.max_user_namespaces`, and on Ubuntu `kernel.apparmor_restrict_unprivileged_userns`).
- Confirm live patching is available under your support contracts.

### Phase 2 — Implement

1. **Build or select hardened kernels** with the KSPP options:
   - `CONFIG_RANDOMIZE_BASE`, `CONFIG_STACKPROTECTOR_STRONG`, `CONFIG_HARDENED_USERCOPY`
   - `CONFIG_SLAB_FREELIST_RANDOM`, `CONFIG_SLAB_FREELIST_HARDENED`, `CONFIG_RANDOM_KMALLOC_CACHES`
   - `CONFIG_INIT_ON_ALLOC_DEFAULT_ON`, `CONFIG_LIST_HARDENED`, `CONFIG_BUG_ON_DATA_CORRUPTION`
   - `CONFIG_CFI_CLANG` (when building with Clang)
2. **Set boot parameters.** SMEP and SMAP are on automatically when the CPU supports them; never add `nosmep`/`nosmap`.

```bash
# Debian/Ubuntu example: append hardening parameters, then regenerate GRUB config
sudo sed -i 's/^GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on"/' /etc/default/grub
sudo update-grub
# RHEL/Fedora equivalent
sudo grubby --update-kernel=ALL --args="init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on"
```

3. **Apply sysctl hardening:**

```ini
# /etc/sysctl.d/90-kernel-hardening.conf
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.unprivileged_bpf_disabled = 1
vm.unprivileged_userfaultfd = 0
kernel.panic_on_oops = 1
kernel.perf_event_paranoid = 2
```

4. **Shrink the reachable surface:**
   - Disable unprivileged user namespaces where not needed (`user.max_user_namespaces=0`, or Ubuntu's AppArmor userns restriction).
   - Blacklist unused filesystem and network modules in `/etc/modprobe.d/`.
   - Set `kernel.modules_disabled=1` after boot on fixed-function hosts (one-way until reboot).

```text
# /etc/modprobe.d/90-attack-surface.conf  (adjust per role)
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install udf /bin/false
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
```

5. **Patch quickly** with live patching (kpatch, Canonical Livepatch, kGraft/SUSE Live Patching) and subscribe to distro kernel security trackers; define an SLA (for example 72 hours for actively exploited local privilege escalation bugs).
6. **Confine services** with systemd sandboxing and container seccomp:

```ini
# /etc/systemd/system/myapp.service.d/hardening.conf
[Service]
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictNamespaces=yes
NoNewPrivileges=yes
LockPersonality=yes
```

### Phase 3 — Roll out

- **Pilot:** apply boot parameters and sysctls to a canary group per role for one to two weeks; `init_on_free=1` costs a few percent of CPU on allocation-heavy workloads, so measure.
- **Broad:** roll out via configuration management (Ansible/Puppet/Salt) by role; module blacklists are role-specific.
- **Enforce:** add compliance checks in CI for golden images, and gate image promotion on `kernel-hardening-checker` results.
- **Compatibility risks:** disabling user namespaces breaks rootless containers, some browsers' sandboxes and Flatpak; `kernel.modules_disabled=1` blocks hot-plugging new hardware; `panic_on_oops=1` converts recoverable faults into reboots (ensure HA).
- **Rollback:** remove the sysctl drop-in or boot argument and reboot; keep the previous kernel entry in the bootloader.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Hardened kernel config / image | Platform / OS engineering | M |
| Boot params and sysctl rollout | SRE / config management | S |
| Live patching enablement and SLA | Vulnerability management | M |
| systemd and seccomp sandboxing per service | Service owners with security engineering | M |
| SIEM alerting on kernel faults | Detection engineering | S |

## 7. Verification and testing

- Run `kernel-hardening-checker -c /boot/config-$(uname -r) -l /proc/cmdline -s <(sysctl -a)` and track the failing items to zero for each role.
- Confirm CPU features: `grep -wo -e smep -e smap /proc/cpuinfo | sort -u` must return both.
- Confirm sysctls: `sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.panic_on_oops kernel.unprivileged_bpf_disabled`.
- Confirm a service's sandbox with `systemd-analyze security <unit>` (exposure score should drop) and `grep Seccomp /proc/<pid>/status` (value `2`).
- Confirm live patch status (`kpatch list`, `canonical-livepatch status`).
- Run a CIS/OpenSCAP or Lynis audit as part of image CI.
- Authorized, in-scope only: in a lab, run the kernel self-tests for hardening (for example LKDTM on a test kernel) to confirm that the configured protections trap as expected.

## 8. Detection and monitoring

**Log sources:** kernel ring buffer via journald/rsyslog, auditd, EDR process telemetry, live-patch agent status.

**Key signals:** "BUG:", "Oops", "general protection fault", "usercopy: Kernel memory exposure attempt detected", SLUB corruption reports ("Freepointer corrupt", "Redzone overwritten"), processes whose UID becomes 0 without passing through setuid or sudo.

```yaml
title: Kernel memory corruption indicators
logsource:
  product: linux
  service: syslog
detection:
  keywords:
    - 'BUG: KASAN'
    - 'general protection fault'
    - 'usercopy: Kernel memory exposure attempt detected'
    - 'Oops:'
    - 'SLUB'
    - 'list_add corruption'
    - 'list_del corruption'
  condition: keywords
level: high
```

**Expected false positives:** buggy out-of-tree drivers (GPU, storage HBA) producing Oops messages, hardware memory errors (correlate with EDAC/MCE logs), and test kernels with KASAN enabled.

## 9. Incident response playbook

1. **Triage:** pull the full kernel log around the event; identify the faulting subsystem and the process (comm/PID/UID) in the oops; check if that process is attacker-reachable (web worker, container).
2. **Contain:** isolate the host from the network; cordon and drain if it is a Kubernetes node; preserve memory (if your IR tooling supports it) before reboot.
3. **Eradicate:** treat the host as fully compromised if privilege escalation is suspected — rebuild from a known-good image rather than cleaning; rotate credentials, tokens and keys present on the host.
4. **Recover:** redeploy with a patched kernel or applied live patch; verify hardening with `kernel-hardening-checker`; re-enable workloads gradually.
5. **Lessons learned:** determine how the subsystem was reachable and remove that reach fleet-wide (module blacklist, namespace restriction, seccomp); shorten patch SLA if the window was the cause.

## 10. Implementation checklist

- [ ] Fleet kernel inventory mapped to open kernel CVEs
- [ ] Hardened kernel config with KSPP options for each role
- [ ] Boot parameters `init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on` applied
- [ ] `/etc/sysctl.d/90-kernel-hardening.conf` deployed
- [ ] Unprivileged user namespaces restricted where not needed
- [ ] Unused filesystem and network modules blacklisted
- [ ] `kernel.modules_disabled=1` on fixed-function hosts
- [ ] Live patching enabled with a defined patch SLA
- [ ] systemd sandboxing and container seccomp profiles applied
- [ ] `kernel-hardening-checker` and CIS/OpenSCAP checks in image CI
- [ ] SIEM alerts for Oops/BUG/usercopy/SLUB messages
- [ ] UID-to-0 anomaly detection in auditd/EDR
- [ ] IR runbook for suspected kernel exploitation tested

## 11. References

- Kernel Self Protection Project (KSPP) recommended settings
- Linux kernel documentation: "Kernel Self-Protection" and sysctl documentation (`Documentation/admin-guide/sysctl/kernel.rst`)
- kernel-hardening-checker project documentation
- CIS Distribution Independent Linux / distro-specific CIS Benchmarks
- systemd.exec(5) man page (sandboxing options)
- MITRE ATT&CK T1068; CWE-416, CWE-787
