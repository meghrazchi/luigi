# eBPF abuse

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md), [Container escape](07-container-escape.md), [Rootkit](../11-malware-endpoint/04-rootkit.md), [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** MITRE ATT&CK T1068 (Exploitation for Privilege Escalation), T1014 (Rootkit)

## 1. Summary

eBPF lets user space load small programs that run inside the kernel for networking, observability and security, with a verifier that must prove each program safe. Verifier bugs have turned unprivileged eBPF into kernel read/write and root, and even without a bug, broad eBPF access lets a privileged attacker hide activity or tamper with traffic from inside the kernel. The control that matters most is **disabling unprivileged eBPF** (`kernel.unprivileged_bpf_disabled=1`) and tightly limiting `CAP_BPF`/`CAP_SYS_ADMIN` to approved agents, with an inventory of loaded programs.

## 2. How the attack works

eBPF lets userspace load small programs that run inside the kernel for networking, observability and security. A flaw in the verifier that is supposed to prove each program safe — or simply overly broad access to eBPF — lets an attacker run crafted bytecode with kernel reach.

Verifier bugs have allowed out-of-bounds kernel reads and writes from unprivileged eBPF, turning a logic error in static analysis into kernel privilege escalation; and even without a verifier bug, broad eBPF access greatly expands attack surface. eBPF is powerful precisely because it is designed to touch kernel internals, so the trust placed in the verifier is high.

Two distinct risks:

- **Unprivileged loading + verifier bug** — a normal user (or container process) loads a program the verifier wrongly accepts, gaining kernel memory access.
- **Privileged misuse** — an attacker who already holds `CAP_BPF`/`CAP_SYS_ADMIN` (for example via an over-privileged container or agent) attaches programs to hooks to hide processes, intercept data or alter network traffic, functioning as a rootkit.

The JIT is also a concern: JIT-emitted code with attacker-influenced constants was historically usable as a gadget source, which constant blinding counters.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Local user or container process"] --> A2["Calls bpf to load program"]
  A2 --> A3["Verifier accepts unsafe program"]
  A3 --> A4["Out-of-bounds kernel read or write"]
  A4 --> A5["Root or kernel rootkit hooks"]
  B1["Attacker with CAP_BPF or CAP_SYS_ADMIN"] --> B2["Attaches program to kprobe, tracepoint or XDP"]
  B2 --> A5

  C1["unprivileged_bpf_disabled=1"] -.blocks.-> A2
  C2["Container default seccomp blocks bpf"] -.blocks.-> A2
  C3["Kernel patching for verifier fixes"] -.blocks.-> A3
  C4["bpf_jit_harden=2, JIT_ALWAYS_ON"] -.blocks.-> A4
  C5["Capability minimization, BPF tokens"] -.blocks.-> B1
  C6["SELinux bpf class or BPF-LSM policy"] -.blocks.-> B2

  D1["Detect: auditd bpf syscall, type=BPF op=LOAD"] -.observes.-> A2
  D2["Detect: bpftool prog list diff vs inventory"] -.observes.-> B2
```

## 4. Threat model

- **Preconditions:** Unprivileged eBPF enabled and a verifier bug in the running kernel; or a process holding `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN` (privileged containers, misconfigured agents); container seccomp profile that permits `bpf()`.
- **Assets at risk / impact:** Kernel privilege escalation; stealthy persistence and process/network hiding; interception of data passing through syscalls or sockets; tampering with security tooling that itself relies on eBPF.
- **Affected environments:** Linux hosts with eBPF-enabled kernels — Kubernetes nodes (CNI and observability agents use eBPF heavily), cloud VMs, developer workstations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| sysctl | `kernel.unprivileged_bpf_disabled=1` (or `2`) | Prevent | P1 |
| Kernel build | `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y` | Prevent | P1 |
| sysctl | `net.core.bpf_jit_harden=2` | Prevent | P2 |
| Patch | Kernel updates for verifier CVEs | Prevent | P1 |
| Privilege | Grant `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN` only to approved agents; BPF tokens (6.9+) for scoped delegation | Prevent | P1 |
| MAC | SELinux `bpf` class (`map_create`, `prog_load`, `prog_run`) or BPF-LSM policy | Prevent | P2 |
| Containers | Runtime default seccomp blocks `bpf()`; no privileged containers | Prevent | P1 |
| Inventory | Approved list of loaded programs; `bpftool` diffs | Detect | P2 |
| Monitoring | auditd on `bpf`, kernel BPF audit records, Tetragon/Falco/EDR | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Check current state: `sysctl kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden net.core.bpf_jit_enable`.
- Check build config: `grep -E 'BPF_UNPRIV_DEFAULT_OFF|BPF_JIT_ALWAYS_ON|BPF_LSM' /boot/config-$(uname -r)`.
- Inventory legitimate eBPF users: CNI (for example Cilium), observability agents, security agents, profilers. Record their binaries and expected program types.
- Baseline loaded programs per host role: `bpftool prog list` and `bpftool map list`.
- Find workloads with excessive capabilities: privileged pods, pods with `CAP_SYS_ADMIN`/`CAP_BPF`, hosts where users have broad sudo.

### Phase 2 — Implement

1. **Disable unprivileged eBPF.** Value `1` cannot be turned back on without a reboot; `2` lets an admin re-enable it. Build kernels with `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`.
2. **Harden the JIT** with constant blinding for all users, and keep `CONFIG_BPF_JIT_ALWAYS_ON=y` so the interpreter can't be used as a gadget.

```ini
# /etc/sysctl.d/90-bpf.conf
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
```

3. **Minimize capabilities.** Grant `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN` only to the specific observability or networking agents that need them, never to general workloads. Where available, use BPF tokens (kernel 6.9+) for scoped delegation to containers.

```yaml
# Kubernetes: general workloads never get BPF-related capabilities
securityContext:
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
```

4. **Agent services:** grant only what is needed via systemd rather than running as unrestricted root.

```ini
[Service]
User=obs-agent
AmbientCapabilities=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
NoNewPrivileges=yes
```

5. **MAC policy on BPF operations:** SELinux `bpf` class permissions (`map_create`, `map_read`, `map_write`, `prog_load`, `prog_run`) allowed only for agent domains, or a BPF-LSM policy (requires `CONFIG_BPF_LSM` and `lsm=...,bpf` on the command line). Keep the container runtime's default seccomp profile, which blocks `bpf()` for unprivileged containers.
6. **Admission policy:** use Kyverno/Gatekeeper to deny pods adding `BPF`, `PERFMON` or `SYS_ADMIN` capabilities except in the namespaces of approved agents.
7. **Patch** kernels promptly; verifier fixes are frequent.

### Phase 3 — Roll out

- **Pilot:** apply sysctls on a node pool; confirm CNI, monitoring and security agents still function (they run privileged and are unaffected by the unprivileged setting).
- **Broad:** roll out the sysctl via configuration management and node images; add admission policies in audit mode, then enforce.
- **Enforce:** treat any new program not in the inventory as an alert; block capability grants by policy.
- **Compatibility risks:** developer tools that relied on unprivileged socket filters, some profilers; `bpf_jit_harden=2` has small performance cost for heavy XDP workloads.
- **Rollback:** with value `2`, `sysctl -w kernel.unprivileged_bpf_disabled=0` re-enables without reboot; with `1`, remove the drop-in and reboot.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| sysctl and kernel config | OS / platform engineering | S |
| Agent capability minimization | Platform / observability teams | M |
| Admission policies | Kubernetes platform team | S |
| SELinux/BPF-LSM policy | Security engineering | M |
| Program inventory and detection | Detection engineering | M |

## 7. Verification and testing

- `sysctl kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden` returns hardened values.
- As an unprivileged test user on a lab host, a `bpf()` program-load attempt using a benign test program fails with `EPERM`.
- `bpftool prog list` and `bpftool map list` match the approved inventory for the host role.
- Admission test in CI: a pod requesting `CAP_BPF` or `SYS_ADMIN` outside approved namespaces is rejected.
- `grep Seccomp /proc/<container-pid>/status` shows `2` for workloads.
- Vulnerability scanner confirms kernel is patched for known verifier CVEs.

## 8. Detection and monitoring

**Log sources:** auditd, kernel BPF audit records (type=BPF with op=LOAD/UNLOAD), Tetragon, Falco, EDR, scheduled `bpftool` inventory job.

```text
# /etc/audit/rules.d/60-bpf.rules
-a always,exit -F arch=b64 -S bpf -k bpf
# SIEM alert condition:
#   (key="bpf" OR type="BPF" op="LOAD")
#   AND exe NOT IN (approved agent binaries list)
#   -> high severity
```

**Key signals:** program loads by unexpected processes or users, program types unusual for the host (for example kprobes attached by a web server process), new programs appearing in the periodic `bpftool prog list` diff, programs pinned in `/sys/fs/bpf` by unknown owners.

**Expected false positives:** agent upgrades loading new program versions, systemd itself (it loads BPF programs for cgroup device and IP filtering), developers running tracing tools on approved hosts.

## 9. Incident response playbook

1. **Triage:** identify the loading process, its parent and user; list the program (`bpftool prog show id <id>`) and its attach points (`bpftool perf`, `bpftool net`, `bpftool cgroup tree`).
2. **Contain:** isolate the host; preserve `bpftool` output and pinned objects as evidence before changes; kill the loader process.
3. **Eradicate:** treat unexplained kernel-attached programs as rootkit indicators — rebuild the host from a trusted image rather than detaching programs in place; investigate how the attacker obtained the required capability.
4. **Recover:** redeploy with hardened sysctls and capability policies; rotate secrets that may have been intercepted.
5. **Lessons learned:** update the approved program inventory, admission policies and capability grants; add detections for the specific attach type used.

## 10. Implementation checklist

- [ ] `kernel.unprivileged_bpf_disabled=1` (or `2`) fleet-wide
- [ ] `net.core.bpf_jit_harden=2`
- [ ] Kernels built with `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y` and `CONFIG_BPF_JIT_ALWAYS_ON=y`
- [ ] Inventory of approved eBPF agents and program types per role
- [ ] Capabilities limited to approved agents via systemd/Kubernetes
- [ ] Admission policy blocks `BPF`/`PERFMON`/`SYS_ADMIN` capabilities by default
- [ ] Container default seccomp profiles enforced
- [ ] SELinux `bpf` class or BPF-LSM policy in place where supported
- [ ] auditd `bpf` rule and SIEM alert on unapproved loaders
- [ ] Periodic `bpftool` inventory diff
- [ ] Kernel patch SLA covers verifier CVEs
- [ ] IR runbook covers eBPF rootkit evidence collection

## 11. References

- Linux kernel documentation: "BPF Documentation", sysctl `unprivileged_bpf_disabled` and `bpf_jit_harden` entries
- bpftool(8) man page
- Linux kernel documentation: "LSM BPF Programs"
- SELinux Project documentation: `bpf` object class permissions
- Kubernetes documentation: Pod Security Standards and seccomp
- Cilium Tetragon and Falco project documentation
