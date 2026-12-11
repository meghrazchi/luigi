# TLBleed

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Branch prediction / port contention channels](../03-cpu-side-channels/04-branch-prediction-port-contention-channels.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
> **Standards:** CWE-1303

## 1. Summary
TLBleed uses the Translation Lookaside Buffer, shared between hyperthreads of one core, as a timing side
channel to recover a victim thread's memory-access pattern and cryptographic keys, even when data-cache
side channels are closed. It showed that patching one microarchitectural structure at a time does not
work. The control that matters most is core isolation: disable SMT or ensure only mutually trusted code
shares a physical core, backed by access-pattern-independent crypto.

## 2. How the attack works
The Translation Lookaside Buffer (TLB), which caches virtual-to-physical address translations, is shared
between threads on a core. Its timing leaks a victim's memory-access pattern even when data-cache side
channels have been closed.

TLBleed recovered cryptographic keys by monitoring TLB set usage from a co-resident thread under SMT,
demonstrating that flushing or partitioning the data cache is not enough when the TLB remains shared. It
reinforced the lesson that core isolation matters more than patching one microarchitectural structure at
a time; OpenBSD responded by disabling SMT by default.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker thread on sibling hyperthread"] --> A2["Fill TLB sets with own translations"]
    A2 --> A3["Victim crypto accesses secret-dependent pages"]
    A3 --> A4["Attacker times TLB hits and misses"]
    A4 --> A5["Access pattern reveals key bits"]
    C1["nosmt or SMT forceoff"] -.blocks.-> A1
    C2["Core scheduling, cpuset isolated partitions, whole-core vCPU pinning"] -.blocks.-> A1
    C3["Access-pattern-independent crypto, AES-NI, bitsliced code"] -.blocks.-> A3
    C4["Keys in HSM/KMS or dedicated hosts"] -.blocks.-> A3
    D1["Detect: SMT and pinning drift, untrusted workloads on reserved cores"] -.monitors.-> C2
```

## 4. Threat model
- **Preconditions:** SMT enabled; attacker code scheduled on the sibling hyperthread of the victim's core;
  victim code has secret-dependent page-granular memory accesses.
- **Assets at risk / impact:** cryptographic keys (TLBleed demonstrated EdDSA key recovery from a
  libgcrypt implementation) and other secret-dependent access patterns. Impact: key compromise across
  process or VM boundaries.
- **Affected environments:** Intel CPUs with Hyper-Threading (as demonstrated) and potentially other SMT
  designs; multi-tenant hypervisors, shared Kubernetes nodes, CI runners.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| OS/firmware | Disable SMT (`nosmt`, `smt/control`, BIOS) where untrusted code co-resides | Prevent | P1 |
| OS scheduler | Linux core scheduling; cgroup `cpuset` isolated partitions | Prevent | P2 |
| Hypervisor | KVM vCPU pinning to whole cores; Hyper-V core scheduler | Prevent | P1 |
| Orchestration | Kubernetes static CPU manager with `full-pcpus-only` | Prevent | P2 |
| Code | Access-pattern-independent crypto (hardware AES, bitsliced, constant-time scalar mult) | Prevent | P1 |
| Architecture | HSM/KMS or dedicated hosts for key operations | Prevent | P2 |
| Monitoring | SMT state and CPU pinning drift | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Record SMT state per host (`cat /sys/devices/system/cpu/smt/active`) and classify which hosts run key
  operations alongside untrusted code.
- Review VM pinning (`virsh vcpupin <domain>`, `virsh capabilities` for sibling topology) and kubelet CPU
  manager policy per node pool.
- Inventory crypto implementations for secret-dependent memory access (table lookups, unprotected scalar
  multiplication).

### Phase 2 — Implement
1. **Disable SMT** where co-resident untrusted code is possible:
   ```bash
   # persistent: add 'nosmt' to the kernel command line, then regenerate grub.cfg
   echo off > /sys/devices/system/cpu/smt/control   # immediate, until reboot
   ```
2. **Pin trust domains to separate physical cores** using cgroup v2 cpuset partitions:
   ```bash
   # Reserve CPUs 4-7 (two full cores incl. siblings, check lscpu -e) for key service
   echo "+cpuset" > /sys/fs/cgroup/cgroup.subtree_control
   mkdir /sys/fs/cgroup/keysvc
   echo "4-7" > /sys/fs/cgroup/keysvc/cpuset.cpus
   echo "isolated" > /sys/fs/cgroup/keysvc/cpuset.cpus.partition
   echo "$KEYSVC_PID" > /sys/fs/cgroup/keysvc/cgroup.procs
   ```
   Or use Linux core scheduling cookies (`prctl(PR_SCHED_CORE, ...)`), see
   [Branch prediction / port contention channels](04-branch-prediction-port-contention-channels.md).
3. **KVM vCPU pinning to whole cores** (libvirt domain XML fragment):
   ```xml
   <vcpu placement="static">4</vcpu>
   <cputune>
     <vcpupin vcpu="0" cpuset="4"/>
     <vcpupin vcpu="1" cpuset="5"/>
     <vcpupin vcpu="2" cpuset="6"/>
     <vcpupin vcpu="3" cpuset="7"/>
   </cputune>
   ```
   CPUs 4–7 must be complete sibling sets, and no other guest may be pinned to them.
4. **Kubernetes:** static CPU manager with `full-pcpus-only: "true"`, Guaranteed QoS pods with integer CPU
   requests, and a tainted node pool for key-handling services.
5. **Crypto code free of secret-dependent memory access:** bitsliced or hardware-instruction AES,
   constant-time scalar multiplication in libsodium/BoringSSL; keep libgcrypt and similar libraries current.
6. **Highest assurance:** run sensitive key operations on dedicated hosts or in HSMs/KMS.

### Phase 3 — Roll out
- **Pilot:** one key-service pool with SMT off or isolated cpusets; measure latency and capacity.
- **Broad:** extend to all hosts where untrusted code can co-reside with key material.
- **Enforce:** configuration management asserts SMT state, cpuset partitions and VM pinning; scheduler
  policy prevents untrusted workloads on reserved cores.
- **Rollback:** remove `nosmt` / cpuset partition (`echo member > cpuset.cpus.partition`) and reboot or
  re-pin; keep risk acceptance for exceptions.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| SMT policy and boot params | Linux platform team | S |
| cpuset / core scheduling design | Platform + performance engineering | M |
| VM pinning | Virtualization team | M |
| Kubernetes node pool and CPU manager | Kubernetes platform team | M |
| Crypto library review | AppSec / crypto owners | M |

## 7. Verification and testing
- `cat /sys/devices/system/cpu/smt/active` is `0`, or core-scheduling cookies are set for sensitive tasks.
- `cat /sys/fs/cgroup/keysvc/cpuset.cpus.partition` reports `isolated` (not `isolated invalid`), and
  `cpuset.cpus.effective` matches the reserved cores.
- `virsh vcpupin <domain>` shows whole-core pinning; no other domain uses those CPUs.
- Test crypto with constant-time analysis tools such as `ctgrind` or `dudect` in CI.
- Integration test: deploy an untrusted test pod and confirm it is never scheduled on the reserved pool.

## 8. Detection and monitoring
- **Log sources:** configuration management/osquery facts, libvirt domain definitions, kubelet
  `cpu_manager_state`, Kubernetes scheduler/audit logs.
- **Signals:** SMT re-enabled on a reserved host; pinning changed; untrusted workloads landing on cores
  reserved for key-handling services.

```bash
#!/bin/sh
# Drift check run by config management on hosts tagged key-service
[ "$(cat /sys/devices/system/cpu/smt/active)" = "0" ] || echo "ALERT smt active"
p=$(cat /sys/fs/cgroup/keysvc/cpuset.cpus.partition 2>/dev/null)
[ "$p" = "isolated" ] || echo "ALERT keysvc partition=$p"
for pid in $(cat /sys/fs/cgroup/keysvc/cgroup.procs); do
  comm=$(cat /proc/$pid/comm); case "$comm" in keysvc*) ;; *) echo "ALERT foreign $comm";; esac
done
```

- **Expected false positives:** maintenance windows, hosts being rebuilt, and kernel threads that briefly
  run on isolated CPUs.

## 9. Incident response playbook
1. **Triage:** determine which untrusted workloads co-resided on reserved cores and for how long.
2. **Contain:** evict those workloads; force SMT off (`echo forceoff > /sys/devices/system/cpu/smt/control`).
3. **Eradicate:** restore cpuset/pinning configuration from source of truth; fix the automation that drifted.
4. **Recover:** rotate keys processed on the host during the exposure window if co-residency was confirmed.
5. **Lessons learned:** move remaining key operations toward HSM/KMS; add the drift case to policy checks.

## 10. Implementation checklist
- [ ] Hosts with key material and untrusted co-residents identified
- [ ] SMT disabled (`nosmt`) on those hosts, or core scheduling enforced
- [ ] cgroup cpuset isolated partitions for key services where SMT stays on
- [ ] KVM guests pinned to whole sibling cores, no overlap with other guests
- [ ] Kubernetes static CPU manager with `full-pcpus-only` on key-service pools
- [ ] Crypto libraries free of secret-dependent memory access and up to date
- [ ] HSM/KMS or dedicated hosts for highest-value keys
- [ ] Drift checks for SMT, cpusets and pinning alerting in SIEM
- [ ] Constant-time tests in CI for in-house crypto

## 11. References
- Linux kernel documentation: "Control Group v2" (cpuset controller, `cpuset.cpus.partition`) and "Core Scheduling"
- libvirt Domain XML format: CPU tuning
- Kubernetes documentation: "Control CPU Management Policies on the Node"
- OpenBSD 6.4 release notes (SMT disabled by default)
- Intel software security guidance on side channels and SMT
- MITRE CWE-1303
