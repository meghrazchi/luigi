# Branch prediction / port contention channels

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [TLBleed](../03-cpu-side-channels/06-tlbleed.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
> **Standards:** CWE-1303, CWE-385 / CVE-2018-5407 (PortSmash)

## 1. Summary
Under simultaneous multithreading (SMT, Hyper-Threading), two hardware threads on one physical core share
the branch predictor, execution ports and other units. A spy thread measuring its own timing can infer
what the victim thread is doing and leak secrets, even across VM boundaries. The control that matters
most is not letting mutually untrusted code share a physical core: disable SMT for sensitive hosts, or use
core scheduling / whole-core CPU allocation, combined with constant-time code.

## 2. How the attack works
Shared microarchitectural resources, the branch predictor and the execution ports under simultaneous
multithreading, create timing variations that a co-resident attacker measures to infer a victim thread's
behavior and leak secrets.

Under SMT, two threads on one physical core share the branch predictor, execution ports, and other units.
A spy thread that saturates specific ports and times its own throughput can tell when the victim thread
uses the same units (PortSmash), and shared predictor state leaks branch outcomes. Because the sharing is
at the physical-core level, the channel exists even between a VM and a co-resident attacker whose vCPU is
scheduled on the sibling hyperthread.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Attacker thread scheduled on sibling hyperthread"] --> A2["Saturate ports or prime predictor state"]
    A2 --> A3["Victim executes secret-dependent instructions or branches"]
    A3 --> A4["Attacker measures own throughput or branch timing"]
    A4 --> A5["Secret-dependent behavior inferred"]
    C1["nosmt, SMT off in BIOS, dedicated hosts"] -.blocks.-> A1
    C2["Core scheduling, Hyper-V core scheduler, full-pcpus-only"] -.blocks.-> A1
    C3["Microcode predictor isolation IBPB/STIBP"] -.blocks.-> A2
    C4["Constant-time, branch-free crypto"] -.blocks.-> A3
    D1["Detect: smt/active drift, kubelet policy drift"] -.monitors.-> C1
```

## 4. Threat model
- **Preconditions:** SMT enabled; attacker code (process, container or VM vCPU) can be scheduled on the
  sibling thread of the victim's core; victim executes secret-dependent branches or instruction mixes.
- **Assets at risk / impact:** private keys (PortSmash recovered keys from OpenSSL ECDSA), other secret-
  dependent computations. Impact: key compromise across process, container or VM boundaries.
- **Affected environments:** Intel Hyper-Threading and AMD SMT CPUs; hypervisors scheduling different
  tenants on sibling threads; Kubernetes nodes running mixed-trust pods; shared CI runners.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Firmware/OS | Disable SMT (`nosmt`, sysfs `smt/control`, or BIOS) on sensitive hosts | Prevent | P1 |
| OS scheduler | Linux core scheduling for mutually trusted task groups | Prevent | P2 |
| Hypervisor | Hyper-V core scheduler; whole-core vCPU pinning | Prevent | P1 |
| Orchestration | Kubernetes static CPU manager with `full-pcpus-only` | Prevent | P2 |
| Cloud | Dedicated hosts / sole-tenant nodes | Prevent | P2 |
| Hardware | Vendor microcode mitigations | Prevent | P1 |
| Code | Constant-time, branch-free crypto | Prevent | P1 |
| Monitoring | SMT state and placement drift alerts | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Collect `cat /sys/devices/system/cpu/smt/active` and `lscpu` "Thread(s) per core" for each host.
- Classify hosts: which run mixed-trust workloads (multi-tenant hypervisors, shared K8s nodes, CI) and which
  handle long-lived keys.
- Check Hyper-V hosts' scheduler type (Event ID 2 in `Microsoft-Windows-Hyper-V-Hypervisor` logs
  reports the scheduler type at boot) and the kubelet `cpuManagerPolicy` on each node pool.

### Phase 2 — Implement
1. **Disable SMT on sensitive hosts** with the `nosmt` boot parameter (or `mitigations=auto,nosmt`), or at
   runtime; alternatively disable Hyper-Threading in BIOS.
   ```bash
   echo off > /sys/devices/system/cpu/smt/control   # runtime, not persistent
   # persistent: add nosmt to GRUB_CMDLINE_LINUX and regenerate grub.cfg
   # 'forceoff' prevents re-enabling at runtime:
   echo forceoff > /sys/devices/system/cpu/smt/control
   ```
2. **Core scheduling where SMT must stay on** (Linux 5.14+, `CONFIG_SCHED_CORE`): only tasks sharing a
   cookie may run on sibling threads simultaneously.
   ```c
   #include <sys/prctl.h>
   #include <linux/prctl.h>
   /* Give this process (and children created after) its own core-scheduling cookie */
   if (prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0 /* self */,
             PR_SCHED_CORE_SCOPE_THREAD_GROUP, 0) != 0) {
       perror("PR_SCHED_CORE");
   }
   ```
3. **Hyper-V:** use the core scheduler so a VM's vCPUs never share a core with another VM:
   `bcdedit /set hypervisorschedulertype core` (reboot required).
4. **KVM/libvirt:** pin vCPUs of a sensitive guest to both siblings of the same physical cores (see
   `<cputune>` / `vcpupin` in libvirt domain XML) and keep other guests off those cores.
5. **Kubernetes:** Guaranteed pods get whole physical cores:
   ```yaml
   # KubeletConfiguration
   cpuManagerPolicy: static
   cpuManagerPolicyOptions:
     full-pcpus-only: "true"
   reservedSystemCPUs: "0-1"
   ```
   Changing the CPU manager policy requires draining the node and removing
   `/var/lib/kubelet/cpu_manager_state` before restarting kubelet. Run sensitive pods with integer CPU
   requests equal to limits, in a dedicated node pool with taints.
6. **Cloud:** use dedicated hosts/instances (AWS Dedicated Hosts, Azure Dedicated Host, GCP sole-tenant nodes)
   for high-sensitivity workloads.
7. **Microcode and code:** apply vendor microcode; use constant-time crypto (see
   [Cache timing attacks](03-cache-timing-attacks-flush-reload-prime-probe.md)).

### Phase 3 — Roll out
- **Pilot:** disable SMT on one sensitive pool; measure throughput loss (often 10–30% on parallel workloads)
  and resize capacity.
- **Broad:** roll to all key-handling and multi-tenant hosts; migrate K8s node pools by draining one node at a time.
- **Enforce:** configuration management asserts SMT state and kubelet policy; admission policy keeps
  untrusted workloads off dedicated node pools (taints/tolerations, node affinity).
- **Rollback:** remove `nosmt` and reboot, or restore previous kubelet config after drain; document any
  exception with risk acceptance.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Host classification and SMT policy | Security architecture | S |
| Boot parameter / BIOS changes | Linux / hardware operations | S |
| Hyper-V and KVM scheduler/pinning | Virtualization team | M |
| Kubelet CPU manager and node pools | Kubernetes platform team | M |
| Capacity planning for SMT loss | SRE / capacity planning | M |

## 7. Verification and testing
- `cat /sys/devices/system/cpu/smt/active` returns `0` and `lscpu` shows "Thread(s) per core: 1".
- `cat /sys/devices/system/cpu/smt/control` shows `off` or `forceoff`.
- Kubernetes: inspect `/var/lib/kubelet/cpu_manager_state` to confirm `policyName: static` and exclusive
  CPU assignment for Guaranteed pods; confirm assigned CPUs are full sibling pairs (`lscpu -e` CORE column).
- Hyper-V: check the hypervisor boot event for scheduler type "Core".
- libvirt: `virsh vcpupin <domain>` shows the intended whole-core pinning.
- Integration test: a test task with a different core-scheduling cookie never co-runs on the sibling
  (verify with scheduler tracing in a lab).

## 8. Detection and monitoring
- **Log sources:** configuration management/osquery facts, kubelet config, Kubernetes scheduler events and
  audit logs, Hyper-V hypervisor event logs.
- **Signals:** a host tagged sensitive reports `smt/active=1`; kubelet policy reverts to `none`; untrusted
  workloads scheduled onto a dedicated node pool.

```kql
// Kubernetes audit: pods bound to the dedicated pool by non-approved namespaces
KubeAudit
| where Verb == "create" and ObjectRef_Resource == "pods" and ObjectRef_Subresource == "binding"
| extend node = tostring(RequestObject.target.name)
| where node startswith "sensitive-pool-"
| where ObjectRef_Namespace !in ("payments", "kms")
| project TimeGenerated, ObjectRef_Namespace, ObjectRef_Name, node, User_Username
```
(Table and column names depend on how audit logs are ingested; adapt to your schema.)

- **Expected false positives:** DaemonSets (logging, CNI) on dedicated nodes; maintenance windows where
  hosts are rebuilt before configuration applies.

## 9. Incident response playbook
1. **Triage:** determine how long the sensitive host/pool ran with SMT on or mixed-trust placement, and
   which workloads co-resided.
2. **Contain:** evict untrusted pods/VMs from the host; apply `echo forceoff > .../smt/control` immediately.
3. **Eradicate:** fix the drift source (image, BIOS profile, kubelet config, taints) and redeploy.
4. **Recover:** rotate keys handled on the host during the exposure window if untrusted co-residency is confirmed.
5. **Lessons learned:** add the drifted setting to policy-as-code checks.

## 10. Implementation checklist
- [ ] Sensitive and multi-tenant hosts identified and tagged
- [ ] SMT disabled (`nosmt`/`forceoff` or BIOS) on tagged hosts
- [ ] Core scheduling used where SMT must remain enabled
- [ ] Hyper-V hosts on core scheduler; KVM guests pinned to whole cores
- [ ] Kubelet `cpuManagerPolicy: static` with `full-pcpus-only` on sensitive node pools
- [ ] Taints and admission policy keep untrusted workloads off dedicated pools
- [ ] Dedicated hosts / sole-tenant nodes for highest-sensitivity cloud workloads
- [ ] Microcode current; constant-time crypto in use
- [ ] Drift alerts on SMT state, kubelet policy and pool placement
- [ ] Capacity plan accounts for SMT-off throughput

## 11. References
- Linux kernel documentation: "Core Scheduling" (admin-guide/hw-vuln/core-scheduling) and SMT control in hw-vuln docs
- Kubernetes documentation: "Control CPU Management Policies on the Node"
- Microsoft: "Manage Hyper-V hypervisor scheduler types"
- libvirt Domain XML format: CPU tuning
- AWS Dedicated Hosts, Azure Dedicated Host, Google Cloud sole-tenant nodes documentation
- MITRE CWE-1303
