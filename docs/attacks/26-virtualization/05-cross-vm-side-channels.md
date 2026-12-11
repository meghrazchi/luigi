# Cross-VM side channels

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Spectre and Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Cache timing attacks: Flush+Reload and Prime+Probe](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Rowhammer](../03-cpu-side-channels/02-rowhammer.md), [VM escape](../26-virtualization/01-vm-escape.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md)
> **Standards:** CWE-1303 Non-Transparent Sharing of Microarchitectural Resources / CWE-203 Observable Discrepancy

## 1. Summary

Cross-VM side channels let code in one virtual machine infer secrets (cryptographic keys, memory contents, activity patterns) from another VM on the same physical host by observing shared hardware: caches, simultaneous multithreading (SMT) siblings, deduplicated memory pages, branch predictors and DRAM. The hypervisor enforces logical isolation, but the CPU microarchitecture is still shared. The control that matters most is keeping mutually untrusted tenants off shared physical cores and shared memory pages, using a side-channel-aware scheduler or SMT off, no inter-VM page sharing, and current microcode and hypervisor patches. For high-value workloads, add dedicated hosts.

## 2. How the attack works

Virtualization multiplexes many guests onto one CPU package and one pool of DRAM. Each guest has its own address space, but the hardware they run on keeps state that persists across context switches and is shared between logical CPUs. A co-resident attacker VM measures timing or contention on that shared state and correlates it with a victim's secret-dependent behaviour.

In depth:
- **Co-residency.** The attacker first needs to share a host with the target. In public clouds this used to be probed through network and placement heuristics. In private clouds it is often trivial because a less-trusted VM (a test box, a partner appliance) shares a cluster with sensitive workloads.
- **Last-level cache channels.** Prime+Probe on the shared L3 cache works across cores without shared memory. Flush+Reload is far more precise but needs shared physical pages, which memory deduplication provides.
- **Memory deduplication.** VMware Transparent Page Sharing (TPS) and Linux Kernel Samepage Merging (KSM) merge identical pages across VMs. This creates shared pages that leak through Flush+Reload and copy-on-write timing, and it has been combined with Rowhammer (the "Flip Feng Shui" research) to corrupt another VM's pages.
- **SMT sibling channels.** Two VMs scheduled on hyperthreads of the same core share L1/L2 caches, fill buffers, execution ports and the TLB. L1 Terminal Fault (L1TF / Foreshadow-VMM, CVE-2018-3646) and Microarchitectural Data Sampling (MDS) can leak data across sibling threads, so per-core isolation matters, not only flushing on VM entry.
- **Transient execution.** Spectre-class variants (for example branch target injection) can cross the guest-to-host and guest-to-guest boundary when mitigations are missing.
- **Other shared resources.** Port contention, TLB behaviour (TLBleed), power and frequency effects (Hertzbleed) and DRAM row buffers give lower-bandwidth channels.

Real-world exploitation against well-patched clouds is rare and noisy, but research has repeatedly extracted keys across VMs in lab conditions. The risk is highest in private clusters that mix trust levels, run old microcode, or have re-enabled inter-VM TPS for memory density.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a guest VM"] --> B["Achieves co-residency with victim VM"]
    B --> C["Shares core, cache or deduplicated pages"]
    C --> D["Measures timing or contention"]
    D --> E["Infers keys or memory contents"]
    P1["Placement policy and dedicated hosts"] -.blocks.-> B
    P2["SCA scheduler, Hyper-V core scheduler or nosmt"] -.blocks.-> C
    P3["TPS salting and KSM off"] -.blocks.-> C
    P4["Microcode and hypervisor patches"] -.blocks.-> D
    P5["Constant-time crypto in guests"] -.blocks.-> E
    C --> M1["Mitigation drift scan alerts"]
    D --> M2["Host perf counter anomaly"]
```

## 4. Threat model

- **Preconditions:** attacker code runs in a VM (or container in a VM) on the same physical host as the victim; vulnerable or unmitigated CPU; SMT siblings, deduplicated pages or caches shared across trust boundaries; the victim runs secret-dependent code (non-constant-time crypto, lookups indexed by secrets).
- **Assets at risk / impact:** private keys and session keys, password hashes, memory contents of co-resident VMs and the hypervisor; mostly confidentiality impact, with integrity risk where Rowhammer is combined with deduplication.
- **Affected environments:** VMware ESXi, Microsoft Hyper-V, KVM/QEMU (including OpenStack, Proxmox), Xen; multi-tenant private clouds, VDI farms, hosting providers; public cloud shared tenancy (providers mitigate at their layer, customers control placement and guest code).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware | Current CPU microcode and BIOS/firmware | Prevent | P1 |
| Hypervisor | Patch ESXi / Hyper-V / KVM / Xen for transient-execution CVEs | Prevent | P1 |
| Scheduler | ESXi SCA (`hyperthreadingMitigation`), Hyper-V core scheduler, Linux `nosmt` or core scheduling | Prevent | P1 |
| Memory | Inter-VM TPS off (`Mem.ShareForceSalting` = 2), KSM off on multi-tenant KVM hosts | Prevent | P1 |
| Placement | Separate clusters or dedicated hosts per trust zone, anti-affinity rules | Prevent | P2 |
| Guest | Constant-time crypto libraries, guest OS mitigations enabled | Prevent | P2 |
| Monitoring | Continuous scan of mitigation state and drift | Detect | P2 |
| Response | Workload migration and host isolation runbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory CPU models, microcode versions and BIOS versions per host; map them to vendor advisories (Intel, AMD, Arm) for L1TF, MDS, TAA, MMIO stale data, Retbleed and similar.
- For ESXi: read `Mem.ShareForceSalting`, `VMkernel.Boot.hyperthreadingMitigation` and `VMkernel.Boot.hyperthreadingMitigationIntraVM` on every host, and look for VMs with `sched.mem.pshare.salt` set to a shared value.
- For Hyper-V: confirm the hypervisor scheduler type (core is the default from Windows Server 2019) and the per-VM SMT setting.
- For KVM/Linux: read `/sys/devices/system/cpu/vulnerabilities/*`, `/sys/devices/system/cpu/smt/control` and `/sys/kernel/mm/ksm/run`.
- Map trust zones: which clusters mix internet-facing, partner, test and high-sensitivity VMs on the same hosts.

### Phase 2 — Implement

1. **Patch the stack.** Apply CPU microcode through BIOS updates or OS microcode packages, then hypervisor patches; reboot is required for most microcode and boot options.
2. **ESXi side-channel-aware scheduler.** Enable SCA so vCPUs of different VMs never share a core's hyperthreads. On ESXi 6.7 U2 and later, SCAv2 (intra-VM sharing allowed) recovers some performance.

```bash
# ESXi shell: enable SCA (takes effect after reboot)
esxcli system settings kernel set -s hyperthreadingMitigation -v TRUE
# SCAv2: allow sibling sharing only within the same VM
esxcli system settings kernel set -s hyperthreadingMitigationIntraVM -v FALSE
# Verify configured values
esxcli system settings kernel list -o hyperthreadingMitigation
# Keep inter-VM Transparent Page Sharing disabled (2 = per-VM salt)
esxcli system settings advanced set -o /Mem/ShareForceSalting -i 2
esxcli system settings advanced list -o /Mem/ShareForceSalting
```

3. **Hyper-V core scheduler.** Ensure the core scheduler is active so a VM's virtual processors are mapped to whole cores and never share a core with another VM.

```powershell
# Set the core scheduler (default on Server 2019+), reboot required
bcdedit /set hypervisorschedulertype core
# Expose SMT to guests consistently (1 = no SMT, 2 = SMT pairs)
Set-VMProcessor -VMName "app01" -HwThreadCountPerCore 1
Get-VMProcessor -VMName * | Select-Object VMName, HwThreadCountPerCore
# Scheduler type is logged at boot: System log, Hyper-V-Hypervisor event ID 2
Get-WinEvent -FilterHashtable @{LogName='System';
  ProviderName='Microsoft-Windows-Hyper-V-Hypervisor'; Id=2} -MaxEvents 5 |
  Select-Object TimeCreated, Message
```

4. **KVM / Linux hosts.** Disable SMT on hosts that mix tenants (or use core scheduling on Linux 5.14+ with a scheduler integration), turn off KSM, and force L1D flushing on VM entry.

```bash
# /etc/default/grub on multi-tenant KVM hosts, then update grub and reboot
GRUB_CMDLINE_LINUX="mitigations=auto,nosmt kvm-intel.vmentry_l1d_flush=always"
# Disable Kernel Samepage Merging and unmerge existing pages
echo 2 > /sys/kernel/mm/ksm/run
systemctl disable --now ksm ksmtuned 2>/dev/null || true
# Check results after reboot
cat /sys/devices/system/cpu/smt/control          # expect off or forceoff
grep . /sys/devices/system/cpu/vulnerabilities/*  # expect Mitigation lines
```

5. **Placement by trust zone.** Put untrusted or internet-exposed VMs and high-value VMs (PKI, HSM front ends, domain controllers, payment) on separate clusters; in vSphere use VM-host affinity groups and DRS rules; in the public cloud use AWS Dedicated Hosts or Dedicated Instances, Azure Dedicated Host, or Google Cloud sole-tenant nodes for the most sensitive tier.
6. **Guest hardening.** Keep guest kernels' mitigations on (do not set `mitigations=off`), and use constant-time crypto (modern OpenSSL, BoringSSL, libsodium) so cache timing reveals nothing secret-dependent.
7. **Codify drift checks** in configuration management (PowerCLI, Ansible, DSC) so re-enabling TPS or SMT sharing is flagged.

### Phase 3 — Roll out

- **Pilot:** enable SCA or the core scheduler on one cluster; measure CPU ready time and throughput for 1–2 weeks. SCAv1 can cost noticeable capacity on hyperthread-heavy workloads; SCAv2 or core scheduling reduces this.
- **Broad:** roll out cluster by cluster with rolling maintenance-mode reboots; resize clusters before enforcing if capacity is tight.
- **Enforce:** make the settings part of the host build baseline and compliance scans.
- **Compatibility risks:** lower consolidation ratios, larger memory footprint after TPS is off, and VMs with more vCPUs than physical cores per NUMA node scheduling poorly. **Rollback:** revert the kernel setting and reboot; keep a documented risk acceptance if a cluster is exempted.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Microcode, BIOS and hypervisor patching | Virtualization / platform team | M |
| SCA, core scheduler, nosmt rollout | Virtualization team | M |
| TPS and KSM settings | Virtualization team | S |
| Trust-zone placement and dedicated hosts | Infrastructure architecture | M |
| Capacity planning for mitigation overhead | Capacity / platform team | M |
| Drift detection | Security engineering | S |

## 7. Verification and testing

- **ESXi:** `esxcli system settings kernel list -o hyperthreadingMitigation` shows Configured and Runtime as TRUE; `/Mem/ShareForceSalting` is 2 on every host. A PowerCLI report across vCenter shows no exceptions.
- **Hyper-V:** the hypervisor boot event confirms the core scheduler; `Get-VMProcessor` output matches the standard.
- **KVM:** `/sys/devices/system/cpu/vulnerabilities/*` show "Mitigation" (never "Vulnerable"); SMT control is `off` or `forceoff`; `/sys/kernel/mm/ksm/pages_shared` is 0.
- **Guests:** Linux `spectre-meltdown-checker` style audits or `lscpu` vulnerability lines; on Windows the `SpeculationControl` PowerShell module reports mitigations enabled.
- **Placement:** query DRS rules and tags to confirm no high-sensitivity VM runs on a mixed-trust host.

## 8. Detection and monitoring

Side-channel exploitation itself leaves almost no logs, so detection focuses on mitigation drift and anomalous co-located behaviour.

**Log sources:** vCenter events and host advanced-setting changes, configuration-management compliance results, hypervisor boot logs, host performance counters (LLC miss rates, CPU usage) and cloud placement records.

**Key signals:**
- Change of `Mem.ShareForceSalting`, `hyperthreadingMitigation` or kernel boot arguments outside a change window.
- Host reporting "Vulnerable" for any CPU vulnerability after a patch cycle.
- A guest running sustained high-rate cache-thrashing or timing loops with no business workload (performance anomaly, not proof).

```spl
index=vsphere_placeholder sourcetype=vcenter:events
  ("Mem.ShareForceSalting" OR "hyperthreadingMitigation" OR "VMkernel.Boot")
| stats count values(message) AS changes BY host, user
| lookup change_windows_placeholder host OUTPUT approved
| where isnull(approved)
```

**Expected false positives:** planned host rebuilds and upgrades that reset settings, capacity tuning by the virtualization team, and HPC or benchmark VMs that legitimately stress caches.

## 9. Incident response playbook

1. **Triage:** confirm which host and which mitigation is missing or which VM shows suspicious behaviour; identify every VM that shared the host during the exposure window (vMotion and DRS history).
2. **Contain:** migrate high-value VMs off the affected host or isolate the suspicious VM on its own host; re-apply SCA, core scheduler or `nosmt` and TPS salting.
3. **Eradicate:** patch microcode and the hypervisor; remove or rebuild the suspect VM; review how it got co-located.
4. **Recover:** rotate keys and secrets held in memory by co-resident sensitive VMs (TLS private keys, signing keys, service credentials) if exposure is plausible.
5. **Lessons learned:** tighten trust-zone placement, add the drifted setting to compliance scans, and update the host build baseline.

## 10. Implementation checklist

- [ ] CPU microcode and BIOS current on every host
- [ ] Hypervisor patched for transient-execution advisories
- [ ] ESXi SCA enabled (`hyperthreadingMitigation` TRUE, SCAv2 where appropriate)
- [ ] Hyper-V core scheduler active on all hosts
- [ ] KVM hosts boot with `mitigations=auto,nosmt` or use core scheduling
- [ ] `Mem.ShareForceSalting` = 2 and no shared `sched.mem.pshare.salt` values
- [ ] KSM disabled on multi-tenant KVM hosts
- [ ] Trust zones separated by cluster, affinity rules or dedicated hosts
- [ ] Guest mitigations on and constant-time crypto libraries in use
- [ ] Drift detection alerting on mitigation setting changes
- [ ] Capacity plan accounts for mitigation overhead
- [ ] Runbook for key rotation after suspected cross-VM exposure

## 11. References

- VMware (Broadcom) KB: VMware response to L1 Terminal Fault (CVE-2018-3646) and the side-channel-aware scheduler
- VMware (Broadcom) KB: Security considerations and disallowing inter-Virtual Machine Transparent Page Sharing
- Microsoft Docs: Manage Hyper-V hypervisor scheduler types
- Microsoft guidance to protect against speculative execution side-channel vulnerabilities (Windows Server)
- Linux kernel documentation: Hardware vulnerabilities (L1TF, MDS) and Core Scheduling
- Intel and AMD security advisories for transient-execution vulnerabilities
- CIS VMware ESXi Benchmark
- NIST SP 800-125 — Guide to Security for Full Virtualization Technologies
- MITRE CWE-1303 and CWE-203
