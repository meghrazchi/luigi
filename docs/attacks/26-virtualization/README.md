# Virtualization & hypervisor

[← All categories](../README.md) · Part III — Specialized domains · 7 attacks

Virtualization attacks target the hypervisor layer and its management plane (ESXi, vCenter, Hyper-V, KVM) rather than individual guests, so a single compromise can reach every VM on a host or cluster at once. They matter because hypervisors often sit outside EDR coverage, run with weak logging, and hold the disks, snapshots and networks of whole data centres, which makes them a favourite target for ransomware and espionage actors. The common root cause is treating the virtualization layer as plumbing instead of tier-0 infrastructure: unpatched hosts, management interfaces reachable from general networks, directory-joined admin access and unmonitored virtual networking.

```mermaid
flowchart TD
    R["Virtualization and hypervisor attacks"]
    R --> I["Isolation breaks"]
    R --> M["Management plane and host control"]
    R --> DT["Data theft"]
    R --> N["Virtual infrastructure sprawl and networking"]
    I --> I1["VM escape"]
    I --> I2["Cross-VM side channels"]
    M --> M1["Hypervisor management plane compromise ESXi vCenter"]
    M --> M2["Hypervisor ransomware"]
    DT --> D1["VM snapshot and disk image theft"]
    N --> N1["Rogue and unmanaged VMs"]
    N --> N2["Virtual network and vSwitch attacks"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [VM escape](01-vm-escape.md) | Critical | A VM escape is when code running inside a guest virtual machine breaks out of the virtualization boundary and executes on the hypervisor or host, from where it can reach every other VM on that host. |
| [Hypervisor management plane compromise (ESXi, vCenter)](02-hypervisor-management-plane-compromise-esxi-vcenter.md) | Critical | The management plane of a virtualization platform (vCenter Server, the ESXi host client and API, SSH and shell on hosts, Hyper-V and SCVMM, Proxmox or oVirt consoles) controls every VM it manages. |
| [Hypervisor ransomware](03-hypervisor-ransomware.md) | Critical | Hypervisor ransomware encrypts virtual machine files (virtual disks, configuration and snapshot files) directly on the hypervisor or its datastores, instead of encrypting files inside each guest. |
| [VM snapshot and disk image theft](04-vm-snapshot-and-disk-image-theft.md) | High | A virtual machine is just a set of files: virtual disks, configuration, and, for some snapshots and suspended VMs, a copy of RAM. |
| [Cross-VM side channels](05-cross-vm-side-channels.md) | Medium | Cross-VM side channels let code in one virtual machine infer secrets (cryptographic keys, memory contents, activity patterns) from another VM on the same physical host by observing shared hardware: caches, simultaneous multithreading (SMT) siblings, deduplicated memory pages, branch predictors and DRAM. |
| [Rogue and unmanaged VMs](06-rogue-and-unmanaged-vms.md) | High | Rogue and unmanaged VMs are virtual machines that run outside the organization's inventory, patching, EDR and logging: forgotten test VMs, unsanctioned VMs built by staff, VMs registered directly on a hypervisor host to hide from the management console, and attacker-launched VMs on endpoints or in cloud accounts used to evade security tools. |
| [Virtual network and vSwitch attacks](07-virtual-network-and-vswitch-attacks.md) | High | Virtual switches (VMware vSphere Standard and Distributed Switches, Hyper-V Virtual Switch, Open vSwitch and Linux bridges) carry traffic between VMs on the same host and connect them to physical VLANs. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
