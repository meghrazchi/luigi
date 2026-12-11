# VM escape

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Container escape](../05-os-kernel/07-container-escape.md), [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Cross-VM side channels](../26-virtualization/05-cross-vm-side-channels.md), [Hypervisor ransomware](../26-virtualization/03-hypervisor-ransomware.md), [DMA attacks](../04-firmware-hardware/05-dma-attacks.md)
> **Standards:** MITRE ATT&CK T1611 (Escape to Host)

## 1. Summary

A VM escape is when code running inside a guest virtual machine breaks out of the virtualization boundary and executes on the hypervisor or host, from where it can reach every other VM on that host. It is rare but catastrophic: one compromised tenant or workload becomes a compromise of the whole host, and often of the management plane behind it. The most important control is fast patching of the hypervisor and its device-emulation layer, combined with a minimal virtual hardware footprint (no unused emulated devices) so there is less code for a guest to attack.

## 2. How the attack works

The hypervisor exposes an interface to each guest: emulated or paravirtual devices (network cards, storage controllers, USB, graphics, serial ports, floppy), guest-to-host communication channels (VMware Tools backdoor/VMCI, Hyper-V VMBus, virtio), and the CPU virtualization extensions themselves. A memory-safety bug in any of these lets crafted guest input corrupt memory in the host-side process or kernel module that handles it.

In depth:
- **Device emulation bugs.** Most escapes target the user-space device model: QEMU on KVM, the VMX process on ESXi/Workstation, or the worker process on Hyper-V. VENOM (CVE-2015-3456) was a buffer overflow in QEMU's virtual floppy controller that was reachable even when no floppy was configured on some setups. VMware has repeatedly patched escape-class bugs in its USB (XHCI/UHCI), SVGA and VMCI code, including VMSA-2025-0004 (CVE-2025-22224, CVE-2025-22225, CVE-2025-22226), which Broadcom reported as exploited in the wild.
- **Sandbox escape as a second stage.** Modern hypervisors run the device model in a sandbox (VMX sandboxing on ESXi, sVirt plus seccomp for QEMU, a low-privilege worker process on Hyper-V). A full escape therefore usually chains a device bug with a sandbox or host-kernel privilege escalation.
- **Paravirtual and shared-memory channels.** Clipboard, drag-and-drop, shared folders and guest-tools RPC interfaces add host-side parsers that guest code can reach.
- **CPU and microarchitecture.** Hardware bugs (speculative execution, nested virtualization flaws) can leak or corrupt host state; these overlap with [cross-VM side channels](../26-virtualization/05-cross-vm-side-channels.md).

Why it matters: the hypervisor is a shared trust boundary. Multi-tenant clouds, VDI farms, malware-analysis sandboxes and mixed-trust clusters all assume the guest cannot reach the host. Exploits are expensive and usually seen at competitions (Pwn2Own, Tianfu Cup) or used by well-resourced actors, but once public they are quickly adopted, so patch latency is the main exposure.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a guest VM"] --> B["Reaches emulated device or guest-tools channel"]
    B --> C["Memory corruption in host-side device model"]
    C --> D["Code execution in sandboxed VMX or QEMU process"]
    D --> E["Sandbox or host kernel escalation"]
    E --> F["Hypervisor control and access to all co-resident VMs"]
    P1["Remove unused virtual devices"] -.blocks.-> B
    P2["Disable copy paste and shared folders"] -.blocks.-> B
    P3["Rapid hypervisor patching"] -.blocks.-> C
    P4["sVirt SELinux plus seccomp or VMX sandbox"] -.blocks.-> E
    P5["Trust-zone separated clusters"] -.blocks.-> F
    C --> D1["VMX or QEMU crash dumps alert"]
    E --> D2["Unexpected child process of device model alert"]
```

## 4. Threat model

- **Preconditions:** attacker has code execution (often root/admin) inside a guest; the guest has an exploitable device or channel attached; the host runs an unpatched hypervisor build; sandboxing is weak or disabled.
- **Assets at risk / impact:** every VM on the same host (data, memory, credentials), the hypervisor itself, management-plane credentials cached on the host, and the storage and network the host can reach. In multi-tenant settings, cross-customer compromise.
- **Affected environments:** VMware ESXi, Workstation and Fusion; KVM/QEMU (including OpenStack, Proxmox, cloud providers); Microsoft Hyper-V; Xen; VirtualBox; malware sandboxes and VDI platforms that run untrusted guest code by design.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | Track hypervisor security advisories, patch within SLA (critical in days) | Prevent | P1 |
| VM config | Remove unused virtual hardware (floppy, serial, parallel, USB, CD, sound) | Prevent | P1 |
| VM config | Disable copy/paste, drag-and-drop, shared folders, device connect from guest | Prevent | P1 |
| Host | Keep device-model sandboxing on (sVirt, seccomp, VMX sandbox) and QEMU non-root | Prevent | P1 |
| Architecture | Separate clusters by trust level (untrusted, internet-facing, Tier-0) | Prevent | P1 |
| Hardware | Confidential computing for sensitive guests (AMD SEV-SNP, Intel TDX) | Prevent | P3 |
| Guest | Harden guests so attackers do not get guest root in the first place | Prevent | P2 |
| Monitoring | Alert on device-model crashes and unexpected child processes | Detect | P2 |
| Response | Host isolation and VM evacuation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory hypervisor builds (`vmware -vl` on ESXi, `qemu-system-x86_64 --version` and `virsh version` on KVM, Hyper-V host OS build) and compare against vendor advisories (VMware Security Advisories, distribution QEMU/KVM errata, Microsoft Security Update Guide).
- Export virtual hardware per VM and flag floppy, serial, parallel, USB controllers, CD/DVD connected to host devices, and legacy NICs/storage controllers.
- Check guest-isolation settings (VMware `isolation.*` advanced settings, Hyper-V integration services, libvirt `<channel>` and `<filesystem>` devices).
- Map which workloads share hosts: are untrusted, internet-facing or tenant VMs co-resident with domain controllers or management appliances?

```powershell
# PowerCLI: find VMs with attack-surface devices attached
Get-VM | ForEach-Object {
  [pscustomobject]@{
    VM     = $_.Name
    Floppy = (Get-FloppyDrive -VM $_).Count
    CD     = (Get-CDDrive -VM $_ | Where-Object { $_.HostDevice }).Count
    USB    = ($_.ExtensionData.Config.Hardware.Device |
              Where-Object { $_ -is [VMware.Vim.VirtualUSBController] -or
                             $_ -is [VMware.Vim.VirtualUSBXHCIController] }).Count
    Serial = ($_.ExtensionData.Config.Hardware.Device |
              Where-Object { $_ -is [VMware.Vim.VirtualSerialPort] }).Count
  }
} | Where-Object { $_.Floppy + $_.CD + $_.USB + $_.Serial -gt 0 }
```

### Phase 2 — Implement

1. **Patch SLA.** Subscribe to vendor advisories; treat any guest-to-host bug as critical. Use vSphere Lifecycle Manager images, or distribution packages for QEMU/libvirt, and live-migrate VMs to patch hosts without downtime.
2. **Strip virtual hardware.** Remove floppy, serial, parallel, sound and USB controllers unless a documented need exists; disconnect CD/DVD from host devices; prefer paravirtual devices (VMXNET3, PVSCSI, virtio) over legacy emulated ones.
3. **Lock down guest-to-host features (VMware).** Apply the VMware vSphere Security Configuration Guide VM settings.

```powershell
$settings = @{
  'isolation.tools.copy.disable'         = 'TRUE'
  'isolation.tools.paste.disable'        = 'TRUE'
  'isolation.tools.dnd.disable'          = 'TRUE'
  'isolation.device.connectable.disable' = 'TRUE'
  'isolation.tools.diskShrink.disable'   = 'TRUE'
  'isolation.tools.diskWiper.disable'    = 'TRUE'
}
foreach ($vm in Get-VM) {
  foreach ($k in $settings.Keys) {
    New-AdvancedSetting -Entity $vm -Name $k -Value $settings[$k] -Force -Confirm:$false
  }
}
```

4. **Keep QEMU sandboxed (KVM/libvirt).** Run QEMU as an unprivileged user, keep sVirt (SELinux or AppArmor) and the seccomp sandbox enabled.

```ini
# /etc/libvirt/qemu.conf (relevant lines)
user = "qemu"
group = "qemu"
security_driver = "selinux"
security_default_confined = 1
security_require_confined = 1
seccomp_sandbox = 1
```

5. **Hyper-V.** Run hosts on Server Core, keep Virtualization-Based Security available, disable Enhanced Session Mode and guest services on untrusted VMs, and use Generation 2 VMs with Secure Boot.
6. **Separate trust zones.** Put untrusted or tenant workloads, internet-facing DMZ VMs and Tier-0 systems (domain controllers, PKI, backup servers, vCenter) on separate clusters, ideally separate hardware, so one escape cannot reach them. Enforce with DRS/affinity rules or separate clusters.
7. **Confidential computing for high-value guests.** Where hardware supports it, run sensitive VMs with AMD SEV-SNP or Intel TDX so a compromised host cannot read guest memory in clear.
8. **Reduce guest root.** Guest hardening, EDR and patching in the guest raise the bar for the first step.

### Phase 3 — Roll out

- **Pilot:** apply device removal and isolation settings to a non-production cluster; confirm backup agents, monitoring and VDI features still work.
- **Broad:** push settings through templates and host profiles or configuration management so new VMs inherit them; remediate existing VMs during maintenance windows (device removal needs a power cycle).
- **Enforce:** continuous compliance checks (PowerCLI script, vSphere Configuration Profiles, Ansible) that fail on drift.
- **Compatibility risks:** VDI users lose clipboard and USB redirection; some licensing dongles need USB passthrough. **Rollback:** advanced settings are per-VM and reversible; document exceptions with an owner and expiry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Hypervisor patch pipeline and SLA | Virtualization / platform team | M |
| Virtual hardware and isolation baseline | Virtualization team | M |
| QEMU/libvirt sandbox configuration | Linux platform team | S |
| Trust-zone cluster redesign | Infrastructure architecture | L |
| Detection for device-model crashes | SOC / detection engineering | S |

## 7. Verification and testing

- **Patch level:** compare host builds against the latest advisory fixes in a weekly report; fail compliance on any host behind the critical SLA.
- **VM baseline:** rerun the Phase 1 PowerCLI report and expect zero unexcepted devices; check `isolation.*` settings with `Get-AdvancedSetting -Entity $vm -Name 'isolation.*'`.
- **KVM sandboxing:** confirm each QEMU process has a unique sVirt label and seccomp is active.

```bash
# Each guest should run as svirt_t with distinct MCS categories
ps -eZ | grep qemu
# Seccomp mode 2 = filter active
for p in $(pgrep -f qemu-system); do grep Seccomp: /proc/$p/status; done
# No guest should list floppy or unexpected devices
for d in $(virsh list --name); do virsh dumpxml "$d" | grep -E "fdc|floppy|serial|usb"; done
```

- **Trust zones:** a scripted check that no Tier-0 VM resides on a host also running untrusted VMs.
- **Authorized testing:** escape testing is specialist work; rely on vendor fixes and, if needed, an authorized, in-scope assessment in an isolated lab.

## 8. Detection and monitoring

**Log sources:** ESXi `vmware.log` per VM and `vmkernel.log`/`hostd.log` via syslog, VMX core dumps (`vmx-zdump.*` files) in VM directories, KVM host `auditd` and journald, libvirt logs (`/var/log/libvirt/qemu/<vm>.log`), Hyper-V `Microsoft-Windows-Hyper-V-Worker` event log, EDR on hosts where supported.

**Key signals:**
- Repeated device-model crashes for the same VM (VMX panic, QEMU segfault, Hyper-V worker process crash).
- The device-model process spawning a shell or unexpected child, or opening network connections.
- SELinux AVC denials for `svirt_t` processes.
- Guest-tools RPC errors or unusual guest-side activity right before a host-side crash.

```yaml
title: Hypervisor device model spawns a shell
logsource:
  product: linux
  category: process_creation
detection:
  parent:
    ParentImage|endswith:
      - '/qemu-system-x86_64'
      - '/qemu-kvm'
  child:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/python3'
      - '/curl'
      - '/wget'
  condition: parent and child
level: critical
```

**Expected false positives:** helper scripts launched by QEMU for networking (for example `qemu-ifup`) on some setups; crashes from buggy guest drivers or storage outages. Allowlist known helpers explicitly.

## 9. Incident response playbook

1. **Triage:** correlate the crash or suspicious host process with the guest that triggered it; capture the VMX/QEMU crash dump, host logs and guest memory if possible.
2. **Contain:** isolate the suspect guest (disconnect vNIC, suspend or power off), then put the host in maintenance mode and live-migrate other VMs off only after deciding whether the host is trusted; if host compromise is likely, isolate its management network.
3. **Scope:** review what the host could reach: other VMs' disks and memory, management credentials, storage and network; check other hosts for the same indicators.
4. **Eradicate:** rebuild the host from trusted media (do not reuse the install), apply the fix, rotate host and management credentials, and rebuild the attacker's guest.
5. **Recover:** restore affected VMs from known-good backups if tampering is suspected; validate integrity before returning to production.
6. **Lessons learned:** shorten patch SLA, remove the device class involved fleet-wide, and revisit trust-zone placement.

## 10. Implementation checklist

- [ ] Hypervisor advisories tracked with a critical patch SLA measured in days
- [ ] Hosts patched via lifecycle tooling with live migration
- [ ] Floppy, serial, parallel, sound and unused USB removed from VMs and templates
- [ ] VMware `isolation.*` copy, paste, DnD and device-connect settings applied
- [ ] QEMU runs non-root with sVirt and `seccomp_sandbox = 1`
- [ ] Hyper-V hosts on Server Core with Gen 2 Secure Boot VMs
- [ ] Untrusted, DMZ and Tier-0 workloads on separate clusters
- [ ] Confidential computing evaluated for the most sensitive guests
- [ ] Alerts on device-model crashes and child processes
- [ ] Host rebuild and VM evacuation playbook tested

## 11. References

- VMware vSphere Security Configuration Guide (Broadcom)
- VMware Security Advisories (VMSA), including VMSA-2025-0004
- libvirt documentation — QEMU driver security (sVirt, seccomp)
- Red Hat Virtualization / RHEL guide — sVirt and SELinux for KVM
- Microsoft — Hyper-V security and Guarded fabric and shielded VMs documentation
- NIST SP 800-125 — Guide to Security for Full Virtualization Technologies
- NIST SP 800-125A Rev. 1 — Security Recommendations for Server-based Hypervisor Platforms
- MITRE ATT&CK T1611 — Escape to Host
