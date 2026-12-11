# Rogue and unmanaged VMs

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Hypervisor ransomware](../26-virtualization/03-hypervisor-ransomware.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Rogue network implants and drop boxes](../27-physical-security/04-rogue-network-implants-drop-boxes.md)
> **Standards:** MITRE ATT&CK T1564.006 Hide Artifacts: Run Virtual Instance / T1578.002 Modify Cloud Compute Infrastructure: Create Cloud Instance

## 1. Summary

Rogue and unmanaged VMs are virtual machines that run outside the organization's inventory, patching, EDR and logging: forgotten test VMs, unsanctioned VMs built by staff, VMs registered directly on a hypervisor host to hide from the management console, and attacker-launched VMs on endpoints or in cloud accounts used to evade security tools. They give attackers a blind spot for persistence, tooling and ransomware execution. The control that matters most is continuous reconciliation of every running VM against an authoritative inventory, backed by restricted rights to create VMs and blocking of desktop hypervisors on endpoints.

## 2. How the attack works

Security tooling usually attaches to the guest operating system: EDR agents, log forwarders, vulnerability scanners and patch agents are installed per VM. A VM nobody enrolled has none of these, and network controls often trust it because it sits inside an approved subnet.

In depth:
- **Attacker-created VMs on endpoints.** Ransomware groups have installed a desktop hypervisor (for example Oracle VirtualBox in Ragnar Locker and Maze intrusions) on a compromised Windows host, booted a small guest with shared host drives mapped in, and encrypted files from inside the guest, where host EDR could not see the process. The same pattern is used for hidden tunnels and C2 using QEMU or Hyper-V.
- **Hidden VMs on hypervisor hosts.** Attackers with root on an ESXi host can register and run VMs directly on the host rather than through vCenter. In the 2024 intrusion that MITRE publicly described, rogue VMs were run this way and did not appear in normal vCenter inventory views, giving persistent footholds.
- **Unmanaged but legitimate VMs.** Lab, test and proof-of-concept VMs created by administrators or developers, cloned templates with stale credentials, and decommissioned VMs that were powered off but kept on disk and later powered back on. These are unpatched and often have default credentials.
- **Cloud instances.** Compromised cloud credentials are used to launch instances in unused regions or accounts, for crypto mining or as staging hosts, outside the regions that are monitored.
- **Nested virtualization.** A guest that is permitted to expose virtualization extensions can host its own VMs, invisible to the outer hypervisor's inventory.

The root cause is that VM creation is cheap and often over-delegated, while inventory and security enrollment are separate, manual steps.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker or insider gains create rights"] --> B["Deploys hypervisor or registers VM"]
    B --> C["VM runs without EDR, logging or patches"]
    C --> D["Persistence, tooling or encryption from inside VM"]
    D --> E["Data theft or ransomware impact"]
    R1["Least-privilege VM create rights"] -.blocks.-> A
    R2["App control blocks desktop hypervisors"] -.blocks.-> B
    R3["ESXi lockdown and host access control"] -.blocks.-> B
    R4["Inventory reconciliation and auto-enrollment"] -.blocks.-> C
    R5["NAC and segmentation deny unknown MACs"] -.blocks.-> D
    B --> M1["VM create and register event alerts"]
    C --> M2["Host vs vCenter inventory diff"]
```

## 4. Threat model

- **Preconditions:** someone can create or register VMs (vCenter privilege, ESXi root or shell, Hyper-V Administrators, local admin on an endpoint, cloud IAM `RunInstances`-type permission); no reconciliation between running VMs and the inventory; network admits unknown guests.
- **Assets at risk / impact:** a blind spot for persistence and C2, evasion of EDR during ransomware encryption, unpatched exposed services, cloud cost from hijacked compute, and loss of trust in asset inventory for incident response.
- **Affected environments:** VMware vSphere (vCenter and standalone ESXi), Hyper-V and SCVMM, KVM/Proxmox/OpenStack, Windows and macOS endpoints with VirtualBox, VMware Workstation or Fusion, QEMU or Hyper-V client, and AWS, Azure and Google Cloud accounts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Restrict VM create, register and clone privileges to a small role | Prevent | P1 |
| Host | ESXi lockdown mode, SSH and ESXi Shell disabled, execInstalledOnly | Prevent | P1 |
| Endpoint | WDAC or AppLocker rules blocking unapproved hypervisors and Hyper-V feature installs | Prevent | P1 |
| Inventory | Automated reconciliation of hypervisor, vCenter, cloud and CMDB inventories | Detect | P1 |
| Provisioning | Templates with EDR and logging agents baked in, tagging required | Prevent | P2 |
| Cloud | Organization policies: allowed regions, required tags, deny in unused accounts | Prevent | P2 |
| Network | NAC and DHCP/IPAM records for every VM MAC, deny unknown | Prevent/Detect | P2 |
| Lifecycle | Expiry dates on lab VMs, monthly orphan review | Prevent | P3 |
| Response | Rogue VM isolation and forensic capture runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export inventories from every source: vCenter, each standalone ESXi host, Hyper-V and SCVMM, Proxmox or OpenStack, and every cloud account and region.
- Compare those with the CMDB and with EDR enrollment lists to find VMs without an owner or without an agent.
- Query each ESXi host directly for registered VMs and running VM processes and compare with vCenter, to find VMs that exist only on the host.
- List who holds `VirtualMachine.Inventory.Create`, `Register` and `Clone` style privileges in vCenter, Hyper-V Administrators membership, and cloud identities allowed to launch instances.
- Search endpoint software inventory for VirtualBox, VMware Workstation or Player, QEMU and enabled Hyper-V on non-developer machines.

### Phase 2 — Implement

1. **Reconcile hypervisor inventories.** Schedule a job that compares vCenter with what each host reports, and both with the CMDB.

```powershell
# PowerCLI: VMs seen by vCenter vs VMs registered on each host
Connect-VIServer vcenter.example.internal
$vc = Get-VM | Select-Object -ExpandProperty Name
foreach ($h in Get-VMHost) {
  $esx = Get-EsxCli -VMHost $h -V2
  $running = $esx.vm.process.list.Invoke() | Select-Object -ExpandProperty DisplayName
  $running | Where-Object { $_ -notin $vc } |
    ForEach-Object { "{0}: running VM not in vCenter inventory: {1}" -f $h.Name, $_ }
}
# Flag VMs missing the required owner tag
Get-VM | Where-Object { -not (Get-TagAssignment -Entity $_ -Category "Owner") } |
  Select-Object Name, VMHost, PowerState
```

2. **Restrict creation rights.** Create a dedicated vCenter role for provisioning (used by automation and a small admin group); remove VM create, register and clone privileges from general admin roles; in Hyper-V limit the Hyper-V Administrators group; use SCVMM or vCenter self-service with approval rather than direct rights.
3. **Harden hosts.** Enable ESXi lockdown mode (normal or strict), disable SSH and ESXi Shell except during approved maintenance, set `VMkernel.Boot.execInstalledOnly` to TRUE so only installed VIBs execute, and forward host logs to the SIEM.
4. **Block desktop hypervisors on endpoints.** Use WDAC or AppLocker publisher rules to deny VirtualBox, VMware Workstation and QEMU binaries except for approved developer groups, and alert on enabling the Hyper-V optional feature.

```xml
<!-- AppLocker excerpt: deny Oracle VirtualBox. Take exact publisher and product
     strings from Get-AppLockerFileInformation on the signed binary. -->
<FilePublisherRule Id="6f1c2a7e-0000-4000-8000-000000000001"
    Name="Deny VirtualBox" Description="Unapproved desktop hypervisor"
    UserOrGroupSid="S-1-1-0" Action="Deny">
  <Conditions>
    <FilePublisherCondition PublisherName="O=ORACLE CORPORATION, L=REDWOOD CITY, S=CALIFORNIA, C=US"
        ProductName="ORACLE VM VIRTUALBOX" BinaryName="*">
      <BinaryVersionRange LowSection="*" HighSection="*" />
    </FilePublisherCondition>
  </Conditions>
</FilePublisherRule>
```

5. **Golden templates.** Build every VM from templates with EDR, log forwarding and patch agent pre-installed, and require `Owner`, `Environment` and `Expiry` tags at creation.
6. **Cloud guardrails.** Restrict regions and require tags with AWS Organizations SCPs, Azure Policy or Google Cloud organization policies; enable AWS Config, Azure Resource Graph or Cloud Asset Inventory for continuous discovery.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyUnapprovedRegions",
    "Effect": "Deny",
    "Action": "ec2:RunInstances",
    "Resource": "*",
    "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}}
  }]
}
```

7. **Network admission.** Require that every VM MAC and IP is registered in IPAM or DHCP reservations; use NAC or microsegmentation default-deny for unknown guests on server networks.
8. **Disable nested virtualization** (exposing hardware-assisted virtualization to guests) except on approved VMs.

### Phase 3 — Roll out

- **Pilot:** run reconciliation in report-only mode for a month and assign every unknown VM an owner or a removal date.
- **Broad:** enforce templates and tags for new VMs, then apply endpoint hypervisor blocking in audit mode before enforcement.
- **Enforce:** move removal of create rights and ESXi lockdown to all clusters; treat any unreconciled VM as an incident.
- **Compatibility risks:** developers and trainers who legitimately use desktop hypervisors, backup and DR tools that register VMs on hosts, and lockdown mode breaking scripts that log in directly to hosts. **Rollback:** maintain a documented exception group, use the lockdown mode exception users list for service accounts, and keep AppLocker in audit mode as a fallback.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory reconciliation job | Virtualization team / security engineering | M |
| vCenter and Hyper-V role redesign | Virtualization team / IAM | M |
| ESXi lockdown and execInstalledOnly | Virtualization team | S |
| Endpoint hypervisor blocking | Endpoint engineering | M |
| Cloud guardrail policies | Cloud platform team | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Reconciliation:** create an approved test VM without tags in a lab cluster and confirm the job flags it within one cycle; register a test VM directly on a lab ESXi host and confirm the host vs vCenter diff reports it.
- **Rights:** confirm with the vCenter permissions report that only the provisioning role holds VM create and register privileges.
- **Host hardening:** `esxcli system settings kernel list -o execInstalledOnly` shows TRUE; lockdown mode is reported as enabled in vCenter host settings.
- **Endpoint:** on a pilot machine, attempt to launch an approved test installer of a desktop hypervisor and confirm AppLocker or WDAC event 8004 (blocked) or 8003 (audit) appears.
- **Cloud:** an authorized test launch in a denied region fails with an explicit deny.

## 8. Detection and monitoring

**Log sources:** vCenter events (`VmCreatedEvent`, `VmRegisteredEvent`, `VmClonedEvent`, `VmDeployedEvent`, `VmPoweredOnEvent`), ESXi `hostd` logs and shell logs, Hyper-V VMMS logs, endpoint EDR process and driver load events, AppLocker or WDAC logs, AWS CloudTrail `RunInstances`, Azure Activity Log virtual machine write operations, Google Cloud audit logs.

**Key signals:**
- VM registration or power-on events by an account outside the provisioning role, or directly on an ESXi host.
- Running VMs on a host that are not in vCenter or the CMDB.
- Installation or driver load of a desktop hypervisor on a server or non-developer endpoint.
- Cloud instance launches in regions or accounts with no approved workloads.

```spl
index=vsphere_placeholder sourcetype=vcenter:events
  (event_type=VmCreatedEvent OR event_type=VmRegisteredEvent OR event_type=VmClonedEvent)
| lookup provisioning_accounts_placeholder user OUTPUT approved
| where isnull(approved)
| table _time, user, vm_name, host, event_type
```

**Expected false positives:** backup and DR software registering restored VMs, vSphere Replication or SRM failover tests, developer machines in the exception group, and autoscaling groups in approved regions.

## 9. Incident response playbook

1. **Triage:** identify the VM, its host, creator account, creation time and network activity; decide whether it is unmanaged-but-legitimate or attacker-controlled.
2. **Contain:** disconnect the VM's network adapters or move it to a quarantine port group; do not delete it. On endpoints, isolate the host with EDR.
3. **Preserve:** snapshot or copy the VM's disks and memory files for forensics; export host logs.
4. **Eradicate:** remove the rogue VM after capture, revoke the creating account's sessions and credentials, and look for further host-level persistence (for ESXi, unexpected VIBs, startup scripts and local accounts).
5. **Recover:** rebuild compromised hosts from known-good images if root access was used; restore affected data.
6. **Lessons learned:** close the provisioning path used, add the gap to reconciliation checks, and update creation-rights reviews.

## 10. Implementation checklist

- [ ] All VM inventories exported and reconciled with CMDB and EDR enrollment
- [ ] Host vs vCenter running-VM diff scheduled daily
- [ ] VM create, register and clone privileges limited to a provisioning role
- [ ] ESXi lockdown mode on, SSH and Shell disabled, execInstalledOnly TRUE
- [ ] Desktop hypervisors blocked by WDAC or AppLocker outside exception groups
- [ ] Templates include EDR, log forwarding and required tags
- [ ] Cloud region and tag guardrails enforced by SCP, Azure Policy or org policy
- [ ] Unknown VM MACs denied by NAC or segmentation
- [ ] Nested virtualization disabled by default
- [ ] Alerts on VM create or register outside the provisioning role
- [ ] Lab VM expiry and monthly orphan review in place
- [ ] Rogue VM quarantine and forensic runbook tested

## 11. References

- VMware (Broadcom) vSphere Security Configuration and Hardening Guide
- VMware (Broadcom) documentation: Lockdown mode and vCenter Server privileges
- CIS VMware ESXi Benchmark and CIS Microsoft Windows Server Benchmark
- Microsoft Docs: Application Control for Business (WDAC) and AppLocker
- MITRE ATT&CK T1564.006 Run Virtual Instance and T1578.002 Create Cloud Instance
- MITRE public write-up on its 2024 intrusion and detection of rogue VMs in VMware environments
- CIS Critical Security Controls v8 — Control 1 Inventory and Control of Enterprise Assets
- NIST SP 800-125 — Guide to Security for Full Virtualization Technologies
