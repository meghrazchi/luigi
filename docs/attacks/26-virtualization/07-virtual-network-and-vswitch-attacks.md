# Virtual network and vSwitch attacks

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [VLAN hopping](../06-protocol-link-layer/07-vlan-hopping.md), [ARP spoofing and poisoning](../06-protocol-link-layer/01-arp-spoofing-poisoning.md), [DHCP starvation and rogue DHCP](../06-protocol-link-layer/03-dhcp-starvation-rogue-dhcp.md), [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Rogue and unmanaged VMs](../26-virtualization/06-rogue-and-unmanaged-vms.md)
> **Standards:** MITRE ATT&CK T1557 Adversary-in-the-Middle / T1040 Network Sniffing / T1599 Network Boundary Bridging

## 1. Summary

Virtual switches (VMware vSphere Standard and Distributed Switches, Hyper-V Virtual Switch, Open vSwitch and Linux bridges) carry traffic between VMs on the same host and connect them to physical VLANs. A compromised or malicious VM can abuse a permissive vSwitch configuration to sniff other VMs' traffic, spoof MAC and IP addresses, run rogue DHCP or router advertisements, reach VLANs it should not, or bypass physical firewalls because east-west traffic never leaves the host. The control that matters most is a strict per-port security policy (promiscuous mode, MAC address changes and forged transmits all set to Reject, plus DHCP and router guard and IP/MAC binding) combined with a distributed firewall that filters VM-to-VM traffic at the vNIC.

## 2. How the attack works

A vSwitch is a software layer-2 switch in the hypervisor. It trusts its configuration, not the guest, to decide which frames a VM may send and receive. When that configuration is permissive, the classic LAN attacks reappear inside the host, where physical switch protections (port security, DHCP snooping, dynamic ARP inspection) do not apply.

In depth:
- **Promiscuous mode sniffing.** If promiscuous mode is accepted on a port group, a guest can receive all frames on its VLAN on that switch, including other VMs' traffic.
- **MAC spoofing and forged transmits.** Accepting MAC address changes or forged transmits lets a guest send frames with a source MAC different from its assigned vNIC MAC, enabling impersonation and ARP or neighbor discovery spoofing to place itself in the middle of other VMs' traffic.
- **Rogue DHCP and router advertisements.** A guest answering DHCP or sending IPv6 router advertisements can redirect other VMs' default gateway or DNS. Hyper-V offers DHCP guard and router guard specifically to drop these from guests.
- **VLAN abuse.** Port groups configured as trunks (VMware VLAN ID 4095, Virtual Guest Tagging, or trunk ranges on dvPortgroups; Hyper-V trunk mode) let a guest tag frames for any allowed VLAN, crossing segmentation boundaries. Native VLAN mismatches with the physical uplink can enable double-tagging style VLAN hopping.
- **Flat east-west traffic.** VMs on the same port group and host talk directly; a perimeter firewall never sees it, so lateral movement between workloads is unfiltered unless a distributed firewall exists.
- **Control-plane abuse.** An attacker with vCenter or host admin rights can create port mirroring sessions, move a VM's vNIC to another port group, or reconfigure dvPortgroup policy; this overlaps with management plane compromise.
- **Guest BPDUs and loops.** A guest bridging two vNICs or sending spanning tree BPDUs can trigger blocking on physical switch ports, causing denial of service.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a guest VM"] --> B["Sends spoofed or tagged frames"]
    B --> C["Sniffs or intercepts other VM traffic"]
    C --> D["Moves laterally east-west"]
    D --> E["Reaches restricted VLAN or workload"]
    S1["Promiscuous, MAC changes, forged transmits Reject"] -.blocks.-> B
    S2["DHCP guard, router guard, IP-MAC binding"] -.blocks.-> C
    S3["No guest trunking, explicit VLAN per port group"] -.blocks.-> E
    S4["Distributed firewall default deny"] -.blocks.-> D
    S5["RBAC on vSwitch and port mirroring"] -.blocks.-> A
    B --> M1["Policy violation and drop counters"]
    D --> M2["DFW deny logs and flow analytics"]
```

## 4. Threat model

- **Preconditions:** attacker controls at least one guest (or has vSwitch configuration rights); port group or port policy allows promiscuous mode, MAC changes, forged transmits, guest VLAN tagging or unguarded DHCP/RA; no east-west filtering.
- **Assets at risk / impact:** confidentiality of inter-VM traffic (cleartext protocols, credentials, NTLM challenges), integrity of traffic via adversary-in-the-middle, bypass of network segmentation between trust zones, and availability via loops or spanning tree disruption.
- **Affected environments:** VMware vSphere vSS and vDS, VMware NSX, Microsoft Hyper-V Virtual Switch and SDN, KVM with Linux bridge or Open vSwitch, OpenStack Neutron, Proxmox, and nested lab environments; public cloud virtual networks are provider-managed but have analogous controls (source/destination checks, security groups).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| vSwitch policy | Promiscuous mode, MAC address changes, forged transmits = Reject | Prevent | P1 |
| vSwitch policy | Hyper-V DHCP guard, router guard, MAC spoofing off | Prevent | P1 |
| KVM / OVS | libvirt `clean-traffic` nwfilter or Neutron port security | Prevent | P1 |
| VLAN design | Explicit VLAN per port group, no VLAN 4095 or guest trunks except approved appliances | Prevent | P1 |
| Microsegmentation | NSX distributed firewall, Hyper-V port ACLs or security groups, default deny | Prevent | P1 |
| Physical edge | Uplink trunks allow only needed VLANs, unused native VLAN, `Net.BlockGuestBPDU` = 1 | Prevent | P2 |
| Management | RBAC for network changes and port mirroring, change control | Prevent | P2 |
| Monitoring | Config drift scans, DFW logs, flow analytics | Detect | P2 |
| Response | Quarantine port group and isolation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export security policy for every vSS and dvPortgroup, including per-port overrides (overrides can make a single port permissive while the port group looks strict).
- List port groups using VLAN 4095, VLAN trunking or private VLANs, and the VMs attached to them; mark which are approved appliances (virtual firewalls, IDS sensors).
- List all port mirroring sessions on vDS and Hyper-V port mirroring settings.
- On Hyper-V, export `Get-VMNetworkAdapter` settings for MAC spoofing, DHCP guard, router guard and VLAN mode.
- On KVM/OpenStack, check which ports have port security disabled or broad `allowed_address_pairs`.
- Map east-west flows between trust zones to plan distributed firewall rules.

### Phase 2 — Implement

1. **Lock down vSphere switch security policy** on every standard switch and distributed port group, and disallow per-port overrides.

```powershell
# PowerCLI: enforce Reject on standard switches and port groups
Get-VirtualSwitch -Standard | Get-SecurityPolicy |
  Set-SecurityPolicy -AllowPromiscuous $false -MacChanges $false -ForgedTransmits $false
Get-VirtualPortGroup -Standard | Get-SecurityPolicy |
  Set-SecurityPolicy -AllowPromiscuousInherited $true -MacChangesInherited $true `
    -ForgedTransmitsInherited $true
# Distributed port groups
Get-VDPortgroup | Get-VDSecurityPolicy |
  Set-VDSecurityPolicy -AllowPromiscuous $false -MacChanges $false -ForgedTransmits $false
# Report anything still permissive
Get-VDPortgroup | Get-VDSecurityPolicy |
  Where-Object { $_.AllowPromiscuous -or $_.MacChanges -or $_.ForgedTransmits }
```

2. **Approved exceptions only.** Virtual appliances that need promiscuous mode (IDS sensors, some nested labs, some clustering or load balancing products that use MAC changes) get a dedicated port group with a documented exception; use port mirroring to a sensor rather than promiscuous mode where possible.
3. **Block guest BPDUs and restrict VLANs.** Set the ESXi advanced option `Net.BlockGuestBPDU` to 1; assign one explicit VLAN per port group; remove VLAN 4095 and trunk ranges from general workloads; on physical uplinks allow only required VLANs and use an unused native VLAN.

```bash
# ESXi: drop BPDUs sent by guests
esxcli system settings advanced set -o /Net/BlockGuestBPDU -i 1
esxcli system settings advanced list -o /Net/BlockGuestBPDU
# Standard switch security policy via esxcli (p=promiscuous, m=MAC change, f=forged)
esxcli network vswitch standard policy security set -v vSwitch0 -p false -m false -f false
esxcli network vswitch standard policy security get -v vSwitch0
```

4. **Hyper-V guards and ACLs.** Turn on DHCP guard and router guard, keep MAC address spoofing off, disable port mirroring on workloads, and use port ACLs for coarse isolation.

```powershell
Get-VM | Get-VMNetworkAdapter |
  Set-VMNetworkAdapter -DhcpGuard On -RouterGuard On -MacAddressSpoofing Off -PortMirroring None
# Access mode VLAN per adapter, no trunk for general workloads
Set-VMNetworkAdapterVlan -VMName "app01" -Access -VlanId 120
# Example port ACL: deny app01 traffic to the management subnet
Add-VMNetworkAdapterAcl -VMName "app01" -RemoteIPAddress 10.0.0.0/24 `
  -Direction Both -Action Deny
Get-VMNetworkAdapter -VMName * |
  Select-Object VMName, DhcpGuard, RouterGuard, MacAddressSpoofing, PortMirroringMode
```

5. **KVM, libvirt and Open vSwitch.** Attach the libvirt `clean-traffic` nwfilter to guest interfaces (prevents MAC, IP and ARP spoofing), and keep Neutron port security enabled with security groups; avoid broad `allowed_address_pairs`.

```xml
<!-- libvirt domain XML interface excerpt -->
<interface type='bridge'>
  <source bridge='br-app'/>
  <mac address='52:54:00:12:34:56'/>
  <model type='virtio'/>
  <filterref filter='clean-traffic'>
    <parameter name='IP' value='10.20.1.15'/>
  </filterref>
</interface>
```

6. **Microsegmentation.** Deploy the NSX distributed firewall (with SpoofGuard for IP/MAC binding) or Hyper-V SDN / port ACLs, or OVS-based security groups; start with allow rules for known flows between tiers and a default deny between trust zones.
7. **Restrict network administration.** Limit vCenter `DVSwitch` and `DVPortgroup` modify privileges and port mirroring to the network team; require change tickets for policy changes.

### Phase 3 — Roll out

- **Pilot:** apply Reject policies and guards on a non-production cluster; watch for broken clustering, NLB, nested hypervisors and appliances.
- **Broad:** roll out port group by port group with exceptions documented; run the distributed firewall in log-only mode (allow-and-log default) to build the rule base.
- **Enforce:** switch the distributed firewall default to deny between zones, enforce configuration with scheduled compliance scripts.
- **Compatibility risks:** Microsoft NLB in unicast mode, some guest clustering, nested ESXi and network appliances need MAC changes, forged transmits or promiscuous mode; aggressive DFW rules can break dependencies discovered late. **Rollback:** per-port-group policy revert scripts and DFW rule sections that can be disabled quickly.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| vSwitch and port group security policy | Virtualization / network team | S |
| VLAN cleanup and uplink trunk pruning | Network team | M |
| Hyper-V guards and ACLs | Windows virtualization team | S |
| libvirt nwfilter and Neutron port security | Linux / cloud platform team | M |
| Distributed firewall design and rollout | Network security team | L |
| Drift detection and alerting | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy audit:** scheduled PowerCLI or esxcli reports show no port group or port with promiscuous mode, MAC changes or forged transmits accepted outside the exception list.
- **Hyper-V:** `Get-VMNetworkAdapter` output shows DhcpGuard and RouterGuard On for all workloads.
- **Functional tests (authorized, in scope, lab):** from a test VM, confirm that a changed guest MAC address loses connectivity, a test DHCP server in a guest is not reachable by other guests, and frames with a foreign VLAN tag are dropped.
- **Microsegmentation:** run connectivity tests between tiers and confirm only approved ports are reachable; review DFW hit counts for rules expected to be used.
- **Uplinks:** confirm physical switch trunks allow only the expected VLAN list and native VLAN is unused.

## 8. Detection and monitoring

**Log sources:** vCenter events (for example `DVPortgroupReconfiguredEvent` and distributed switch reconfiguration events), ESXi host logs, NSX distributed firewall logs, Hyper-V VMMS and switch logs, OVS and libvirt logs, NetFlow or IPFIX from the virtual switch, and physical switch logs (spanning tree changes, MAC flaps).

**Key signals:**
- Security policy changed to Accept on any port group, or a new port mirroring session.
- A VM moved to a different port group or VLAN outside a change ticket.
- DFW denies from one VM to many destinations (lateral movement scanning).
- MAC flapping or duplicate IP alerts involving VM MAC ranges; rogue DHCP offers seen on server VLANs.

```spl
index=vsphere_placeholder sourcetype=vcenter:events
  (event_type=DVPortgroupReconfiguredEvent OR event_type=DvsReconfiguredEvent
   OR message="*Promiscuous*" OR message="*ForgedTransmits*" OR message="*mirror*")
| lookup network_admins_placeholder user OUTPUT approved
| where isnull(approved)
| table _time, user, dvs, portgroup, message
```

**Expected false positives:** planned network changes, VM migrations between port groups during maintenance, approved IDS or packet capture appliances, and guest clustering failovers producing MAC moves.

## 9. Incident response playbook

1. **Triage:** identify the suspicious VM, port group, VLAN and the policy or change that enabled the behaviour; check vCenter events for who changed it.
2. **Contain:** move the VM to a quarantine port group or apply a deny-all DFW rule to it; revert the permissive policy; remove unauthorized mirroring sessions.
3. **Scope:** use flow logs and DFW logs to find which VMs the suspect communicated with, and which credentials or cleartext protocols may have been exposed.
4. **Eradicate:** rebuild or clean the compromised guest; revoke the account used for unauthorized switch changes and review management plane access.
5. **Recover:** rotate credentials seen in intercepted traffic, restore correct VLAN and port group assignments, and confirm guards and policies are re-applied.
6. **Lessons learned:** add the gap to compliance scripts, tighten exceptions, extend microsegmentation to the affected tier, and prefer encrypted protocols east-west.

## 10. Implementation checklist

- [ ] Promiscuous mode, MAC address changes and forged transmits = Reject on all vSS and dvPortgroups
- [ ] Per-port policy overrides disallowed or audited
- [ ] Exceptions documented on dedicated port groups only
- [ ] `Net.BlockGuestBPDU` = 1 on all ESXi hosts
- [ ] No VLAN 4095 or guest trunking for general workloads
- [ ] Physical uplink trunks pruned, unused native VLAN
- [ ] Hyper-V DHCP guard and router guard on, MAC spoofing off
- [ ] libvirt `clean-traffic` or Neutron port security on KVM workloads
- [ ] NSX DFW or equivalent default deny between trust zones
- [ ] Port mirroring and switch changes restricted by RBAC
- [ ] Alerts on security policy changes and new mirroring sessions
- [ ] Quarantine port group and runbook tested

## 11. References

- VMware (Broadcom) vSphere Security Guide — securing vSphere networking and standard switch security policies
- VMware (Broadcom) vSphere Security Configuration and Hardening Guide
- VMware (Broadcom) NSX Administration Guide — distributed firewall and SpoofGuard
- Microsoft Docs: Hyper-V Virtual Switch, and Set-VMNetworkAdapter and Add-VMNetworkAdapterAcl cmdlet references
- libvirt documentation: Network filters (nwfilter) and the `clean-traffic` filter
- OpenStack Neutron documentation: port security and security groups
- Open vSwitch documentation
- CIS VMware ESXi Benchmark — network section
- NIST SP 800-125B — Secure Virtual Network Configuration for Virtual Machine Protection
