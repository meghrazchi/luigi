# Flat networks and segmentation bypass

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Network pivoting and port forwarding through compromised hosts](../10-network/30-network-pivoting-and-port-forwarding-through-compromised-hos.md), [VLAN hopping](../10-network/13-vlan-hopping.md), [Firewall rule drift and overly permissive network ACLs](../10-network/36-firewall-rule-drift-and-overly-permissive-network-acls.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** MITRE ATT&CK T1021, T1046, T1570 (mitigation M1030 Network Segmentation) / NIST SP 800-207 / NIST SP 800-82 Rev. 3 / CIS Controls v8 12.2 / PCI DSS v4.0 11.4.5

## 1. Summary

A flat network is one where most hosts can reach most other hosts on most ports: workstations can talk to each other, to servers' admin ports, to domain controllers on every service, and sometimes to backup, BMC and OT systems. In such a network one compromised laptop is effectively adjacent to everything, which is why ransomware can spread from a single phishing click to thousands of machines in hours. Segmentation bypass is the related failure where segments exist on paper but are undermined by broad "any" rules, shared management paths, dual-homed hosts or forgotten trunks. The control that matters most is a deny-by-default zone model enforced in two places, network firewalls between zones and host firewalls inside them, so that each system accepts only the flows its role requires, especially for administrative protocols.

## 2. How the attack works

Segmentation limits blast radius; flat networks remove that limit. Attackers do not need special techniques in a flat network, only reachability.

In depth:
- **Workstation-to-workstation reach.** Clients rarely need to accept SMB, RPC, WinRM or RDP from other clients, yet in flat networks they do. Worms and ransomware (WannaCry and NotPetya in 2017 are the classic examples) spread laterally across exactly these paths.
- **Unrestricted access to tier-0 services.** Any workstation can reach domain controllers, hypervisor management, backup consoles, BMCs and database admin ports, so stolen credentials can be used from anywhere and backups can be destroyed before encryption begins.
- **"Segmented" but not really.** Common bypasses include firewall rules permitting `any` service between zones, management VLANs reachable from user VLANs, dual-homed servers bridging zones, jump hosts with unrestricted outbound reach, overlapping VPN and cloud peering routes, shared services (monitoring, patching, backup agents) with inbound admin rights to every zone, and switch misconfigurations that allow VLAN hopping.
- **Discovery.** In a flat network, a single scan from a foothold reveals the whole estate, which accelerates targeting (ATT&CK T1046).
- **OT and IoT exposure.** Building systems, cameras, medical devices and industrial controllers placed on the corporate network inherit all of its threats.

How attackers move once they have a foothold is covered in [Network pivoting](../10-network/30-network-pivoting-and-port-forwarding-through-compromised-hos.md); this entry is about the architecture that determines how far they can get.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Foothold on a workstation"] --> B["Discovers entire estate in one scan"]
    B --> C["Reaches other workstations via SMB, RDP, WinRM"]
    B --> D["Reaches DCs, hypervisors, backups, BMCs"]
    C --> E["Mass lateral spread"]
    D --> F["Domain takeover and backup destruction"]
    E --> G["Ransomware or data theft at scale"]
    F --> G
    HFW["Host firewall blocks client-to-client admin ports"] -.blocks.-> C
    ZONE["Zone firewalls with deny-by-default"] -.blocks.-> B
    TIER["Admin tiering and PAW-only access to tier 0"] -.blocks.-> D
    MICRO["Microsegmentation per application"] -.blocks.-> E
    BKP["Isolated backup network and immutable copies"] -.blocks.-> F
    B --> DET["Detect: internal scan and new east-west admin flows"]
```

## 4. Threat model

- **Preconditions:** routing and firewall policy allow broad host-to-host and cross-zone connectivity; host firewalls are off or permissive; administrative protocols are reachable from user networks.
- **Assets at risk / impact:** every reachable host; identity infrastructure; backup and recovery systems; regulated environments (cardholder data, health records) whose compliance scope expands to the entire flat network; safety of OT processes.
- **Affected environments:** campus and branch LANs, data centers with large server VLANs, VPN address pools routed to everything, cloud VPCs with permissive security groups and peering, Kubernetes clusters without network policy, OT networks connected to IT.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Zone model: users, servers by tier, management, backup, OT, guest, IoT | Prevent | P1 |
| Network | Deny-by-default firewalls between zones with documented flows | Prevent | P1 |
| Host | Windows/Linux host firewalls block inbound admin protocols from clients | Prevent | P1 |
| Network | Private VLANs or client isolation on access and Wi-Fi | Prevent | P2 |
| Identity | Admin tiering; tier-0 reachable only from PAWs/jump hosts | Prevent | P1 |
| Data center | Microsegmentation (agent or hypervisor based) per application | Prevent | P2 |
| Recovery | Isolated backup network, immutable backups | Prevent | P1 |
| Governance | Rule review, segmentation testing after changes | Detect | P2 |
| Monitoring | East-west flow analytics; internal scan detection | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the current zone map from routing tables, firewall configs, VLAN databases, cloud VPC/peering and VPN pools.
- Collect a month of east-west flow data (NetFlow/IPFIX, Zeek, VPC flow logs) and build a flow matrix by role: which sources actually use SMB, RDP, WinRM, SSH, LDAP, Kerberos, database and backup ports to which destinations.
- Run authorized, in-scope reachability tests from a representative workstation, VPN client, guest device and server toward tier-0 systems, backups, BMCs and OT.
- List rules with `any` service or `any` destination, dual-homed hosts, and shared-service accounts with admin rights everywhere.

### Phase 2 — Implement

1. **Define zones and allowed flows.** Document a small set of zones and an explicit flow matrix (source zone, destination zone, port, purpose, owner). Everything else is denied and logged.
2. **Host firewalls on workstations.** Block inbound SMB, RPC, WinRM and RDP from other client subnets; allow only from management hosts. Deploy via GPO or Intune (shown as PowerShell for clarity).

```powershell
$mgmt = '10.50.10.0/24'   # PAWs and management servers
New-NetFirewallRule -DisplayName 'Block client-to-client admin' -Direction Inbound `
  -Protocol TCP -LocalPort 135,139,445,3389,5985,5986 -RemoteAddress 10.60.0.0/16 `
  -Action Block -Profile Domain
New-NetFirewallRule -DisplayName 'Allow admin from management' -Direction Inbound `
  -Protocol TCP -LocalPort 135,445,3389,5985,5986 -RemoteAddress $mgmt `
  -Action Allow -Profile Domain
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block `
  -LogBlocked True -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
```

Note: in Windows Firewall, explicit block rules override allow rules; keep the management subnet out of the blocked range.

3. **Zone firewalls.** Place an internal firewall (or VRF plus ACLs) between user, server, management, backup and OT zones, with logging on the default deny.

```text
# nftables on a Linux zone gateway (excerpt)
table inet zones {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "users" oifname "servers" tcp dport { 443, 1433 } accept
    iifname "mgmt"  oifname "servers" tcp dport { 22, 3389, 5986 } accept
    iifname "servers" oifname "backup" tcp dport 10000 accept
    log prefix "zone-deny " counter drop
  }
}
```

4. **Protect tier 0 and backups.** Domain controllers, identity providers, hypervisor management, backup servers and BMCs accept administrative connections only from PAWs or jump hosts; backup storage sits in its own zone with immutable or offline copies.
5. **Access-layer isolation.** Use private VLANs (isolated ports) or Wi-Fi client isolation for user and IoT segments where peer traffic is not needed; put IoT, building systems and printers in their own zones.
6. **Microsegmentation.** In data centers and cloud, use identity- or tag-based policies (security groups referencing other groups, Kubernetes `NetworkPolicy`, agent-based segmentation) so each application tier talks only to its neighbours.

```hcl
resource "aws_security_group_rule" "db_from_app_only" {
  type                     = "ingress"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.app.id
  protocol                 = "tcp"
  from_port                = 5432
  to_port                  = 5432
  description              = "App tier to PostgreSQL only"
}
```

7. **Close bypasses.** Remove dual-homed hosts, scope VPN pools to the zones users need, remove `any` rules, restrict shared-service agents to the ports they use, and harden trunks against [VLAN hopping](../10-network/13-vlan-hopping.md).
8. **OT boundary.** Separate IT and OT with a DMZ and conduits following IEC 62443 zones-and-conduits; no direct IT-to-OT routing.

### Phase 3 — Roll out

- **Pilot:** enable workstation host-firewall rules in audit (log-only) mode for one department; review blocked-would-be flows; then enforce.
- **Broad:** introduce zone firewalls in monitor mode using the measured flow matrix, then switch to deny per zone pair; start with tier 0 and backups, which have the biggest risk reduction.
- **Enforce:** change management requires a flow-matrix entry for every new rule; quarterly segmentation tests and rule recertification.
- **Compatibility risks:** undocumented application dependencies, software distribution and remote support tools that need inbound access, peer-to-peer update caching, printers and scanners. **Rollback:** each rule set is versioned; revert a zone pair to permit-and-log while the missing flow is documented.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Zone model and flow matrix | Network / security architecture | M |
| Workstation host firewall policy | Endpoint engineering | M |
| Internal zone firewalls | Network security | L |
| Tier-0 and backup isolation | Identity and infrastructure teams | M |
| Microsegmentation for data center and cloud | Platform / cloud engineering | L |
| Segmentation testing and rule recertification | Security assurance | M |

## 7. Verification and testing

- Authorized reachability tests from each zone (workstation, VPN, guest, server, IoT) confirm only flow-matrix entries succeed; repeat after every major change and at least annually (PCI DSS requires segmentation testing for in-scope environments).
- From a test workstation, connections to another workstation on 445/3389/5985 fail; from a PAW they succeed.
- `Get-NetFirewallProfile | Select Name, Enabled, DefaultInboundAction` shows enabled and Block on all profiles.
- Firewall rule analysis tools report no `any`-service rules between zones; IaC policy checks (for example OPA/Conftest or cloud policy) reject security groups open to whole VPC CIDRs on admin ports.
- Tabletop or purple-team exercise (authorized, in scope) shows a simulated foothold cannot reach domain controllers' admin ports or backup consoles.

## 8. Detection and monitoring

**Log sources:** internal firewall logs (especially default-deny hits), Windows Firewall logs, NetFlow/IPFIX, Zeek `conn.log`, VPC flow logs, EDR network telemetry.

**Key signals:**
- One internal host connecting to many internal hosts on admin ports in a short window (scan or worm behaviour).
- New source-destination pairs on SMB, RDP, WinRM or SSH that are not in the flow matrix.
- Default-deny hits from user zones toward tier-0, backup or OT zones.
- Firewall rule changes that add `any` services or new cross-zone permits.

```spl
index=netflow dest_port IN (135,445,3389,5985,5986,22)
| lookup zone_by_subnet ip AS src_ip OUTPUT zone AS src_zone
| lookup zone_by_subnet ip AS dest_ip OUTPUT zone AS dest_zone
| where src_zone="users" AND dest_zone IN ("users","tier0","backup")
| bin _time span=10m
| stats dc(dest_ip) AS targets values(dest_port) AS ports BY _time src_ip src_zone
| where targets > 15
```

**Expected false positives:** vulnerability scanners, IT asset discovery, software deployment and remote support tools, PAWs and jump hosts, peer-to-peer update caching.

## 9. Incident response playbook

1. **Triage:** identify the initial host and map every internal destination it reached using flow data; check whether tier-0 or backup zones were touched.
2. **Contain:** apply emergency deny rules between affected zones (pre-staged "break glass" policies), isolate infected hosts via EDR, and protect backups by cutting their network paths.
3. **Eradicate:** remove malware and attacker access from each reached host; reset credentials exposed on those hosts.
4. **Recover:** restore from isolated, verified backups; reconnect zones gradually under the stricter rule set.
5. **Lessons learned:** convert the emergency rules that did not break business into permanent policy; prioritize the segmentation gaps the attacker used.

## 10. Implementation checklist

- [ ] Zone model and flow matrix documented and owned
- [ ] Workstation host firewalls block client-to-client admin protocols
- [ ] Deny-by-default firewalls between user, server, management, backup and OT zones
- [ ] Tier-0 systems and BMCs reachable only from PAWs or jump hosts
- [ ] Backup infrastructure isolated with immutable copies
- [ ] IoT, printers and building systems in separate zones
- [ ] Dual-homed hosts removed; VPN pools scoped
- [ ] Cloud security groups reference groups, not broad CIDRs, for admin ports
- [ ] Kubernetes namespaces default-deny NetworkPolicy
- [ ] East-west flow monitoring with internal scan alerts
- [ ] Pre-staged emergency segmentation rules for incident containment
- [ ] Segmentation testing after major changes and at least annually

## 11. References

- NIST SP 800-207 Zero Trust Architecture
- NIST SP 800-41 Rev. 1 Guidelines on Firewalls and Firewall Policy
- NIST SP 800-82 Rev. 3 Guide to Operational Technology Security; ISA/IEC 62443-3-2 zones and conduits
- CIS Controls v8 — Safeguard 12.2 Establish and Maintain a Secure Network Architecture; Safeguard 4.5 host-based firewalls on end-user devices
- PCI DSS v4.0 — Requirement 1 network security controls and 11.4.5 segmentation testing
- Microsoft Learn: Enterprise access model (privileged access tiering); Windows Defender Firewall with Advanced Security
- MITRE ATT&CK Mitigation M1030 Network Segmentation
- CISA guidance on network segmentation and ransomware (Stop Ransomware guide)
