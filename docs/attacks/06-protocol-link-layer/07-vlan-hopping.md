# VLAN hopping

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [VLAN hopping (network view)](../10-network/13-vlan-hopping.md), [MAC flooding (CAM table overflow)](02-mac-flooding-cam-table-overflow.md), [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md), [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md)
> **Standards:** MITRE ATT&CK T1599 (Network Boundary Bridging)

## 1. Summary

VLANs are widely relied on to separate guest, corporate, management and OT networks. VLAN hopping exploits switch defaults — negotiating a trunk via DTP (switch spoofing) or sending double-tagged frames through the native VLAN — to push traffic into a VLAN the attacker should not reach. The control that matters most is **disabling trunk negotiation on every port** (static access ports with `nonegotiate`) and **never carrying user traffic on the native VLAN** (dedicated unused native VLAN, or tagging the native VLAN), with trunks pruned to required VLANs.

## 2. How the attack works

VLANs segment a switched network. By exploiting switch defaults — sending a frame with two VLAN tags (double-tagging), or negotiating a trunk via DTP (switch spoofing) — an attacker pushes traffic into a VLAN they should not reach, crossing a segmentation boundary.

In double-tagging, the first switch strips the outer tag (matching the native VLAN of the trunk) and forwards the frame with the inner tag into the target VLAN; this is one-way but sufficient to deliver packets. In switch spoofing, the attacker's port is coaxed into becoming a trunk that carries every VLAN, giving bidirectional access. Both defeat the isolation that VLANs are relied upon to provide, which matters when VLANs separate guest from corporate or OT networks.

A related risk: a rogue trunk participating in VTP can rewrite the VLAN database across the domain.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on access port"] --> A2["Negotiates trunk via DTP"]
  A1 --> A3["Sends double-tagged frame on native VLAN"]
  A2 --> A4["Port becomes trunk carrying all VLANs"]
  A3 --> A5["Outer tag stripped, inner tag forwards to target VLAN"]
  A4 --> A6["Access to restricted VLAN"]
  A5 --> A6
  A4 --> A7["Rogue VTP updates rewrite VLAN database"]

  C1["switchport mode access plus nonegotiate"] -.blocks.-> A2
  C2["Native VLAN unused ID, never on access ports"] -.blocks.-> A3
  C3["vlan dot1q tag native"] -.blocks.-> A5
  C4["Prune trunks - allowed vlan list"] -.blocks.-> A6
  C5["VTP transparent or VTPv3 with password"] -.blocks.-> A7
  C6["Inter-VLAN firewalling - L3 ACLs"] -.blocks.-> A6

  D1["Detect: DTP-5-TRUNKPORTON"] -.observes.-> A4
  D2["Detect: 802.1Q tagged frames on access ports"] -.observes.-> A3
```

## 4. Threat model

- **Preconditions:** Access to a switch port left in dynamic DTP mode (default on some platforms), or an access port whose VLAN equals the trunk's native VLAN (for double-tagging); trunks carrying unnecessary VLANs.
- **Assets at risk / impact:** Segmentation between guest, corporate, management, PCI and OT networks; management interfaces reachable only on management VLANs; compliance scope reduction claims that rely on VLAN separation.
- **Affected environments:** Cisco and other enterprise switches with DTP or permissive defaults, campus access layers, data-center ToR switches, virtual switches that allow guest VLAN tagging (VGT).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Access ports | `switchport mode access`, explicit access VLAN, `switchport nonegotiate` | Prevent | P1 |
| Trunks | Static trunk with `nonegotiate`; native VLAN set to unused ID; `allowed vlan` pruning | Prevent | P1 |
| Global | `vlan dot1q tag native` where supported | Prevent | P2 |
| Unused ports | Black-hole VLAN with no SVI, `shutdown` | Prevent | P1 |
| VTP | `vtp mode transparent` or VTPv3 with password | Prevent | P2 |
| Architecture | Inter-VLAN traffic through firewall/ACLs, not only VLAN boundaries | Prevent | P2 |
| Virtualization | Disallow guest VLAN tagging except where required | Prevent | P3 |
| Monitoring | DTP/config-change syslog; tagged frames on access ports | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find ports that could negotiate trunks: `show interfaces switchport | include Name|Administrative Mode|Negotiation` (look for "dynamic auto/desirable" or "Negotiation of Trunking: On").
- List trunks and their native and allowed VLANs: `show interfaces trunk`.
- Identify access ports assigned to VLAN 1 or to any VLAN used as a native VLAN on trunks.
- Check VTP mode and domain password (`show vtp status`).
- Review where VLAN boundaries are the only control between trust zones (no inter-VLAN ACL/firewall).

### Phase 2 — Implement

1. **User ports:** static access with DTP off.
2. **Trunks:** hard-code trunk mode with `nonegotiate`, set the native VLAN to a dedicated unused ID, and prune.
3. **Tag the native VLAN globally** where supported so double-tagged frames cannot be stripped into another VLAN.

```text
vlan dot1q tag native
interface range GigabitEthernet1/0/1 - 46
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate
interface GigabitEthernet1/0/48
 switchport mode trunk
 switchport nonegotiate
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,20,30
```

4. **Unused ports:** black-hole VLAN with no SVI/routing, and shut.

```text
vlan 998
 name BLACKHOLE
interface range GigabitEthernet1/0/40 - 46
 description UNUSED
 switchport mode access
 switchport access vlan 998
 switchport nonegotiate
 shutdown
```

5. **VTP:** `vtp mode transparent` (or `off` where supported), or VTPv3 with a password and a designated primary server, so a rogue trunk cannot rewrite the VLAN database.
6. **Defense in depth:** enforce inter-zone policy with L3 ACLs or firewalls between VLANs; put management interfaces on a management VLAN reachable only from jump hosts.
7. **Virtual switches:** set port groups to specific VLAN IDs rather than trunk/VGT mode (VLAN 4095 on VMware standard switches) except for appliances that need it.

### Phase 3 — Roll out

- **Pilot:** apply to one access switch; validate phones (voice VLAN), APs (often trunks) and hypervisor uplinks.
- **Broad:** roll out per closet using templates; coordinate native VLAN changes on both ends of each trunk in the same window.
- **Enforce:** configuration compliance rules (no dynamic ports, native VLAN = 999 on trunks, no user VLAN equal to native VLAN, unused ports shut).
- **Compatibility risks:** native VLAN mismatch causes CDP warnings and traffic loss; `vlan dot1q tag native` affects untagged control traffic on some devices; APs/IP phones may rely on untagged native VLAN — assign explicit VLANs.
- **Rollback:** restore saved interface configuration; revert native VLAN on both ends of the trunk.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Access/trunk port templates | Network engineering | M |
| Native VLAN migration | Network engineering | M |
| Unused port shutdown | Network operations | S |
| Inter-VLAN firewall policy | Network security | M |
| Config compliance and syslog alerting | NOC / detection engineering | S |

## 7. Verification and testing

- `show interfaces <if> switchport` shows "Administrative Mode: static access" and "Negotiation of Trunking: Off" on user ports.
- `show interfaces trunk` lists only intended trunks with native VLAN 999 and pruned VLAN lists.
- `show vlan dot1q tag native` confirms native tagging; `show vtp status` shows transparent/off or VTPv3 with password.
- `show interfaces status | include disabled` shows unused ports shut in VLAN 998.
- Authorized, in-scope: in a scheduled test on a pilot switch, attempt DTP negotiation from a lab host and confirm the port remains access; send a test double-tagged frame and confirm it does not reach the target VLAN (capture on a monitor port in that VLAN).

## 8. Detection and monitoring

**Log sources:** switch syslog, configuration management (diffs), NDR/IDS on SPAN ports, NetFlow.

**Key signals:** `%DTP-5-TRUNKPORTON` (a port became a trunk), `%SYS-5-CONFIG_I` changes outside change windows, link-up events on ports that should be shut, `%CDP-4-NATIVE_VLAN_MISMATCH`, 802.1Q-tagged frames arriving on access ports.

```yaml
title: Switch port unexpectedly became a trunk
logsource:
  product: cisco
  service: syslog
detection:
  trunk:
    message|contains: '%DTP-5-TRUNKPORTON'
  native_mismatch:
    message|contains: '%CDP-4-NATIVE_VLAN_MISMATCH'
  condition: trunk or native_mismatch
fields: [host, message]
falsepositives:
  - Planned trunk provisioning during change windows
level: high
```

**Expected false positives:** planned trunk provisioning, AP or hypervisor deployments, cabling changes during maintenance.

## 9. Incident response playbook

1. **Triage:** identify the port, connected MAC and location; determine which VLANs were reachable while the condition existed.
2. **Contain:** shut the port; revert it to static access; if VTP changes occurred, restore the VLAN database from backup.
3. **Eradicate:** remove the rogue device; fix templates that left the port dynamic or the native VLAN in use.
4. **Recover:** restore normal service; review logs of systems in reachable VLANs for access from the rogue MAC/IP.
5. **Lessons learned:** add compliance rules for the gap; strengthen inter-VLAN filtering for sensitive zones.

## 10. Implementation checklist

- [ ] All user ports static access with `nonegotiate`
- [ ] Trunks static with `nonegotiate`
- [ ] Native VLAN set to dedicated unused ID on all trunks
- [ ] No access port in the native VLAN or VLAN 1
- [ ] Trunks pruned with `allowed vlan`
- [ ] `vlan dot1q tag native` enabled where supported
- [ ] Unused ports in black-hole VLAN and shut
- [ ] VTP transparent/off or VTPv3 with password
- [ ] Inter-VLAN firewall/ACL policy for sensitive zones
- [ ] vSwitch VLAN trunking limited to required VMs
- [ ] Config compliance checks automated
- [ ] Syslog alerts for TRUNKPORTON and native VLAN mismatch

## 11. References

- Cisco Catalyst configuration guides: "Configuring VLANs", "Configuring VTP", and the "Layer 2 security best practices" guidance
- IEEE 802.1Q (Bridges and Bridged Networks)
- CIS Cisco IOS Benchmark
- NIST SP 800-125B (Secure Virtual Network Configuration for VM Protection)
- NIST SP 800-215
