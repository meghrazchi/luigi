# VLAN hopping

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [VLAN hopping (link layer)](../06-protocol-link-layer/07-vlan-hopping.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [MAC flooding / CAM table overflow](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md)
> **Standards:** IEEE 802.1Q — no well-established CWE/ATT&CK/CAPEC mapping for this technique

## 1. Summary

VLAN hopping lets an attacker on one VLAN send traffic into VLANs they should not reach, either by double-tagging frames or by tricking a switch port into becoming a trunk. It defeats VLAN-based segmentation, which many organizations rely on to separate users, servers, voice, management and OT. The control that matters most is hard-coding every user port as an access port with DTP disabled, and using a dedicated unused native VLAN on statically configured, pruned trunks.

## 2. How the attack works

Double-tagging frames or negotiating a trunk lets traffic cross into VLANs the attacker should not reach.

Double-tagging exploits a switch stripping the outer tag and forwarding by the inner one: if the attacker's access VLAN equals the trunk's native VLAN, the first switch removes the outer tag and sends the frame untagged across the trunk, and the next switch forwards it according to the remaining inner tag. This is one-way (replies do not return) but sufficient for some attacks. Switch spoofing coaxes a port into trunk mode carrying all VLANs by speaking Dynamic Trunking Protocol (DTP) on a port left in a dynamic mode — both defeat VLAN segmentation. Neither works if access ports cannot negotiate trunking and no user VLAN is the native VLAN of any trunk.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker on user access port"] --> A2["Port negotiates trunk via DTP"]
    A1 --> A3["Sends double-tagged frames, outer tag equals native VLAN"]
    A2 --> A4["Attacker receives and sends on all VLANs"]
    A3 --> A5["Inner-tagged frame delivered into target VLAN"]
    C1["switchport mode access and nonegotiate"] -.blocks.-> A2
    C2["Unused native VLAN, vlan dot1q tag native"] -.blocks.-> A3
    C3["Trunk allowed VLAN pruning"] -.blocks.-> A4
    C4["Unused ports shut in black hole VLAN"] -.blocks.-> A1
    D1["Detect: DTP-5-TRUNKPORTON, NATIVE_VLAN_MISMATCH, double-tagged frames"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Attacker has a port or device on a switched network; access ports left in `dynamic auto`/`dynamic desirable` (some platforms' default) or user VLAN equals trunk native VLAN (often VLAN 1); trunks carry unnecessary VLANs.
- **Assets at risk / impact:** Segmented networks (server, management, voice, OT, PCI) become reachable; bypass of firewall policies enforced between VLANs; access to management interfaces.
- **Affected environments:** Cisco and other switches supporting DTP or similar negotiation; any 802.1Q network with VLAN 1 as native and in use; virtual switches allowing guests to send tagged frames.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | User ports `switchport mode access` + `nonegotiate` | Prevent | P1 |
| Switch | Static trunks with `nonegotiate` | Prevent | P1 |
| Switch | Dedicated unused native VLAN (not VLAN 1 or a data VLAN) | Prevent | P1 |
| Switch | `vlan dot1q tag native` where supported | Prevent | P2 |
| Switch | Prune trunks to required VLANs | Prevent | P1 |
| Switch | Unused ports shut in black-hole VLAN | Prevent | P2 |
| Virtualisation | Reject guest VLAN tagging on vSwitch port groups | Prevent | P2 |
| Monitoring | DTP and native-VLAN mismatch syslog, IDS double-tag detection | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Collect `show interfaces switchport` from all switches; flag ports with "Administrative Mode: dynamic" or "Negotiation of Trunking: On".
- `show interfaces trunk` to list trunks, native VLANs and allowed VLANs; flag native VLAN 1 or any data VLAN, and "all" allowed.
- Identify unused ports (no link for 30+ days) and whether they sit in active VLANs.
- Check hypervisor port groups for VLAN 4095 (trunk to guest) or equivalent.

### Phase 2 — Implement

1. Hard-code every user port as access with DTP off; configure trunks statically with `switchport nonegotiate`, a dedicated native VLAN and pruned allowed list; shut unused ports in a black-hole VLAN:

```text
vlan 998
 name BLACKHOLE
vlan 999
 name NATIVE-UNUSED
interface range GigabitEthernet1/0/1 - 46
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate
interface GigabitEthernet1/0/48
 switchport mode trunk
 switchport nonegotiate
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,20,30
interface GigabitEthernet1/0/47
 switchport access vlan 998
 shutdown
```

2. Tag the native VLAN where supported, so untagged frames are not accepted on trunks:

```text
vlan dot1q tag native
```

3. Do not use VLAN 1 for any user, voice or management traffic; disable unnecessary protocols on access ports (CDP/LLDP toward untrusted endpoints, if not needed for phones).
4. Juniper EX ports are access by default and do not run DTP, so focus on explicit trunk VLAN membership there:

```text
set interfaces ge-0/0/47 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/47 unit 0 family ethernet-switching vlan members [ USERS VOICE SERVERS ]
set interfaces ge-0/0/47 native-vlan-id 999
```

5. VMware vSphere: avoid VLAN ID 4095 (Virtual Guest Tagging) on port groups unless required; on distributed switches set explicit VLAN IDs per port group.
6. Enforce the templates via configuration compliance (e.g. Ansible, Nornir, Batfish) so drift is caught.

### Phase 3 — Roll out

- **Pilot:** Apply to one access switch stack and verify phones, APs and docking stations still work.
- **Broad:** Change native VLAN on both ends of each trunk in a maintenance window (mismatches break traffic and trigger CDP warnings).
- **Enforce:** Compliance jobs alert on any access port in dynamic mode or trunk with VLAN 1 native.
- **Compatibility risks:** APs and hypervisor uplinks that need trunks must be explicitly configured; changing native VLAN on one end only causes outages; `vlan dot1q tag native` affects devices sending untagged control traffic on trunks. **Rollback:** restore saved running configuration per switch; revert native VLAN on both ends together.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Port and trunk audit | Network engineering | S |
| Access port hardening | Network engineering | M |
| Trunk native VLAN and pruning changes | Network engineering | M |
| Unused port shutdown | Network operations | S |
| vSwitch tagging review | Virtualisation team | S |
| Compliance automation | Network automation | M |

## 7. Verification and testing

- `show interfaces switchport` shows "Negotiation of Trunking: Off" on every port.
- `show interfaces trunk` shows only intended trunks, native VLAN 999 and the pruned allowed VLANs.
- `show vlan brief` shows no user ports in VLAN 1 and unused ports in VLAN 998.
- Batfish or a compliance script assertion (pseudo-check):

```python
for intf in parse_switchport(show_output):
    if intf.admin_mode.startswith("dynamic"):
        fail(f"{intf.name} negotiates trunking")
    if intf.is_trunk and intf.native_vlan in (1, *DATA_VLANS):
        fail(f"{intf.name} uses data/VLAN 1 as native")
```

- In an authorized, in-scope lab test, a test device sending DTP or double-tagged frames from an access port should not receive trunk status or reach another VLAN.

## 8. Detection and monitoring

- **Log sources:** Switch syslog, NAC, IDS sensors on access segments, configuration-change logs (AAA accounting).
- **Key signals:** `%DTP-5-TRUNKPORTON` for unexpected ports, `%CDP-4-NATIVE_VLAN_MISMATCH`, configuration changes to `switchport mode` outside change windows; IDS sensors can flag double-tagged (802.1Q-in-802.1Q) frames on access segments.
- **Example detection (SPL):**

```text
index=network sourcetype=cisco:ios "%DTP-5-TRUNKPORTON"
| rex "Port (?<interface>\S+) has become dot1q trunk"
| lookup approved_trunks host interface OUTPUT approved
| where isnull(approved)
| table _time host interface
```

- **Expected false positives:** Newly installed APs or hypervisor hosts on planned trunks not yet added to the approved list; native VLAN mismatches during maintenance.

## 9. Incident response playbook

1. **Triage:** Identify the port that became a trunk or emitted double-tagged frames, the connected MAC and the VLANs reachable.
2. **Contain:** Shut the port or set it to access mode in the black-hole VLAN; quarantine the device via NAC.
3. **Eradicate:** Apply the hardened template to the switch; investigate the device and what it accessed in other VLANs (firewall, NetFlow, server logs).
4. **Recover:** Restore legitimate connectivity for the port; rotate credentials of management interfaces reachable from the exposed VLANs.
5. **Lessons learned:** Close template gaps, add compliance checks, review physical port security and 802.1X coverage.

## 10. Implementation checklist

- [ ] All switch ports audited for dynamic mode
- [ ] User ports set to `switchport mode access` and `nonegotiate`
- [ ] Trunks static with `nonegotiate`
- [ ] Dedicated unused native VLAN on all trunks (not VLAN 1 or data)
- [ ] `vlan dot1q tag native` enabled where supported
- [ ] Trunk allowed VLAN lists pruned
- [ ] VLAN 1 not used for user, voice or management traffic
- [ ] Unused ports shut down in black-hole VLAN
- [ ] vSwitch guest tagging (VLAN 4095) reviewed
- [ ] Compliance automation detects drift
- [ ] Alerts on DTP trunk-up and native VLAN mismatch

## 11. References

- Cisco Catalyst configuration guides: Configuring VLANs and VLAN Trunks; Layer 2 security best practices
- CIS Cisco IOS Benchmark
- Juniper EX documentation: Configuring VLANs and trunk ports (ELS)
- VMware vSphere Security Guide (VLAN tagging modes)
- NSA Network Infrastructure Security Guide
- IEEE 802.1Q standard
