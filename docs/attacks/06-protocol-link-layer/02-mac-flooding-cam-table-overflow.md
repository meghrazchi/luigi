# MAC flooding (CAM table overflow)

> **Category:** Protocol / link layer · **Part:** Part I — Low-level · **Severity:** Medium · **Related:** [Packet sniffing](../10-network/07-packet-sniffing.md), [ARP spoofing / poisoning](01-arp-spoofing-poisoning.md), [DHCP starvation / rogue DHCP](03-dhcp-starvation-rogue-dhcp.md), [VLAN hopping](07-vlan-hopping.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** MITRE ATT&CK T1040 (Network Sniffing)

## 1. Summary

A switch learns which MAC address lives on which port in a fixed-size CAM table. Flooding frames with thousands of random source MACs fills the table, after which many switches flood unknown-destination traffic out of every port, letting an attacker on any port sniff traffic meant for others (and degrading the network). The control that matters most is **port security limiting MAC addresses per access port**, combined with 802.1X so unknown devices cannot use the port at all.

## 2. How the attack works

A switch learns which MAC is on which port in a fixed-size table. Flooding the switch with countless fake MACs overflows that table; many switches then fail open and broadcast all traffic to every port, letting the attacker sniff traffic that should have been switched privately.

The switch's CAM table maps MAC addresses to ports and has a finite size. Flooding thousands of frames with random source MACs fills it; once full, the switch can no longer learn new entries and falls back to flooding unknown-destination frames out of every port, effectively turning the switch into a hub and letting the attacker sniff traffic meant for other ports. It is noisy and easy to detect, but trivial to launch from an unsecured port.

Side effects defenders notice: high CPU on the switch, MAC-move/flap messages, degraded performance across the VLAN, and in some designs spillover to upstream switches that share the VLAN.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker on unsecured access port"] --> A2["Sends frames with random source MACs"]
  A2 --> A3["CAM table fills to capacity"]
  A3 --> A4["Switch floods unknown unicast to all ports"]
  A4 --> A5["Attacker sniffs other hosts' traffic"]

  C1["802.1X - unauthenticated port stays closed"] -.blocks.-> A1
  C2["Port security - max 1 to 3 MACs per port"] -.blocks.-> A2
  C3["Violation shutdown or restrict"] -.blocks.-> A3
  C4["Small VLANs limit flooding domain"] -.blocks.-> A4
  C5["Encryption - TLS, SSH, MACsec"] -.blocks.-> A5

  D1["Detect: PSECURE_VIOLATION syslog"] -.observes.-> A2
  D2["Detect: SNMP CAM utilization spike"] -.observes.-> A3
```

## 4. Threat model

- **Preconditions:** Physical or logical access to a switch port without port security or 802.1X (open office jacks, meeting rooms, compromised VM on a virtual switch without MAC limits).
- **Assets at risk / impact:** Confidentiality of unencrypted traffic on the VLAN; availability (switch CPU exhaustion, flooding degrades the segment); stepping stone for ARP spoofing and other on-path attacks.
- **Affected environments:** Campus access switches, unmanaged or legacy switches, virtual switches (hypervisor vSwitches with MAC learning), lab and OT networks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch port | Port security with `maximum` 1–3 and violation action | Prevent | P1 |
| Switch port | Sticky MAC learning saved to config | Prevent | P2 |
| Access control | 802.1X with RADIUS/NPS/ISE; MAB only for inventoried devices | Prevent | P1 |
| Switch | Err-disable recovery with interval | Respond | P2 |
| Physical | Disable unused ports | Prevent | P1 |
| Virtualization | vSwitch MAC address change / forged transmits rejected | Prevent | P2 |
| Design | Small VLANs; encryption (TLS/SSH, MACsec where supported) | Prevent | P2 |
| Monitoring | Port security syslog; SNMP CAM utilization trending | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List access ports without port security (`show port-security` compares against `show interfaces status`).
- Record CAM capacity per platform and current utilization (`show mac address-table count`).
- Identify ports that legitimately need multiple MACs (IP phone plus PC, docking stations, small unmanaged switches, hypervisors) to size the maximum.
- Check whether 802.1X/NAC exists and which devices need MAB.
- Review hypervisor vSwitch security settings.

### Phase 2 — Implement

1. **Port security on every access port:** `switchport mode access`, `switchport port-security`, `switchport port-security maximum <n>` (typically 1–3: PC + IP phone), and a violation mode (`shutdown` for strictness, `restrict` to drop and log).
2. **Sticky learning** so learned MACs are written to the running config; save to persist across reloads.
3. **Err-disable recovery** with an interval so ports return automatically after an incident is handled.

```text
interface range GigabitEthernet1/0/1 - 46
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation shutdown
 switchport port-security mac-address sticky
errdisable recovery cause psecure-violation
errdisable recovery interval 600
```

4. **802.1X** backed by RADIUS/NPS/ISE, with MAB only for an inventoried device list:

```text
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
dot1x system-auth-control
interface range GigabitEthernet1/0/1 - 46
 authentication port-control auto
 authentication host-mode multi-domain
 dot1x pae authenticator
 mab
```

5. **Juniper EX/QFX:** configure a per-interface MAC limit with a drop/shutdown action under `switching-options` (the exact hierarchy differs between ELS and non-ELS Junos — consult the platform guide for your release).
6. **Unused ports:** shut them and place them in a black-hole VLAN (see [VLAN hopping](07-vlan-hopping.md)).
7. **Virtual switches:** reject MAC address changes and forged transmits on port groups unless required (for example nested virtualization), and set per-port MAC limits where the platform supports it.

### Phase 3 — Roll out

- **Pilot:** start with violation `restrict` on a floor to collect violations without outages; tune `maximum` for phones and docks.
- **Broad:** switch to `shutdown` once violation rates are understood; deploy 802.1X in monitor/open mode first, then closed mode.
- **Enforce:** configuration compliance checks for port security on all access ports.
- **Compatibility risks:** docking stations and USB NICs that change MACs, VMs on desktops, small unmanaged switches under desks, PXE environments; sticky MACs need cleanup when hardware is replaced.
- **Rollback:** `no switchport port-security` per port, or raise `maximum`; clear sticky entries with `clear port-security sticky interface <if>`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Port security rollout | Network engineering | M |
| 802.1X / NAC deployment | Network + identity teams | L |
| Device inventory for MAB | IT asset management | M |
| vSwitch hardening | Virtualization team | S |
| Syslog/SNMP alerting | NOC / detection engineering | S |

## 7. Verification and testing

- `show port-security` lists each secured port with MaxSecureAddr and the violation action.
- `show port-security interface <if>` shows current and sticky MACs.
- `show mac address-table count` stays well below the platform's CAM capacity under normal load.
- `show authentication sessions` shows 802.1X/MAB status per port.
- Authorized, in-scope: on a pilot port during a test window, connect a test host presenting more MACs than allowed (for example via a small lab switch) and confirm the port enters err-disabled state and logs `%PORT_SECURITY-2-PSECURE_VIOLATION`.

## 8. Detection and monitoring

**Log sources:** switch syslog, SNMP polling (CAM entry counts, CPU), NetFlow/NDR (unknown-unicast flooding), NAC logs.

**Key signals:** `%PORT_SECURITY-2-PSECURE_VIOLATION`, `%PM-4-ERR_DISABLE: psecure-violation`, sudden jumps in MAC table size, rising unknown-unicast flooding, high switch CPU, `%SW_MATM-4-MACFLAP_NOTIF` storms.

```text
# Alert condition (SIEM or NMS)
# 1) Any syslog matching "%PORT_SECURITY-2-PSECURE_VIOLATION" or "ERR_DISABLE: psecure-violation"
#      -> medium; escalate to high if > 3 ports on the same switch within 10 minutes
# 2) SNMP: MAC table entry count on a switch increases by > 50% vs 7-day baseline
#      within 5 minutes -> high
# 3) Switch CPU > 80% for 5 minutes coinciding with (2) -> high
```

**Expected false positives:** users plugging in small switches or docks, hardware swaps on sticky ports, large VM migrations, lab environments.

## 9. Incident response playbook

1. **Triage:** identify the err-disabled or flooding port, connected device location (wall jack mapping) and MAC sample.
2. **Contain:** keep the port shut; if port security was absent, shut the port manually; clear the MAC table on the affected VLAN once the source is removed.
3. **Eradicate:** physically locate and remove the rogue device or remediate the compromised host/VM; review what traffic could have been exposed during flooding.
4. **Recover:** re-enable the port after verification; rotate credentials if cleartext protocols traversed the VLAN.
5. **Lessons learned:** close gaps (unsecured ports, missing 802.1X); disable unused jacks in that area.

## 10. Implementation checklist

- [ ] Access ports without port security identified
- [ ] Port security with appropriate `maximum` on all access ports
- [ ] Violation mode chosen (`restrict` pilot, `shutdown` steady state)
- [ ] Sticky MAC learning enabled and config saved
- [ ] Err-disable recovery interval configured
- [ ] 802.1X deployed; MAB limited to inventoried devices
- [ ] Unused ports shut and in black-hole VLAN
- [ ] vSwitch MAC change/forged transmit protections set
- [ ] Juniper MAC limits configured where applicable
- [ ] Syslog alerts for port security violations
- [ ] SNMP CAM utilization and CPU trending with thresholds
- [ ] IR runbook including jack-to-location mapping

## 11. References

- Cisco Catalyst configuration guides: "Configuring Port Security" and "IEEE 802.1X Port-Based Authentication"
- Juniper documentation: "MAC limiting" for EX/QFX series (ELS and non-ELS)
- IEEE 802.1X (port-based network access control) and IEEE 802.1AE (MACsec)
- CIS Cisco IOS Benchmark
- NIST SP 800-215
