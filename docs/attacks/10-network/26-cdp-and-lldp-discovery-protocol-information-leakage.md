# CDP and LLDP discovery protocol information leakage

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Port scanning / recon](../10-network/06-port-scanning-recon.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [VLAN hopping](../10-network/13-vlan-hopping.md), [802.1X and NAC bypass](../10-network/25-802-1x-and-nac-bypass.md), [SNMP weak community strings](../10-network/16-snmp-weak-community-strings.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md)
> **Standards:** CWE-200 (Exposure of Sensitive Information) / MITRE ATT&CK T1016 (System Network Configuration Discovery), T1590 (Gather Victim Network Information) / IEEE 802.1AB (LLDP)

## 1. Summary

Cisco Discovery Protocol (CDP) and the standards-based Link Layer Discovery Protocol (LLDP, including LLDP-MED for voice) advertise device identity, software version, management address, VLAN and port details to directly connected neighbours. When enabled toward untrusted endpoints — user ports, guest segments, wall jacks — they hand an attacker a free, authenticated-looking map of the infrastructure: platform, IOS/Junos/EOS version (hence known CVEs), voice VLAN, native VLAN and management IPs. The control that matters most is disabling these protocols on all edge/untrusted ports and running them only on controlled infrastructure links, enabling LLDP-MED only where phones require it.

## 2. How the attack works

CDP (Cisco proprietary, multicast to 01:00:0c:cc:cc:cc) and LLDP (IEEE 802.1AB, multicast to 01:80:c2:00:00:0e) periodically send untagged layer-2 frames describing the sending device. A passive listener on the segment simply reads them; no authentication or request is involved. The advertised type-length-value (TLV) fields commonly include:

- **Device and software identity.** Hostname, hardware platform, and full software version string — which maps directly to published vulnerabilities and default behaviours.
- **Addressing and topology.** Management IP address, the port/interface the neighbour is connected to, duplex and native VLAN, and (via CDP or LLDP-MED) the voice VLAN ID.
- **Capabilities.** Whether the neighbour is a switch, router, phone, or AP, and features such as PoE.

With this, an attacker on an edge port learns the voice VLAN to target for [VLAN hopping](../10-network/13-vlan-hopping.md), the management subnet to probe, and the exact software version to match against CVEs — reconnaissance that would otherwise take active scanning (and alerting). LLDP-MED is the mechanism that tells IP phones their voice VLAN, so it is often left on at the edge for convenience, leaking that VLAN to anything plugged in. Beyond leakage, a flood of malformed CDP/LLDP frames can exhaust neighbour tables or has historically triggered parser vulnerabilities in the protocol stacks.

Why it matters: discovery protocols are enabled by default on most Cisco gear (CDP) and widely on by default for LLDP, and administrators leave them on globally to help troubleshooting and phone provisioning. The convenience that helps a technician also pre-briefs an attacker who gains edge access, lowering the effort and noise of the recon phase and feeding the VLAN-hopping, NAC-bypass and device-compromise attacks elsewhere in this section.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker on an edge port"] --> A2["Passively captures CDP and LLDP frames"]
    A2 --> A3["Learns platform, version, mgmt IP, voice and native VLAN"]
    A3 --> A4["Targets CVEs, VLAN hopping, management plane"]
    C1["Disable CDP and LLDP on untrusted and edge ports"] -.blocks.-> A2
    C2["LLDP-MED transmit only where phones require it"] -.blocks.-> A3
    C3["Run discovery only on infra links behind 802.1X"] -.blocks.-> A2
    C4["Harden management plane and patch known CVEs"] -.blocks.-> A4
    D1["Detect: unexpected neighbors, protocol on edge ports, frame floods"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** CDP and/or LLDP enabled on a port reachable by an untrusted device; attacker can passively receive multicast frames on that segment (physical or logical edge access).
- **Assets at risk / impact:** Confidentiality of infrastructure topology, software versions, management addresses and VLAN layout; this is reconnaissance that accelerates targeted exploitation, VLAN hopping and management-plane attacks. Secondary availability risk from malformed-frame floods or historic parser bugs.
- **Affected environments:** Any Cisco access layer (CDP on by default), most multi-vendor estates running LLDP for interoperability, voice deployments using LLDP-MED/CDP for phones, and virtual switches that forward or originate LLDP.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | Disable CDP on all untrusted/edge ports | Prevent | P1 |
| Switch | Disable LLDP transmit/receive on untrusted/edge ports | Prevent | P1 |
| Switch | LLDP-MED transmit only on ports serving phones, with minimal TLVs | Prevent | P2 |
| Switch | Keep CDP/LLDP only on infrastructure links behind 802.1X | Prevent | P2 |
| Switch | Suppress optional TLVs (management-address, system-description) where not needed | Prevent | P3 |
| Mgmt plane | Separate/firewalled management network; patch advertised versions | Prevent | P2 |
| Design | Edge ports in access mode, non-default native/voice VLANs | Prevent | P2 |
| Monitoring | Alert on discovery frames or new neighbours on edge ports | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Collect `show cdp neighbors detail` and `show lldp neighbors detail` from switches to see exactly what is being advertised and where.
- Map which ports are edge/untrusted versus infrastructure/phone, and which actually require LLDP-MED for voice provisioning.
- Note default-on state per platform (CDP global on for Cisco; LLDP varies) and whether virtual switches (vSphere, NSX) run LLDP toward guests.
- Identify management IPs and software versions currently leaking, and cross-check versions against outstanding patches.

### Phase 2 — Implement

1. **Cisco IOS / IOS-XE.** Disable both protocols on edge ports; keep them on infrastructure links only. Globally disabling is an option, but per-port is safer where phones need LLDP-MED:

```text
no cdp run
interface range GigabitEthernet1/0/1 - 46
 no cdp enable
 no lldp transmit
 no lldp receive
interface GigabitEthernet1/0/48
 description infra-uplink
 cdp enable
 lldp transmit
 lldp receive
```

2. Where IP phones need discovery, enable only LLDP-MED transmit on those ports and limit TLVs:

```text
interface GigabitEthernet1/0/10
 description voice-port
 lldp transmit
 lldp receive
 lldp med-tlv-select network-policy
 no lldp tlv-select management-address
 no lldp tlv-select system-description
```

3. **Juniper Junos (ELS).** LLDP is the native protocol; disable it on edge interfaces and keep it on uplinks. Disable LLDP-MED unless phones need it:

```text
set protocols lldp interface all disable
set protocols lldp interface ge-0/0/48.0
delete protocols lldp interface ge-0/0/48.0 disable
set protocols lldp-med interface ge-0/0/10.0
```

4. **Arista EOS.** Disable LLDP transmit/receive on edge ports, keep on infrastructure:

```text
no lldp run
interface Ethernet1-46
   no lldp transmit
   no lldp receive
interface Ethernet48
   lldp transmit
   lldp receive
```

5. **Virtual switches.** On VMware vSphere Distributed Switch, set Discovery Protocol operation to "Listen" or "Disabled" (not "Both/Advertise") on port groups that face untrusted guests, so the vDS does not advertise topology to a compromised VM.
6. Reduce blast radius of what remains: use non-default native and voice VLANs (see [VLAN hopping](../10-network/13-vlan-hopping.md)), put management on a separate, firewalled network so a leaked management IP is not directly reachable, and keep advertised software versions patched.

### Phase 3 — Roll out

- **Pilot:** Disable CDP/LLDP on one access stack's edge ports; verify IP phones still get their voice VLAN (via LLDP-MED where retained) and that monitoring tools relying on discovery (NMS topology maps) still see infrastructure links.
- **Broad:** Apply the edge template fleet-wide via automation; keep discovery on uplinks and phone ports only.
- **Enforce:** Compliance checks fail any untrusted/edge port with CDP or LLDP enabled, or any port advertising management-address TLVs it should not.
- **Compatibility risks:** NMS and topology/asset tools, wireless APs, and some provisioning workflows use CDP/LLDP; disabling globally can blind them. PoE negotiation for some phones uses LLDP-MED power TLVs. **Rollback:** re-enable per port from the config snapshot; prefer per-port disable over `no cdp run`/`no lldp run` so infrastructure discovery is preserved.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Discovery-advertisement audit | Network engineering | S |
| Edge-port disable templates | Network engineering | M |
| LLDP-MED scoping for voice | Network / voice team | S |
| vSwitch discovery settings | Virtualisation team | S |
| Compliance checks and detections | Network automation / SOC | S |

## 7. Verification and testing

- `show cdp neighbors detail` and `show lldp neighbors detail` show neighbours only on infrastructure/phone ports, not on user edge ports.
- `show cdp interface` / `show lldp interface` confirm the protocol is disabled on edge ports; on retained ports confirm only the intended TLVs are sent.
- Juniper `show lldp` and `show lldp neighbors`; Arista `show lldp` and `show lldp neighbors` confirm scoping.
- Compliance assertion fails any access port with CDP or LLDP transmit enabled.
- In an authorized, in-scope test, a capture on an edge port over a full advertisement interval (CDP default 60 s, LLDP default 30 s) should show no CDP/LLDP frames; on a phone port only LLDP-MED network-policy TLVs (no management-address/system-description) should appear.

## 8. Detection and monitoring

- **Log sources:** Switch syslog, NMS/discovery telemetry, span/monitor-port captures or NDR on access segments, configuration-change accounting.
- **Key signals:** CDP/LLDP neighbour appearing on a port designated edge/untrusted; a new unexpected neighbour device-ID; `%CDP-4-DUPLEX_MISMATCH` or `%CDP-4-NATIVE_VLAN_MISMATCH` on edge ports (indicates discovery active where it should not be); bursts of malformed CDP/LLDP frames (table-exhaustion or parser-fuzzing attempts).
- **Example detection (SPL on switch syslog / neighbour inventory; lookup is a placeholder):**

```text
index=network (sourcetype=cisco:ios OR sourcetype=lldp_inventory) ("CDP-4" OR neighbor_added)
| rex "on (?<interface>\S+)"
| lookup edge_ports.csv host interface OUTPUT port_role
| where port_role="edge"
| table _time host interface neighbor_device_id port_role
```

- **Expected false positives:** Newly cabled infrastructure links or APs not yet reclassified from edge to trunk; test benches; phones on ports where LLDP-MED is intentionally retained. Maintain an authoritative edge-vs-infra port map.

## 9. Incident response playbook

1. **Triage:** Confirm where discovery frames were observed and what was advertised (version, management IP, VLANs); determine whether an unauthorized device captured them.
2. **Contain:** Disable CDP/LLDP on the exposed port(s); if a rogue device is present, quarantine via NAC and shut the port.
3. **Eradicate:** Remove the rogue device; apply the hardened edge template; if a leaked management IP is Internet- or user-reachable, firewall it and treat the advertised software version as a priority patch target.
4. **Recover:** Rotate credentials for any management interface whose address leaked if other exposure is suspected; confirm phones and NMS still function under the new scoping.
5. **Lessons learned:** Reclassify ports correctly, add edge-port discovery checks to compliance, and reduce advertised TLVs to the minimum.

## 10. Implementation checklist

- [ ] Current CDP/LLDP advertisements inventoried per port
- [ ] CDP disabled on all untrusted/edge ports
- [ ] LLDP transmit/receive disabled on all untrusted/edge ports
- [ ] LLDP-MED retained only on phone ports, with minimal TLVs
- [ ] Discovery kept only on infrastructure links behind 802.1X
- [ ] Management-address and system-description TLVs suppressed where not needed
- [ ] Virtual-switch discovery set to Listen/Disabled toward guests
- [ ] Management network separated/firewalled; advertised versions patched
- [ ] Non-default native and voice VLANs in use
- [ ] Compliance check fails discovery on edge ports
- [ ] Alerts on discovery frames / new neighbours on edge ports

## 11. References

- IEEE 802.1AB (LLDP); ANSI/TIA-1057 (LLDP-MED)
- Cisco Catalyst configuration guides: Configuring CDP; Configuring LLDP, LLDP-MED
- Cisco Guide to Harden Cisco IOS Devices (disabling unneeded services)
- Juniper Junos LLDP and LLDP-MED configuration documentation
- Arista EOS LLDP configuration guide
- VMware vSphere Networking Guide (Discovery Protocol operation)
- CIS Cisco IOS Benchmark; NSA Network Infrastructure Security Guide
