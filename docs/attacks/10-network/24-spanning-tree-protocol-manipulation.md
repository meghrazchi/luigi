# Spanning Tree Protocol manipulation

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [VLAN hopping](../10-network/13-vlan-hopping.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [MAC flooding / CAM table overflow](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md), [802.1X and NAC bypass](../10-network/25-802-1x-and-nac-bypass.md), [Rogue and unmanaged devices on the network](../10-network/45-rogue-and-unmanaged-devices-on-the-network.md)
> **Standards:** MITRE ATT&CK T1557 (Adversary-in-the-Middle) / IEEE 802.1D / 802.1w (RSTP) / 802.1s (MSTP) — no well-established CWE/CAPEC mapping specific to this technique

## 1. Summary

Spanning Tree Protocol (STP) prevents layer-2 loops by electing a single root bridge and blocking redundant links, but it trusts any device that sends Bridge Protocol Data Units (BPDUs). A host that injects superior BPDUs can win the root election, forcing a large share of switched traffic to flow through or past its port, which enables interception, or it can flap the topology to cause a denial of service. The control that matters most is BPDU Guard on every access (edge) port combined with Root Guard on ports facing non-root neighbours, so that an unexpected BPDU disables the port or is ignored rather than acted on.

## 2. How the attack works

STP (classic 802.1D, Rapid STP 802.1w, and Multiple STP 802.1s) builds a loop-free tree by electing the switch with the lowest bridge ID (priority plus MAC address) as the root, then blocking any port that is not on the shortest path to that root. Bridges exchange this state continuously in BPDUs, and the protocol has no authentication: a device only has to advertise a sufficiently low bridge ID to be believed.

- **Root takeover.** An attacking device on an access port advertises a bridge priority lower than the current root (often 0). Switches re-elect it as root and recompute forwarding, so traffic that previously took a direct path is now pulled toward the attacker's switch region. Where the attacker sits between two switches (dual-homed, or a small rogue switch bridging two ports), this yields an on-path position for interception.
- **Topology churn / denial of service.** Repeatedly sending BPDUs that trigger topology change notifications (TCNs) forces MAC-table flushing and reconvergence across the domain. In classic STP each reconvergence can take up to 50 seconds, so sustained churn is an effective DoS even without interception.
- **PVST+ / per-VLAN abuse.** On per-VLAN STP, a device can target a specific VLAN's instance, or exploit native-VLAN and PVID inconsistencies to influence one VLAN while leaving others normal, making the manipulation harder to spot.

Why it matters: STP is on by default on nearly every managed switch and runs on every access port unless explicitly protected. Because the root election is purely a numeric contest with no trust check, a cheap managed switch or a laptop running a bridging stack can reshape the layer-2 topology of a whole broadcast domain. It is most often used to establish a man-in-the-middle position or to disrupt availability after an attacker gains physical or logical access to an edge port.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker connects to an access port"] --> A2["Sends superior BPDU with low bridge priority"]
    A2 --> A3["Switches re-elect attacker as root"]
    A3 --> A4["Traffic reroutes toward attacker region"]
    A4 --> A5["Interception or topology churn DoS"]
    C1["802.1X and port security on edge ports"] -.blocks.-> A1
    C2["BPDU Guard err-disables port on any BPDU"] -.blocks.-> A2
    C3["Root Guard keeps designated root on uplinks"] -.blocks.-> A3
    C4["Loop Guard and UDLD on trunks"] -.blocks.-> A4
    C5["TLS and SMB signing end to end"] -.blocks.-> A5
    D1["Detect: SPANTREE-2-BLOCK_BPDUGUARD, ROOTGUARD_BLOCK, root-change traps"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Attacker controls a device on an access port (physical drop, rogue switch, or compromised host able to emit BPDUs); access ports accept and process BPDUs (no BPDU Guard); uplinks do not pin the legitimate root (no Root Guard).
- **Assets at risk / impact:** Confidentiality and integrity of LAN traffic if the attacker becomes on-path; availability of the entire broadcast domain through reconvergence storms and MAC-table flushing; stability of voice, OT and storage segments that are intolerant of layer-2 churn.
- **Affected environments:** Any 802.1D/w/s switched network — campus access layer, data-center top-of-rack, OT and lab networks; hypervisor virtual switches generally do not participate in STP but uplinks to physical switches do.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Switch | BPDU Guard on all edge/access ports (PortFast) | Prevent | P1 |
| Switch | Root Guard on ports toward downstream/non-root neighbours | Prevent | P1 |
| Switch | Explicit low priority (`root primary`) on the designated root | Prevent | P1 |
| Switch | BPDU Filter only where justified (service-provider edge), never on normal access ports | Prevent | P3 |
| Switch | Loop Guard and UDLD on fiber trunks | Prevent | P2 |
| Access | 802.1X and port security to keep rogue devices off edge ports | Prevent | P2 |
| Design | Small STP domains, MSTP regions, or routed access to shrink blast radius | Prevent | P2 |
| Transport | End-to-end encryption so interception yields little | Prevent | P1 |
| Monitoring | Syslog on BPDU Guard, Root Guard, and root-change traps | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Collect `show spanning-tree summary` and `show spanning-tree root` from every switch; record the current root bridge and priority per VLAN/instance, and confirm it is where you expect.
- `show spanning-tree inconsistentports` and per-port guard state; flag access ports without BPDU Guard and uplink/downlink ports without Root Guard.
- Identify edge ports (end hosts, phones, APs, printers) versus switch-to-switch links so guards are applied correctly.
- Review STP mode (PVST+, Rapid-PVST+, MST) consistency across the domain; mixed modes complicate hardening.

### Phase 2 — Implement

1. **Cisco IOS / IOS-XE.** Enable BPDU Guard globally for all PortFast edge ports, pin the root, and apply Root Guard on downstream-facing links:

```text
spanning-tree mode rapid-pvst
spanning-tree portfast edge default
spanning-tree portfast edge bpduguard default
spanning-tree vlan 10,20,30 root primary
interface GigabitEthernet1/0/1
 description edge-host
 spanning-tree portfast edge
 spanning-tree bpduguard enable
interface GigabitEthernet1/0/48
 description to-access-switch
 spanning-tree guard root
```

2. On fiber trunks, add Loop Guard and UDLD to prevent unidirectional-link loops:

```text
spanning-tree loopguard default
udld enable
interface TenGigabitEthernet1/0/1
 udld port aggressive
```

3. **Juniper Junos (ELS).** Block BPDUs on edge ports and enforce root protection on downstream interfaces:

```text
set protocols rstp bpdu-block-on-edge
set protocols rstp interface ge-0/0/1.0 edge
set protocols rstp interface ge-0/0/48.0 no-root-port
set protocols rstp bridge-priority 4k
set protocols layer2-control bpdu-block disable-timeout 300
```

4. **Arista EOS.** Equivalent BPDU Guard and Root Guard plus a fixed root priority:

```text
spanning-tree mode rapid-pvst
spanning-tree edge-port bpduguard default
spanning-tree vlan 10,20,30 priority 4096
interface Ethernet1
   spanning-tree portfast
   spanning-tree bpduguard enable
interface Ethernet48
   spanning-tree guard root
```

5. Set an automatic re-enable timer so a transient BPDU does not require a manual bounce (Cisco): `errdisable recovery cause bpduguard` and `errdisable recovery interval 300`.
6. Where a host legitimately bridges (nested virtualization labs), prefer a dedicated, access-controlled port and Root Guard rather than disabling BPDU Guard broadly.
7. Enforce the hardened template through configuration compliance (Batfish, Ansible, Nornir) so new switches inherit guards and any drift is flagged.

### Phase 3 — Roll out

- **Pilot:** Apply BPDU Guard and PortFast to one access stack; confirm phones, APs and PXE-booting hosts still link up (PortFast is what lets them come up before BPDU Guard would otherwise delay them).
- **Broad:** Add Root Guard to all downstream-facing ports after confirming the intended root; set the root and secondary-root priorities explicitly on the two core switches.
- **Enforce:** Compliance checks fail any edge port lacking BPDU Guard, any switch where the root is not the sanctioned device, or any port in root-inconsistent state.
- **Compatibility risks:** BPDU Guard err-disables a port the moment any BPDU arrives, so a mistakenly placed uplink or a daisy-chained switch on an edge port will go down; Root Guard on the wrong port can isolate a legitimate root after a failover. **Rollback:** `no spanning-tree bpduguard enable` / `no spanning-tree guard root` on the affected interface restores forwarding; keep a per-switch config snapshot.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| STP topology and root audit | Network engineering | S |
| BPDU Guard / PortFast rollout | Network engineering | M |
| Root Guard and explicit root priorities | Network engineering | M |
| Loop Guard / UDLD on trunks | Network engineering | S |
| Compliance automation and drift alerts | Network automation | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- `show spanning-tree summary` shows BPDU Guard and PortFast default enabled; `show spanning-tree root` shows the sanctioned root for every VLAN/instance.
- `show spanning-tree interface <port> detail` shows guard type (`bpduguard` or `root`) on the expected ports; `show spanning-tree inconsistentports` is empty in steady state.
- Juniper: `show spanning-tree bridge` confirms the root; `show spanning-tree interface` shows edge/bpdu-block state. Arista: `show spanning-tree` and `show spanning-tree root detail`.
- Config-compliance assertion (pseudo-check) fails any access port without BPDU Guard or any root bridge ID not matching the sanctioned core.
- In an authorized, in-scope lab test, a test device emitting a superior BPDU on an access port should cause that port to err-disable (BPDU Guard) and the root should not change; on a Root-Guard port the port should enter root-inconsistent (blocking) and recover when the BPDUs stop.

## 8. Detection and monitoring

- **Log sources:** Switch syslog, SNMP STP traps (`newRoot`, `topologyChange`), AAA configuration-change accounting, NDR on access segments.
- **Key signals:** `%SPANTREE-2-BLOCK_BPDUGUARD` (port err-disabled by BPDU Guard), `%SPANTREE-2-ROOTGUARD_BLOCK` / `%SPANTREE-2-ROOTGUARD_UNBLOCK`, `%SPANTREE-2-LOOPGUARD_BLOCK`, unexpected `%SPANTREE-5-ROOTCHANGE` / `newRoot` trap, and bursts of topology-change notifications.
- **Example detection (SPL on switch syslog):**

```text
index=network sourcetype=cisco:ios ("%SPANTREE-2-BLOCK_BPDUGUARD" OR "%SPANTREE-2-ROOTGUARD_BLOCK" OR "%SPANTREE-5-ROOTCHANGE")
| rex "port (?<interface>\S+)"
| stats count earliest(_time) as first latest(_time) as last values(interface) as ports by host
| where count > 0
```

- **Expected false positives:** Unmanaged mini-switches or conference-room gear that emits BPDUs; test labs; planned root changes during maintenance. Correlate with change tickets and a known-port inventory.

## 9. Incident response playbook

1. **Triage:** Identify the port and MAC that triggered BPDU Guard or Root Guard, and whether the root actually changed (`show spanning-tree root`, root-change traps). Determine the VLANs/instances affected.
2. **Contain:** Keep the err-disabled port down (or shut it) and quarantine the device via NAC; if Root Guard blocked the port, leave it blocked until the source is removed.
3. **Eradicate:** Physically locate and remove the rogue device or reimage the compromised host; verify the legitimate root is restored and priorities are intact.
4. **Recover:** Re-enable the port after applying the hardened template; confirm reconvergence completed and MAC tables are stable; rotate any credentials that may have crossed the segment in cleartext during an on-path window.
5. **Lessons learned:** Close coverage gaps (edge ports without BPDU Guard, uplinks without Root Guard), review how the device reached an edge port (physical security, 802.1X), and add the port to compliance monitoring.

## 10. Implementation checklist

- [ ] STP topology and sanctioned root documented per VLAN/instance
- [ ] Root and secondary-root priorities set explicitly on core switches
- [ ] PortFast edge configured on all host ports
- [ ] BPDU Guard enabled on all edge ports (global default plus per-port)
- [ ] Root Guard on all downstream/non-root-facing ports
- [ ] Loop Guard and UDLD on fiber trunks
- [ ] Errdisable auto-recovery timer configured for BPDU Guard
- [ ] BPDU Filter used only at justified boundaries, never on normal access ports
- [ ] 802.1X / port security limit rogue devices on edge ports
- [ ] Compliance automation flags missing guards and unexpected root
- [ ] Alerts on BPDU Guard, Root Guard, and root-change events

## 11. References

- Cisco Catalyst configuration guides: Optional Spanning Tree Features (PortFast, BPDU Guard, Root Guard, Loop Guard, UDLD)
- Cisco "Spanning Tree Protocol Security" / Layer 2 security best practices
- Juniper Junos Spanning-Tree Protocols User Guide (RSTP/MSTP, BPDU protection, root protection)
- Arista EOS User Manual: Spanning Tree Protocol (BPDU Guard, Root Guard)
- CIS Cisco IOS Benchmark (Layer 2 hardening)
- NSA Network Infrastructure Security Guide
- IEEE 802.1D, 802.1w, 802.1s
