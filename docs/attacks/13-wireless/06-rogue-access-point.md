# Rogue access point

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** High · **Related:** [Evil twin AP](../13-wireless/01-evil-twin-ap.md), [Wi-Fi attacks (deauth / evil twin / KRACK)](../07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md), [MAC flooding / CAM table overflow](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md), [Insider threat](../17-other/03-insider-threat.md), [Tailgating / impersonation](../12-social-engineering/10-tailgating-impersonation.md)
> **Standards:** CWE-284 (Improper Access Control) / MITRE ATT&CK T1200 (Hardware Additions) / CIS Controls v8 Control 1 and 12

## 1. Summary

A rogue access point is an unauthorized AP attached to the corporate network, whether a careless employee's consumer router or an attacker's implant. It bridges the trusted LAN to the air, creating an uncontrolled entry point that bypasses perimeter and wireless security controls. The control that matters most is 802.1X/NAC on every wired access port, so an unknown AP or bridge never lands on a trusted VLAN, backed by wireless IDS that correlates over-the-air BSSIDs with wired MACs.

## 2. How the attack works

An unauthorized AP is plugged into a live network jack, either by an employee wanting better coverage or by an attacker (or an insider) as a covert implant. The AP broadcasts its own SSID, often open or with a weak key, and bridges anyone who connects directly onto the internal LAN. This bypasses firewalls, VPN requirements, and the wireless security policy applied to sanctioned APs, and invites every other wireless attack. Small implants can be hidden behind furniture or in ceiling spaces and may use non-obvious SSIDs or hidden SSIDs.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Person plugs AP into live wall jack"] --> A2["Switch port grants internal VLAN"]
    A2 --> A3["AP broadcasts open or weak SSID"]
    A3 --> A4["Outsider associates from parking lot"]
    A4 --> A5["Direct access to internal LAN"]
    C1["Unused ports shut and in parking VLAN"] -.blocks.-> A1
    C2["802.1X with MAB fallback to restricted VLAN"] -.blocks.-> A2
    C3["Port security and BPDU Guard"] -.blocks.-> A2
    C4["Policy and approved coverage request path"] -.blocks.-> A1
    C5["WIPS containment where legally permitted"] -.blocks.-> A4
    D1["Detect: WIPS rogue-on-wire correlation"] -.monitors.-> A3
    D2["Detect: DOT1X and MAB failures, consumer AP OUIs"] -.monitors.-> A2
    D3["Detect: periodic RF surveys"] -.monitors.-> A3
```

## 4. Threat model

- **Preconditions:** physical access to a live network port (office, conference room, lobby); access ports that grant a trusted VLAN without authentication; no rogue detection.
- **Assets at risk / impact:** internal network access for anyone in radio range, lateral movement, data exfiltration, compliance violations (for example PCI DSS requires detection of unauthorized wireless APs).
- **Affected environments:** offices, branches, retail stores, warehouses, labs, any site with wired access ports.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Wired access | 802.1X via NAC (ISE, ClearPass, FortiNAC) with MAB fallback to restricted VLAN | Prevent | P1 |
| Wired access | Unused ports shut and in parking VLAN; port security; BPDU Guard | Prevent | P1 |
| Wireless | Rogue-on-wire detection correlating BSSIDs with wired MACs | Detect | P1 |
| Wireless | Periodic RF surveys of sensitive areas | Detect | P2 |
| Response | WIPS containment against on-premises rogues only, where legally permitted | Respond | P3 |
| Policy | Prohibit unsanctioned APs; provide an approved coverage request path | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export switch configurations and list access ports without `authentication port-control auto`, and unused ports that are `no shutdown` in production VLANs.
- Pull current WIPS rogue lists and classify (neighbor, interfering, on-wire).
- Search CAM/ARP tables and NAC endpoint databases for MAC OUIs belonging to consumer AP/router vendors.
- Identify coverage gaps that drive employees to bring their own APs.

### Phase 2 — Implement

1. **802.1X with MAB fallback** on every access port through NAC, so an unknown AP or bridge gets only a restricted VLAN.

```text
aaa new-model
aaa authentication dot1x default group radius
dot1x system-auth-control
interface range GigabitEthernet1/0/1 - 48
 switchport mode access
 authentication port-control auto
 mab
 dot1x pae authenticator
 spanning-tree bpduguard enable
```

2. **Unused ports.** Shut down unused switch ports and assign them to a parking VLAN.

```text
interface range GigabitEthernet1/0/40 - 48
 description UNUSED
 switchport access vlan 999
 shutdown
```

3. **Port security** on access ports to limit MAC addresses (a bridging AP presents multiple MACs).

```text
interface range GigabitEthernet1/0/1 - 39
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
```

4. **Rogue-on-wire detection.** Enable the controller's rogue detection that correlates over-the-air BSSIDs with wired MACs (for example Cisco rogue detection with switch-port tracing, Aruba RAPIDS, Mist rogue detection). Run periodic RF surveys of sensitive areas.
5. **Containment.** Use WIPS containment only against devices on your own premises and as local regulations permit; physically remove instead where possible.
6. **Policy.** Publish a policy prohibiting unsanctioned APs and offer an approved way to request wireless coverage.

### Phase 3 — Roll out

- **Pilot:** 802.1X in monitor/low-impact mode on one floor; review which devices would fail (printers, phones, IoT) and build MAB/profiling policies.
- **Broad:** move sites to closed mode in stages.
- **Enforce:** all access ports authenticated; quarterly RF surveys; violations handled under HR policy.
- **Compatibility risks:** devices without supplicants need MAB with profiling; IP phones with PCs behind them need multi-domain authentication; misconfigured RADIUS can lock out entire floors. Rollback: switch affected ports to monitor mode (`authentication open`) temporarily.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| NAC policy design and rollout | Network security / NAC team | L |
| Switch port hardening | Network engineer | M |
| WIPS rogue-on-wire configuration | Wireless engineer | S |
| RF surveys | Wireless engineer / contractor | M |
| Policy and coverage request process | IT governance | S |

## 7. Verification and testing

- On switches, `show authentication sessions` and `show dot1x all` confirm ports are in authenticator mode; confirm no unused port is `no shutdown` in a production VLAN.
- `show port-security` lists the expected maximums and violation counters.
- WIPS configuration shows rogue-on-wire detection enabled for all sites.
- Authorized, in-scope test: plug an unmanaged AP into a test port; it must land in the restricted VLAN, raise a NAC event, and be flagged by WIPS as on-wire.

```bash
# Config audit over saved switch configs: access ports lacking 802.1X
awk '/^interface GigabitEthernet/{ifc=$2; acc=0; dot=0}
     /switchport mode access/{acc=1}
     /authentication port-control auto/{dot=1}
     /^!/{ if (acc && !dot && ifc!="") print FILENAME": "ifc; ifc="" }' configs/switches/*.cfg
```

## 8. Detection and monitoring

- **Log sources:** WIPS/controller, switch syslog, NAC (RADIUS accounting, profiling), CAM/ARP tables.
- **Key signals:** WIPS "rogue on wire" events; switch syslog `%DOT1X-5-FAIL` / `%MAB-5-FAIL`; BPDU Guard err-disable messages; port-security violations; new MACs whose OUI belongs to consumer AP vendors.

```spl
index=network sourcetype=cisco:ios ("%DOT1X-5-FAIL" OR "%MAB-5-FAIL" OR "%SPANTREE-2-BLOCK_BPDUGUARD" OR "%PORT_SECURITY-2-PSECURE_VIOLATION")
| rex "Interface (?<port>\S+)"
| stats count values(_raw) as events by host, port
| where count >= 3
```

- **Expected false positives:** new legitimate devices not yet profiled, users moving desks, neighboring businesses' APs (classified as neighbor, not on-wire).

## 9. Incident response playbook

1. **Triage:** confirm rogue-on-wire correlation; identify switch port, location, and connected clients.
2. **Contain:** shut the switch port; apply containment only if legally permitted and on premises.
3. **Eradicate:** physically retrieve the device; preserve it for forensics if malicious intent is suspected; identify who installed it.
4. **Recover:** restore the port with 802.1X enforced; review logs of clients that connected through the rogue.
5. **Lessons learned:** if a coverage gap drove the behavior, fix it; if malicious, review physical access controls.

## 10. Implementation checklist

- [ ] Switch configs audited for unauthenticated access ports
- [ ] 802.1X with MAB fallback enabled on all access ports
- [ ] Unused ports shut and in parking VLAN
- [ ] Port security and BPDU Guard on access ports
- [ ] Rogue-on-wire detection enabled on WLAN controller
- [ ] Periodic RF surveys of sensitive areas scheduled
- [ ] Containment rules limited to on-premises rogues and legal review completed
- [ ] Policy against unsanctioned APs and coverage request process published
- [ ] SIEM alerts on DOT1X/MAB failures, BPDU Guard and port-security violations
- [ ] Consumer AP OUI watchlist in NAC/CAM monitoring

## 11. References

- NIST SP 800-153, Guidelines for Securing Wireless Local Area Networks
- PCI DSS v4.0 Requirement 11.2 (unauthorized wireless access point detection)
- IEEE 802.1X-2020, Port-Based Network Access Control
- Cisco Identity-Based Networking Services (IBNS) deployment guides
- CIS Controls v8, Controls 1, 12 and 13
