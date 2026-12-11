# 802.1X and NAC bypass

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [ARP spoofing](../10-network/02-arp-spoofing.md), [VLAN hopping](../10-network/13-vlan-hopping.md), [Spanning Tree Protocol manipulation](../10-network/24-spanning-tree-protocol-manipulation.md), [Rogue and unmanaged devices on the network](../10-network/45-rogue-and-unmanaged-devices-on-the-network.md), [MAC flooding / CAM table overflow](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** CWE-290 (Authentication Bypass by Spoofing) / CWE-306 (Missing Authentication for Critical Function) / MITRE ATT&CK T1200 (Hardware Additions) / IEEE 802.1X

## 1. Summary

802.1X port-based access control and Network Access Control (NAC) are supposed to ensure only authenticated, compliant devices reach the production network. Common deployments are bypassed because they fall back to weak identifiers (MAC Authentication Bypass), leave an authenticated port open to anything plugged in behind it, or because MAB and open/monitor modes are trusted as if they were strong authentication. The control that matters most is 802.1X with mutual-authentication EAP (EAP-TLS) everywhere it is feasible, MAB restricted to a tightly governed, profiled device list, and downstream protections (port security, DHCP snooping, DAI) so a port cannot be shared or spoofed after it authorizes.

## 2. How the attack works

802.1X runs EAP over LAN (EAPOL) between a supplicant (the endpoint), an authenticator (the switch or wireless controller) and an authentication server (RADIUS). Until the port authenticates, only EAPOL is allowed; after success the port opens for the authenticated device. NAC layers posture and profiling on top. Bypasses exploit the gaps between "a port authenticated once" and "only a trusted device is using this port right now":

- **MAC Authentication Bypass (MAB) spoofing.** Printers, phones, cameras and OT devices that cannot run a supplicant are allowed on by MAC address. Because MACs are easily cloned, an attacker that learns an allowed MAC (from a label, CDP/LLDP, or sniffing) can present it and inherit that device's authorization and VLAN.
- **Hub/bridge behind an authenticated device.** Many deployments authenticate only the first device, or a phone authenticates and a PC behind it is allowed by data/voice VLAN rules. A device inserted inline (a small bridge or drop box) can ride the authenticated session.
- **Fail-open and monitor mode.** "Open" / "monitor" / "low-impact" modes, or RADIUS-unreachable fallback, let traffic through so deployments do not break — effectively disabling enforcement. Misconfigured critical-auth VLANs can place unauthenticated devices into a production VLAN.
- **Posture / agent bypass.** NAC that trusts a client-reported posture or a dissolvable agent can be fed fabricated compliance data; captive/pre-auth networks sometimes allow enough connectivity to reach internal resources.

Why it matters: organizations treat 802.1X/NAC as the boundary that keeps unmanaged and rogue devices off the trusted LAN. When enforcement is weak or shared-port use is possible, that boundary is porous, and a single accessible wall jack, meeting-room port, or MAB-trusted device becomes a path onto the production network — the usual precursor to the on-path and lateral-movement attacks elsewhere in this category.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker reaches a wall port or MAB device"] --> A2["Clones an allowed MAC or bridges behind a phone"]
    A2 --> A3["Port authorizes the attacker traffic"]
    A3 --> A4["Attacker lands in a production VLAN"]
    A4 --> A5["Lateral movement and interception"]
    C1["802.1X with EAP-TLS mutual auth"] -.blocks.-> A2
    C2["Multi-auth or multi-domain host mode, one MAC per data domain"] -.blocks.-> A3
    C3["MAB limited to profiled devices with dynamic ACLs and segmented VLANs"] -.blocks.-> A4
    C4["Closed mode, no fail-open, safe critical-auth policy"] -.blocks.-> A3
    C5["DHCP snooping, DAI, IP source guard downstream"] -.blocks.-> A5
    D1["Detect: RADIUS auth logs, MAB on non-MAB ports, MAC flaps, EAP failures"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Physical or logical access to an edge port (wall jack, conference room, kiosk, exposed IoT/OT device); enforcement weakened by MAB, open/monitor mode, single-auth host mode, or RADIUS fail-open; the attacker can discover or clone an allowed identity.
- **Assets at risk / impact:** Unauthorized access to production VLANs and the services reachable from them; an on-path position for interception; the integrity of the entire NAC trust model; compliance obligations that assume only managed devices connect.
- **Affected environments:** Wired campus access with 802.1X/MAB (Cisco ISE, Aruba ClearPass, FreeRADIUS, Microsoft NPS); wireless with 802.1X; mixed estates with many MAB-authorized printers, phones, cameras and OT devices; remote sites with intermittent RADIUS reachability.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Access | 802.1X with EAP-TLS (certificate) for managed endpoints | Prevent | P1 |
| Access | Closed mode (no open/monitor), no production fallback on RADIUS-down | Prevent | P1 |
| Access | Multi-auth / multi-domain host mode with per-MAC authorization | Prevent | P1 |
| Access | MAB limited to profiled devices, in segmented VLANs with dynamic ACLs | Prevent | P2 |
| Access | Port security to cap MACs and detect flaps | Prevent | P2 |
| Switch | DHCP snooping, DAI, IP Source Guard on authorized ports | Prevent | P2 |
| NAC | Server-validated posture, not client-reported | Prevent | P2 |
| Design | Dedicated restricted VLAN for MAB/guest with tight egress ACLs | Prevent | P2 |
| Monitoring | RADIUS auth logs, profiling anomalies, MAC-flap alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export switch and RADIUS (ISE/ClearPass/NPS/FreeRADIUS) policy; list ports by auth method (802.1X, MAB, open/monitor) and host mode (single, multi-domain, multi-auth, multi-host).
- Identify every MAB-authorized device and whether it is profiled (DHCP/CDP/LLDP fingerprint) or allow-listed by raw MAC only.
- Find fail-open behaviours: open/monitor/low-impact ports, `authentication open`, and critical-auth VLAN that resolves to a production VLAN.
- Confirm RADIUS high availability and what happens on RADIUS-unreachable.

### Phase 2 — Implement

1. **Cisco IOS-XE (IBNS 2.0 / policy maps).** Prefer 802.1X then MAB, closed mode, multi-auth so each MAC authenticates:

```text
dot1x system-auth-control
interface GigabitEthernet1/0/3
 switchport mode access
 access-session host-mode multi-auth
 access-session closed
 access-session port-control auto
 dot1x pae authenticator
 mab
 service-policy type control subscriber DOT1X-THEN-MAB
 spanning-tree portfast
 spanning-tree bpduguard enable
```

2. Keep MAB devices in a restricted VLAN with a downloadable/dynamic ACL from RADIUS, and never let MAB reach management or server VLANs. Add port security and IP Source Guard on authorized ports:

```text
interface GigabitEthernet1/0/3
 switchport port-security maximum 3
 switchport port-security violation restrict
 ip verify source
 ip dhcp snooping limit rate 15
```

3. **Juniper Junos (ELS).** 802.1X with MAB fallback and a guest/rejected VLAN so failures do not land in production:

```text
set protocols dot1x authenticator interface ge-0/0/3.0 supplicant multiple
set protocols dot1x authenticator interface ge-0/0/3.0 mac-radius
set protocols dot1x authenticator interface ge-0/0/3.0 guest-vlan RESTRICTED
set protocols dot1x authenticator interface ge-0/0/3.0 server-reject-vlan RESTRICTED
set protocols dot1x authenticator interface ge-0/0/3.0 server-fail deny
```

4. **Arista EOS.** 802.1X with MAB (`mac-based-auth`), multi-host authentication and no unauthenticated fallback:

```text
dot1x system-auth-control
interface Ethernet3
   dot1x pae authenticator
   dot1x port-control auto
   dot1x host-mode multi-host authenticated
   dot1x mac-based-auth radius
   dot1x reauthorization
```

5. **Supplicant.** Deploy EAP-TLS with machine certificates via GPO/MDM; disable weak EAP (EAP-MD5), require server-certificate validation (pin the RADIUS server CA and server name) so a rogue RADIUS cannot be trusted; require the supplicant to re-authenticate.
6. **NAC posture.** Validate posture server-side (patch level, EDR present, certificate identity) rather than trusting client claims; profile MAB devices continuously and quarantine on profile change.
7. Pair with downstream link-layer controls — DHCP snooping, [Dynamic ARP Inspection](../10-network/02-arp-spoofing.md), and [VLAN hopping](../10-network/13-vlan-hopping.md) hardening — so an authorized port cannot be abused after it opens.

### Phase 3 — Roll out

- **Pilot:** Run 802.1X in monitor mode briefly only to build the device inventory and catch supplicant gaps, then move the pilot stack to closed mode.
- **Broad:** Convert per building; create the MAB allow-list from profiling data; set the server-reject and guest VLANs to a restricted segment.
- **Enforce:** Remove open/monitor modes; set RADIUS-unreachable behaviour to a safe restricted VLAN (or deny), never a production VLAN; compliance jobs flag any port still in open mode or any MAB port reaching sensitive VLANs.
- **Compatibility risks:** Devices without supplicants (printers, OT) break if not profiled for MAB; EAP-TLS needs a certificate lifecycle; closed mode can lock out PXE/imaging unless an auth exception is designed. **Rollback:** revert the port to the previous auth template from the config snapshot; keep a documented emergency MAB entry process with expiry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Port auth-method and host-mode audit | Network engineering | M |
| 802.1X / MAB policy templates | Network engineering with identity team | L |
| EAP-TLS certificate rollout | Endpoint / PKI team | L |
| MAB profiling and restricted VLAN design | Network security | M |
| RADIUS HA and fail-safe policy | Identity / infrastructure | M |
| Detection and profiling alerts | SOC / detection engineering | M |

## 7. Verification and testing

- `show access-session interface <port> details` (IOS-XE) shows method, host mode and authorized MACs; confirm closed mode and multi-auth.
- `show dot1x all` / Juniper `show dot1x interface` / Arista `show dot1x` confirm authenticator state and no unexpected open ports.
- RADIUS (ISE/ClearPass) live logs show EAP-TLS for managed endpoints and MAB only for profiled devices; reject events land in the restricted VLAN.
- Compliance assertion fails any port in `authentication open`, any MAB-authorized device not in the profiled list, or any RADIUS-fail policy pointing at a production VLAN.
- In an authorized, in-scope test: a device with a cloned MAB MAC should land only in the restricted VLAN with its dynamic ACL; a second device behind an authenticated port should be challenged or blocked (multi-auth); with RADIUS unreachable, ports must not fall into production.

## 8. Detection and monitoring

- **Log sources:** RADIUS/NAC authentication logs (ISE, ClearPass, NPS, FreeRADIUS), switch 802.1X/AAA syslog, DHCP snooping and port-security events, profiling/anomaly data.
- **Key signals:** MAB used on a port designated 802.1X-only; the same MAC authorizing on multiple ports in a short window (clone/flap); EAP-TLS validation failures spiking; a MAB device whose profile suddenly changes (printer MAC now behaving like a workstation); authentications succeeding via the critical-auth/fail path.
- **Example detection (KQL, RADIUS/NAC logs normalized; table name is a placeholder):**

```kusto
// 'NacAuthEvents' is a placeholder table name
NacAuthEvents
| where TimeGenerated > ago(1h)
| where AuthMethod == "MAB"
| summarize ports = dcount(SwitchPort), switches = dcount(NasIp), first = min(TimeGenerated), last = max(TimeGenerated)
          by CallingStationId
| where ports > 1 or switches > 1
| order by ports desc
```

- **Expected false positives:** Roaming devices (laptops moving between docks), legitimately relocated printers, and devices with randomized MACs. Baseline per device class and correlate with asset inventory.

## 9. Incident response playbook

1. **Triage:** Identify the switch port, MAC and authorization result; determine which VLAN and resources the session could reach and whether it used MAB, a cloned identity, or a fail-open path.
2. **Contain:** Issue a RADIUS Change of Authorization (CoA) to bounce or quarantine the session; shut the port or move it to the restricted VLAN; disable the abused MAB entry.
3. **Eradicate:** Physically locate and remove the rogue or inline device; investigate how the identity was obtained (label, sniffing, CDP/LLDP leakage); fix the weak port policy (close open mode, correct fail path).
4. **Recover:** Restore legitimate connectivity under the hardened template; rotate credentials of any service reachable from the exposed VLAN; re-profile the affected MAB device.
5. **Lessons learned:** Reduce MAB scope, move eligible devices to EAP-TLS, remove open/monitor modes, and add the gap to compliance and detection.

## 10. Implementation checklist

- [ ] All edge ports inventoried by auth method and host mode
- [ ] 802.1X with EAP-TLS deployed for managed endpoints, weak EAP disabled
- [ ] Supplicants validate the RADIUS server certificate (CA and name)
- [ ] Closed mode enforced; open/monitor modes removed
- [ ] RADIUS-unreachable falls to a restricted VLAN or deny, never production
- [ ] Multi-auth / multi-domain host mode so each MAC authenticates
- [ ] MAB limited to profiled devices, restricted VLAN, dynamic ACLs
- [ ] Port security, DHCP snooping, DAI and IP Source Guard on authorized ports
- [ ] NAC posture validated server-side
- [ ] RADIUS/NAC logs forwarded with MAB-on-dot1x-port and MAC-flap alerts
- [ ] CoA-based quarantine runbook tested

## 11. References

- IEEE 802.1X-2020 Port-Based Network Access Control
- Cisco Identity-Based Networking Services (IBNS 2.0) configuration guide; Cisco ISE Secure Wired Access / TrustSec design guides
- Aruba ClearPass deployment guides (wired 802.1X and MAB)
- Juniper Junos 802.1X (dot1x) authentication documentation
- Arista EOS 802.1X configuration guide
- NIST SP 800-215; NSA Network Infrastructure Security Guide
- RFC 3748 (EAP), RFC 5216 (EAP-TLS), RFC 2865/5176 (RADIUS and CoA)
