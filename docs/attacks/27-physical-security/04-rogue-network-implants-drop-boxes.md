# Rogue network implants (drop boxes)

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [BadUSB malicious peripheral](../04-firmware-hardware/10-badusb-malicious-peripheral.md), [Rogue access point](../13-wireless/06-rogue-access-point.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md), [Tailgating and impersonation](../12-social-engineering/10-tailgating-impersonation.md), [Badge cloning](01-badge-cloning.md)
> **Standards:** MITRE ATT&CK T1200 Hardware Additions / CWE-1263 / NIST SP 800-53 CM-8, SC-7 / ISO/IEC 27001:2022 A.7.4, A.8.20

## 1. Summary

A drop box is a small covert device, such as a single-board computer, a disguised power adapter or an inline tap, that an intruder or insider connects to an internal network port or places between a device and its port, giving the attacker a persistent foothold from outside, often over a cellular modem or outbound tunnel. It matters because it bypasses the perimeter entirely and can sit unnoticed for months behind a desk or printer. The control that matters most is port-level network access control: 802.1X authentication on every wired port (with tightly controlled MAC Authentication Bypass), unused ports disabled, and alerts on any new or unknown device.

## 2. How the attack works

Many internal networks still grant connectivity to anything plugged into a live wall port. An attacker who gains brief physical access, through tailgating, a cloned badge, posing as a contractor, or as a visitor in a meeting room, can connect a small device in minutes. Typical hiding places are behind printers, under desks, in meeting rooms, in network closets, and at reception.

Variants:
- **Standalone implant.** A small computer with its own power and a cellular or Wi-Fi uplink, plugged into a spare port, that calls home and provides remote access to the internal network.
- **Inline bridge.** A device placed between a legitimate endpoint (printer, VoIP phone, camera, workstation) and the wall port. It transparently passes traffic and can borrow the legitimate device's identity, which helps it evade simple MAC-based controls and even some 802.1X deployments that authenticate the port once and then trust all traffic.
- **Disguised hardware.** Implants built into USB chargers, power strips or network adapters so that they look like office equipment.
- **Rogue wireless.** A device that bridges the wired network to an attacker-controlled wireless network.

Why it matters: the implant provides an always-on internal position for reconnaissance, credential capture, relay attacks and lateral movement, with no phishing or perimeter exploit needed, and an out-of-band uplink bypasses egress monitoring. The root causes are open switch ports, MAC Authentication Bypass used as a blanket exception, lack of hardware inventory, and weak visitor and contractor supervision.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Physical access gained"] --> B["Device plugged into port or inline"]
    B --> C["Network access obtained"]
    C --> D["Out-of-band or tunnel callback"]
    D --> E["Internal recon and credential capture"]
    E --> F["Lateral movement"]
    PA["Visitor escort and access control"] -.blocks.-> A
    UP["Unused ports administratively down"] -.blocks.-> B
    DX["802.1X with MACsec or reauthentication"] -.blocks.-> C
    MAB["MAB restricted to profiled, segmented VLANs"] -.blocks.-> C
    EG["Egress filtering and proxy only"] -.blocks.-> D
    SEG["Segmentation and DHCP snooping"] -.blocks.-> E
    C --> D1["Detect: new MAC or profile change on port"]
    D --> D2["Detect: RF sweep finds cellular or rogue Wi-Fi"]
```

## 4. Threat model

- **Preconditions:** attacker or insider can reach a live network port or an inline position; the switch grants access without device authentication or uses permissive MAC bypass; no alerting on new devices; outbound connections or wireless uplinks are not controlled.
- **Assets at risk / impact:** internal network access equivalent to a domain-joined endpoint location; traffic interception, credential relay, access to internal apps and management interfaces; long-term persistence.
- **Affected environments:** offices with open floor ports, meeting rooms, reception, branch offices and retail stores, network closets, manufacturing floors, building management networks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | 802.1X (EAP-TLS) on all access ports | Prevent | P1 |
| Network | MAB only for profiled devices, placed in restricted VLANs | Prevent | P1 |
| Network | Disable unused ports; port security limits | Prevent | P1 |
| Network | MACsec or periodic reauthentication on sensitive links | Prevent | P2 |
| Network | DHCP snooping, dynamic ARP inspection, segmentation | Prevent | P2 |
| Egress | Deny direct outbound; force proxy; block unknown tunnels | Prevent/Detect | P2 |
| Facility | Visitor escort, locked network closets, port locks in public areas | Prevent | P2 |
| Inventory | Hardware asset inventory and NAC profiling | Detect | P1 |
| Monitoring | Alerts on new MAC, link up on disabled ports, profile changes | Detect | P1 |
| Monitoring | Periodic physical and RF sweeps | Detect | P3 |
| Response | Implant discovery playbook with evidence handling | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export switch port status across the estate: which access ports are up, which are unused but enabled, which have 802.1X, MAB or no control.
- Reconcile connected MAC addresses and NAC profiles against the asset inventory; list unknown devices.
- Identify ports in public or semi-public areas (reception, meeting rooms, lobbies, kiosks).
- Review MAB exception lists: how many devices, which VLANs, and whether they are profiled.
- Check egress policy: can internal hosts reach the internet directly, and are cellular or Wi-Fi uplinks detected?

### Phase 2 — Implement

1. **Shut unused ports** and place them in an unused, unrouted VLAN.
2. **Enable 802.1X with EAP-TLS** for managed endpoints, using machine certificates; use a phased monitor mode first. Example Cisco IOS access-port configuration:

```text
interface GigabitEthernet1/0/10
 switchport mode access
 switchport access vlan 20
 authentication host-mode multi-auth
 authentication order dot1x mab
 authentication priority dot1x mab
 authentication port-control auto
 authentication periodic
 authentication timer reauthenticate server
 mab
 dot1x pae authenticator
 spanning-tree portfast
 spanning-tree bpduguard enable
```

3. **Constrain MAB.** Allow MAB only for devices that cannot do 802.1X (printers, phones, cameras), require NAC profiling to match the expected device type, and place them in restricted VLANs with ACLs that allow only their required destinations.
4. **Limit MAC addresses per port** and use single-host or multi-domain mode where only one data device is expected, so an inline bridge adding a second MAC is flagged.
5. **Use MACsec** (802.1AE) on high-value links such as executive floors or data center access, so an inline device cannot inject or read traffic without the session keys.
6. **Layer-2 hygiene:** enable DHCP snooping and dynamic ARP inspection; enable BPDU guard on access ports.
7. **Egress control:** deny direct internet from user and device VLANs, force traffic through an authenticated proxy, and alert on persistent outbound tunnels.
8. **Physical controls:** port locks or blanking plates in public areas, locked network closets, visitor escort and contractor supervision, and tamper-evident labels on network gear.

### Phase 3 — Roll out

- **Pilot:** 802.1X in monitor (open) mode on one floor; review failures and build the MAB/profile list.
- **Broad:** move to low-impact then closed mode site by site.
- **Enforce:** closed mode everywhere; new devices require registration; quarterly MAB list review.
- **Compatibility risks:** devices without supplicants, PXE boot, docking stations and IP phones with pass-through ports, and certificate expiry causing mass failures. **Rollback:** a template to revert a switch or port group to monitor mode; a critical-auth VLAN for RADIUS outages.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Port and device inventory | Network engineering | M |
| 802.1X/NAC deployment | Network engineering / NAC team | L |
| Endpoint certificates | PKI / endpoint team | M |
| Egress filtering | Network security | M |
| Physical port and closet controls | Facilities / physical security | S |
| Alerts and sweeps | SOC / physical security operations | S |

## 7. Verification and testing

- **Switch audit:** scripted checks of running configs show no access port in `switchport mode access` without `authentication port-control auto` or `shutdown`.
- **Test device:** connect an unregistered, authorized test laptop to sample ports in each site; confirm it is denied or placed in a quarantine VLAN and an alert fires.
- **MAB profiling:** spoofing tests are out of scope for staff; instead confirm in the NAC console that every MAB endpoint has a matching profile and restricted authorization.
- **Egress:** from a user VLAN, confirm direct outbound connections that bypass the proxy are blocked.
- **Authorized assessment:** include drop-box placement in an authorized, in-scope physical and network penetration test, and measure time to detection.

## 8. Detection and monitoring

**Log sources:** NAC/RADIUS logs, switch syslog (link up/down, port security violations), DHCP server logs, asset inventory, proxy and firewall logs, wireless intrusion prevention (WIPS).

**Key signals:**
- A new MAC address or DHCP lease for a device not in the inventory.
- A device profile change on a MAB port (printer port suddenly reports a Linux host).
- Link-up on a port that should be shut, or two MACs on a single-host port.
- Unknown SSIDs or cellular emitters found in an RF sweep.

```spl
index=network sourcetype=dhcp action=assign
| lookup asset_inventory mac AS client_mac OUTPUT asset_id
| where isnull(asset_id)
| stats earliest(_time) AS first_seen values(hostname) AS hostnames BY client_mac, switch_port, site
```

The `asset_inventory` lookup and field names are placeholders for your environment.

**Expected false positives:** newly deployed equipment not yet registered, visitor devices on guest ports, NIC replacements and docking stations presenting new MACs.

## 9. Incident response playbook

1. **Triage:** locate the switch port and physical location; check CCTV and badge logs for that area.
2. **Contain:** shut the port or move it to a quarantine VLAN; do not power down the device yet if forensic capture is planned; involve physical security to secure the area.
3. **Preserve evidence:** photograph the device in place, record cabling, then remove it with chain-of-custody; image its storage.
4. **Scope:** review its network activity (DHCP, NAC, proxy, internal connections), credentials it may have captured, and other sites for similar devices.
5. **Eradicate and recover:** reset credentials seen in traffic from the segment, sweep other floors, and close the access path used to place it.
6. **Lessons learned:** tighten MAB exceptions, add port locks, improve visitor supervision, and add the device type to detection.

## 10. Implementation checklist

- [ ] All unused switch ports disabled and in an unrouted VLAN
- [ ] 802.1X EAP-TLS enforced (closed mode) on access ports
- [ ] MAB restricted to profiled devices in restricted VLANs
- [ ] Single-host or MAC limits on ports expecting one device
- [ ] MACsec on high-value links
- [ ] DHCP snooping, dynamic ARP inspection and BPDU guard enabled
- [ ] Direct internet egress denied from user and device VLANs
- [ ] Port locks in public areas and locked network closets
- [ ] Alerts on unknown MACs, profile changes and link-up on shut ports
- [ ] Periodic physical and RF sweeps scheduled
- [ ] Implant discovery playbook with evidence handling

## 11. References

- MITRE ATT&CK T1200 Hardware Additions
- IEEE 802.1X Port-Based Network Access Control and IEEE 802.1AE MACsec
- NIST SP 800-53 Rev. 5 — CM-8 System Component Inventory, SC-7 Boundary Protection, PE-3 Physical Access Control
- CIS Critical Security Controls v8 — Control 1 Inventory and Control of Enterprise Assets, Control 13 Network Monitoring and Defense
- ISO/IEC 27001:2022 Annex A 7.4 Physical security monitoring, 8.20 Networks security
- Vendor 802.1X deployment guides (for example Cisco Identity-Based Networking Services, Aruba ClearPass, Microsoft NPS)
