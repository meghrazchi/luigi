# Rogue and unmanaged devices on the network

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Rogue network implants (drop boxes)](../27-physical-security/04-rogue-network-implants-drop-boxes.md), [802.1X and NAC bypass](../10-network/25-802-1x-and-nac-bypass.md), [Rogue access point](../13-wireless/06-rogue-access-point.md), [Rogue and unmanaged VMs](../26-virtualization/06-rogue-and-unmanaged-vms.md), [DHCP spoofing](../10-network/05-dhcp-spoofing.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md)
> **Standards:** MITRE ATT&CK T1200 / NIST SP 800-53 CM-8, CM-8(3) / CIS Controls v8 1.1, 1.2, 1.3, 1.4, 1.5

## 1. Summary

Most networks contain devices nobody is managing: personal laptops and phones, smart TVs and conference-room gear, IP cameras, printers, building-management controllers, lab equipment, desk switches and consumer Wi-Fi routers brought in by staff, and contractor machines. These devices lack EDR, patching and hardening, often run default credentials, and are invisible to the security team — so they become the easiest foothold and the hardest place to investigate. The deliberate, covert attacker device is covered in [Rogue network implants (drop boxes)](../27-physical-security/04-rogue-network-implants-drop-boxes.md); this document covers the much more common everyday problem. The control that matters most is a continuously reconciled asset inventory fed by active and passive discovery, with any device that is not known and managed automatically placed in a restricted network segment.

## 2. How the attack works

This is an exposure rather than a single technique: attackers benefit from devices the defender does not know about.

In depth:
- **Unknown means unpatched.** An unmanaged NAS, camera or printer runs years-old firmware with known vulnerabilities and default credentials. Botnets and ransomware operators routinely use such devices as initial access or as a stable pivot that EDR cannot see.
- **Unmanaged endpoints.** Personal or contractor laptops on the corporate LAN bring their own malware and are not covered by endpoint controls, logging or vulnerability scanning.
- **Network-altering devices.** A desk switch or hub extends one port to many devices and can cause loops; a consumer router plugged in backwards hands out DHCP leases (acting as a rogue DHCP server) or performs NAT, hiding many devices behind one address; a personal access point bridges the wired network to the open air.
- **Shadow infrastructure.** Teams stand up their own servers, test appliances or cloud-connected IoT hubs outside change control; these often expose management interfaces internally and call home to vendor clouds.
- **Investigation blind spots.** When an incident touches an unknown IP address, responders cannot identify the device, its owner or its location, which slows containment.

Why it matters: asset inventory is the first control in most frameworks (CIS Controls v8 Control 1) because every other control — patching, EDR, logging, NAC — only applies to devices you know about.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Unmanaged device connects to live port or Wi-Fi"] --> B["Gets address in a user or server VLAN"]
    B --> C["Device is vulnerable or already compromised"]
    C --> D["Attacker uses it as foothold or pivot"]
    D --> E["Lateral movement unseen by EDR"]
    I1["NAC: unknown devices to quarantine or IoT VLAN"] -.blocks.-> B
    I2["Port security, BPDU guard, DHCP snooping"] -.blocks.-> A
    I3["Inventory reconciliation: DHCP, switch, EDR, NAC, passive"] -.blocks.-> C
    I4["Segmented IoT VLAN with allowlisted flows only"] -.blocks.-> D
    I5["EDR coverage gap reporting"] -.blocks.-> E
    B --> D1["Detect: lease or MAC not in inventory"]
    C --> D2["Detect: device without EDR seen by EDR discovery"]
```

## 4. Threat model

- **Preconditions:** network ports or SSIDs grant access without device authentication; no automated reconciliation between what is on the network and what is managed; flat VLANs where unknown devices share space with servers and workstations.
- **Assets at risk / impact:** the unmanaged device itself, every system reachable from its segment, network stability (loops, rogue DHCP), and incident response speed.
- **Affected environments:** campus and branch LANs, Wi-Fi, factory and building-management networks, labs, data center out-of-band networks, home-office equipment connecting via VPN.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Inventory | Authoritative asset inventory (CMDB) with owner per device | Prevent | P1 |
| Discovery | Active discovery (authorized scanning) and passive discovery (traffic, DHCP, ARP) | Detect | P1 |
| Discovery | EDR device discovery to find hosts without an agent | Detect | P1 |
| Access | NAC: unknown devices to quarantine VLAN; profiled IoT to IoT VLAN | Prevent | P1 |
| Switch | Port security MAC limits, BPDU guard, DHCP snooping, unused ports disabled | Prevent | P2 |
| Wireless | Corporate SSID with 802.1X; separate guest/BYOD SSID with internet only | Prevent | P2 |
| Segmentation | IoT and OT VLANs with allowlisted flows | Prevent | P2 |
| Process | Procurement and onboarding process for network-connected devices | Prevent | P2 |
| Monitoring | Alerts on unknown MACs, new OUIs, rogue DHCP and NAT indicators | Detect | P1 |
| Response | Locate-and-remove procedure using switch port mapping | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Collect every source of "what is on the network": DHCP leases, switch MAC address tables and ARP tables, wireless controller client lists, NAC sessions, EDR device inventory, vulnerability scanner results, cloud and virtualization inventories.
- Reconcile them against the CMDB and count: devices seen but not in inventory, devices in inventory without EDR, devices with no owner.
- Use EDR network-device discovery (for example Microsoft Defender for Endpoint device discovery) to list hosts that can be onboarded but are not.

```python
import csv

def load(path, key):
    with open(path, newline="") as f:
        return {row[key].lower(): row for row in csv.DictReader(f)}

leases = load("dhcp_leases.csv", "mac")      # exported from DHCP servers
cmdb   = load("cmdb_assets.csv", "mac")      # exported from asset inventory
edr    = load("edr_devices.csv", "mac")      # exported from EDR console

unknown   = sorted(set(leases) - set(cmdb))
unmanaged = sorted(m for m in set(leases) & set(cmdb)
                   if m not in edr and cmdb[m].get("class") == "endpoint")

print(f"Seen on network, not in CMDB: {len(unknown)}")
for m in unknown[:50]:
    print(" ", m, leases[m].get("ip"), leases[m].get("hostname"), leases[m].get("scope"))
print(f"In CMDB as endpoint, no EDR: {len(unmanaged)}")
```

### Phase 2 — Implement

1. **Make inventory authoritative.** Every device class (endpoint, server, printer, camera, IoT, network) has an owner and a management status in the CMDB; feed discovery data in automatically (CIS Safeguards 1.3, 1.4, 1.5).
2. **Default-restrict unknown devices.** Configure NAC so that devices failing 802.1X and not matching a known profile land in a quarantine or internet-only VLAN; profiled IoT devices go to an IoT VLAN, not the user VLAN. NAC bypass weaknesses are covered in [802.1X and NAC bypass](../10-network/25-802-1x-and-nac-bypass.md).
3. **Harden access ports** against personal switches, routers and loops:

```text
interface range GigabitEthernet1/0/1 - 48
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 spanning-tree portfast
 spanning-tree bpduguard enable
!
ip dhcp snooping
ip dhcp snooping vlan 10,20,30
! uplinks to legitimate DHCP relays only:
interface TenGigabitEthernet1/1/1
 ip dhcp snooping trust
```

   (`maximum 2` allows a VoIP phone plus a PC; adjust per port profile.)
4. **Separate wireless.** Corporate SSID with 802.1X and managed-device certificates; BYOD and guest SSIDs isolated with internet-only access and client isolation.
5. **IoT segmentation.** Put cameras, printers, building systems and AV gear in dedicated VLANs with firewall rules allowing only the specific management servers and cloud endpoints they need.
6. **Close the EDR gap.** Onboard every supported device the EDR discovers; for devices that cannot run an agent, record a compensating control (segment, monitoring) in the CMDB.
7. **Process.** Network-connected devices must go through procurement and onboarding; facilities and AV teams are included in the process. Publish a simple rule for staff: no personal network equipment.

### Phase 3 — Roll out

- **Pilot:** run NAC in monitor mode at one site to profile devices and fix inventory before enforcing.
- **Broad:** enable port security, BPDU guard and DHCP snooping site by site; move profiled IoT into its VLAN; enforce quarantine for unknown devices after the monitor period.
- **Enforce:** weekly reconciliation report with owners; unknown devices older than a defined period are disabled at the port.
- **Compatibility risks:** devices behind unmanaged desk switches, conference-room equipment that needs multicast discovery across VLANs, medical or OT devices that cannot change addressing. **Rollback:** NAC back to monitor mode per site; port-security violation mode `restrict` logs rather than shuts the port.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CMDB device classes and ownership | IT asset management | M |
| Discovery integration and reconciliation job | Security engineering / network automation | M |
| NAC profiling and quarantine | Network engineering / NAC team | L |
| Switch port hardening | Network engineering | M |
| IoT VLANs and firewall rules | Network security | M |
| Unknown-device alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Reconciliation:** the Phase 1 script reports a falling count of unknown and unmanaged devices each week; target near zero for the user and server VLANs.
- **NAC:** an unregistered test laptop plugged into an access port receives a quarantine VLAN address and cannot reach internal servers.
- **Switch:** `show port-security interface` and `show ip dhcp snooping` show the expected settings; connecting a test switch on a lab port triggers BPDU guard err-disable; a test DHCP server on an access port is blocked by snooping.
- **EDR coverage:** the EDR discovery report shows no supported devices left in "can be onboarded" state.
- **Wireless:** a device on the BYOD SSID cannot reach corporate subnets.

## 8. Detection and monitoring

**Log sources:** DHCP server logs, switch syslog (port-security, BPDU guard, DHCP snooping events), NAC session logs, wireless controller logs, EDR device discovery, passive network sensors (for example Zeek `known_hosts` and `software` logs).

**Key signals:**
- A MAC or DHCP lease not in the inventory, especially in user or server VLANs.
- New vendor OUI never seen at a site (cameras, consumer router brands, single-board computers).
- BPDU guard or port-security violations; DHCP snooping drops of untrusted server messages.
- One switch port or IP showing many different operating systems or user agents (NAT device or bridge).
- A supported device seen by EDR discovery but not onboarded.

```kql
DeviceInfo
| where Timestamp > ago(7d)
| where OnboardingStatus == "Can be onboarded"
| summarize arg_max(Timestamp, DeviceName, OSPlatform, DeviceType, Vendor, Model) by DeviceId
| join kind=leftouter (
    DeviceNetworkInfo
    | summarize arg_max(Timestamp, IPAddresses, MacAddress) by DeviceId
  ) on DeviceId
| project DeviceName, OSPlatform, DeviceType, Vendor, Model, MacAddress, IPAddresses
```

**Expected false positives:** new hardware delivered before CMDB entry, MAC address randomization on phones and laptops on guest SSIDs, virtual machines and containers with generated MACs, device replacements under RMA.

## 9. Incident response playbook

1. **Triage:** identify the device from DHCP, NAC and passive discovery data (hostname, vendor OUI, OS fingerprint); locate it via the switch MAC address table to a port and patch-panel location.
2. **Contain:** move the port to the quarantine VLAN or shut it; for wireless, block the MAC at the controller.
3. **Investigate:** contact the probable owner (team at that location); if the device appears covert or malicious, switch to the [drop box playbook](../27-physical-security/04-rogue-network-implants-drop-boxes.md) and preserve evidence.
4. **Eradicate:** remove or reconfigure the device; if it was compromised, hunt for connections it made to internal systems and reset any credentials stored on it.
5. **Recover:** if the device is needed, onboard it properly: inventory entry, owner, correct VLAN, patched firmware, changed credentials.
6. **Lessons learned:** feed the gap back into procurement, NAC profiling or staff guidance.

## 10. Implementation checklist

- [ ] CMDB records owner and management status for every device class
- [ ] DHCP, switch, wireless, NAC and EDR data feed automated reconciliation
- [ ] Weekly unknown and unmanaged device report with owners
- [ ] NAC quarantines unknown devices; IoT profiled into IoT VLAN
- [ ] Port security, BPDU guard and DHCP snooping on access switches
- [ ] Unused switch ports disabled
- [ ] Corporate SSID uses 802.1X; BYOD and guest isolated
- [ ] IoT VLANs allow only required flows
- [ ] All supported devices onboarded to EDR; exceptions documented
- [ ] Alerts on unknown MACs, new OUIs, rogue DHCP and BPDU guard events
- [ ] Locate-and-remove procedure tested

## 11. References

- CIS Controls v8 — Control 1 Inventory and Control of Enterprise Assets
- NIST SP 800-53 Rev. 5 — CM-8 System Component Inventory
- NIST SP 1800-5 — IT Asset Management
- NIST SP 800-213 — IoT Device Cybersecurity Guidance for the Federal Government
- Microsoft Defender for Endpoint documentation: device discovery
- Cisco Catalyst configuration guides: port security, DHCP snooping, BPDU guard
- MITRE ATT&CK T1200 Hardware Additions
