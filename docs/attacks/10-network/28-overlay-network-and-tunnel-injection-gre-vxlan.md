# Overlay network and tunnel injection (GRE, VXLAN)

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Routing protocol injection (OSPF, EIGRP)](../10-network/20-routing-protocol-injection-ospf-eigrp.md), [VLAN hopping](../10-network/13-vlan-hopping.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Packet injection and fragmentation attacks](../06-protocol-link-layer/05-packet-injection-and-fragmentation-attacks.md), [Packet sniffing](../10-network/07-packet-sniffing.md), [ICMP and HTTP covert channels](../10-network/29-icmp-and-http-covert-channels.md)
> **Standards:** CWE-290 (Authentication Bypass by Spoofing) / CWE-345 (Insufficient Verification of Data Authenticity) / MITRE ATT&CK T1599 (Network Boundary Bridging), T1572 (Protocol Tunneling) / RFC 2784 (GRE), RFC 7348 (VXLAN)

## 1. Summary

Overlay networks carry tenant or site traffic inside encapsulation — GRE for site-to-site and transit, VXLAN for data-center and campus fabric segmentation — over a shared underlay. The encapsulation headers (GRE, VXLAN VNI) are not authenticated by default, so an attacker who can inject packets into the underlay, or who controls an endpoint of a tunnel, can forge encapsulated frames to cross segmentation boundaries, inject traffic into another tenant's VNI, or bridge an isolated segment to an attacker-controlled one. The control that matters most is treating the underlay as trusted-and-isolated: authenticate and encrypt tunnels (IPsec/MACsec), restrict which endpoints may form tunnels, and filter encapsulation protocols so only sanctioned VTEPs and GRE peers are accepted.

## 2. How the attack works

GRE (IP protocol 47) wraps an inner packet in an outer IP header with a minimal, unauthenticated GRE header; VXLAN (UDP 4789) wraps an inner Ethernet frame in UDP/IP with a 24-bit VXLAN Network Identifier (VNI) that selects the overlay segment. VXLAN Tunnel Endpoints (VTEPs) learn remote MAC-to-VTEP mappings either by flood-and-learn or via a control plane (EVPN/BGP). The trust model assumes the underlay and the set of tunnel endpoints are controlled; where that assumption fails:

- **VNI injection / tenant hopping.** An attacker able to send UDP 4789 to a VTEP, with a chosen VNI, can have frames decapsulated into another overlay segment — crossing the tenant or security-zone boundary that the VNI was supposed to enforce. Flood-and-learn VXLAN with no VTEP authentication is especially exposed.
- **GRE peer spoofing / unauthorized tunnels.** A device that can source GRE packets to a tunnel endpoint, or stand up its own GRE tunnel to a misconfigured router, bridges networks that should be separate (network boundary bridging), giving an ingress path around the firewall.
- **Underlay position.** Because the payload is usually cleartext inside the tunnel, an attacker on the underlay path can sniff or modify inner traffic, or replay captured encapsulated packets.
- **Control-plane abuse.** In EVPN fabrics, injecting or forging MAC/IP advertisements (a routing-protocol problem — see [Routing protocol injection](../10-network/20-routing-protocol-injection-ospf-eigrp.md)) can redirect overlay traffic to an attacker VTEP.

Why it matters: overlays are the segmentation backbone of modern data centers, SD-WAN and multi-site networks, and many teams rely on the VNI/tunnel as a security boundary while running the underlay flat and the tunnels unauthenticated for performance. An attacker with a foothold in the underlay or on a VTEP-adjacent segment can then defeat segmentation wholesale rather than one VLAN at a time.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains underlay or VTEP-adjacent position"] --> A2["Forges VXLAN frames with a target VNI or spoofs a GRE peer"]
    A2 --> A3["VTEP or router decapsulates into another segment"]
    A3 --> A4["Segmentation bypassed, inner traffic injected or read"]
    A4 --> A5["Lateral movement or interception"]
    C1["IPsec or MACsec on tunnels and underlay"] -.blocks.-> A2
    C2["Restrict tunnel formation to sanctioned endpoints"] -.blocks.-> A3
    C3["ACLs permit UDP 4789 and GRE only between known VTEPs and peers"] -.blocks.-> A2
    C4["EVPN control plane with BGP authentication, no flood-and-learn"] -.blocks.-> A3
    C5["Isolated, monitored underlay with uRPF"] -.blocks.-> A1
    D1["Detect: VXLAN from unknown source, unexpected VNIs, new GRE tunnels"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Attacker can inject packets into the underlay or sits on a segment adjacent to a VTEP/tunnel endpoint; tunnels are unauthenticated and unencrypted; VTEPs accept VXLAN from any source or routers accept GRE from unexpected peers; underlay is flat or weakly filtered.
- **Assets at risk / impact:** Integrity of network segmentation and tenant isolation; confidentiality/integrity of inner (often cleartext) traffic; an ingress path bypassing perimeter and east-west controls; stability of the overlay if forged control-plane state is accepted.
- **Affected environments:** Data-center VXLAN/EVPN fabrics (Cisco NX-OS/ACI, Arista EOS, Juniper QFX/Junos), SD-WAN and site-to-site GRE/mGRE/DMVPN, cloud transit using GRE, campus fabric (SD-Access), and virtual switches implementing VXLAN (NSX, Open vSwitch).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Tunnel | IPsec for GRE/VXLAN transit; MACsec on underlay links | Prevent | P1 |
| Tunnel | GRE key and tunnel source/destination pinning | Prevent | P2 |
| Underlay | ACLs: UDP 4789 and GRE only between known VTEPs/peers | Prevent | P1 |
| Underlay | uRPF and anti-spoofing on underlay edges | Prevent | P2 |
| Control plane | EVPN with BGP authentication; avoid flood-and-learn | Prevent | P1 |
| Design | Dedicated, isolated underlay; VTEPs not reachable from tenant/user nets | Prevent | P1 |
| Device | Disable auto/unneeded tunnel interfaces; restrict who can create tunnels | Prevent | P2 |
| Monitoring | Alert on VXLAN from unknown sources, new tunnels, unexpected VNIs | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory tunnels and overlays: GRE/mGRE tunnel interfaces and their source/destination/keys; VXLAN VTEPs, VNIs and whether they use flood-and-learn or EVPN; `show nve peers`, `show nve vni`, `show interfaces tunnel`.
- Map underlay reachability: can any tenant/user/guest segment send UDP 4789 or GRE to a VTEP or tunnel endpoint? Is the underlay a separate VRF/network?
- Check for encryption: are tunnels protected by IPsec/MACsec, or is inner traffic cleartext on the wire?
- Verify EVPN/BGP sessions use authentication and that MAC/IP advertisements are filtered/validated.

### Phase 2 — Implement

1. **Isolate and filter the underlay.** Permit encapsulation only between sanctioned endpoints and drop it from tenant/user networks. Cisco example on an underlay/edge interface:

```text
ip access-list extended UNDERLAY-IN
 permit udp host 10.254.0.11 host 10.254.0.12 eq 4789
 permit udp host 10.254.0.12 host 10.254.0.11 eq 4789
 deny   udp any any eq 4789 log
 deny   47 any any log
 permit ip any any
interface TenGigabitEthernet1/0/1
 ip access-group UNDERLAY-IN in
 ip verify unicast source reachable-via rx
```

2. **Pin and key GRE tunnels** (source, destination and a GRE key per tunnel), and protect them with IPsec. Cisco IOS:

```text
interface Tunnel10
 ip address 172.16.10.1 255.255.255.252
 tunnel source 10.254.0.11
 tunnel destination 10.254.0.21
 tunnel key 100100
 tunnel protection ipsec profile DC-IPSEC
```

3. **Arista EOS VXLAN** — pin the source interface, restrict flood list to known VTEPs (or use EVPN), and avoid dynamic learning from arbitrary sources:

```text
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 100 vni 10100
   vxlan flood vtep 10.254.0.12 10.254.0.13
```

4. **Juniper Junos** — use EVPN-VXLAN with authenticated BGP rather than static flood, and confine VTEP reachability to the underlay routing instance:

```text
set protocols bgp group UNDERLAY-EVPN authentication-key "<from-vault>"
set protocols evpn encapsulation vxlan
set switch-options vtep-source-interface lo0.0
set routing-instances OVERLAY instance-type vrf
```

5. **Prefer a control plane over flood-and-learn.** EVPN/BGP with session authentication (TCP-AO or MD5, moving to TCP-AO) and route filtering constrains which MAC/IP bindings a VTEP will accept, closing the forged-advertisement path.
6. **Encrypt where the underlay is not fully trusted** (inter-DC, SD-WAN, cloud transit): IPsec over GRE/VXLAN, or MACsec on the physical underlay links, so decapsulated injection and sniffing both fail.
7. **Lock down tunnel creation.** Restrict configuration/API permissions so only network engineering can create tunnels/VTEPs; disable unused `tunnel` and `nve` interfaces; in virtual switches (NSX/OVS), restrict which hosts can originate VXLAN and bind VTEPs to the transport VLAN only.

### Phase 3 — Roll out

- **Pilot:** Apply underlay ACLs and uRPF on one fabric pod or site pair in log mode, confirm sanctioned VTEP/GRE traffic is permitted, then enforce; add IPsec to one GRE tunnel and validate MTU/throughput.
- **Broad:** Roll ACLs and encryption per pod/site via automation; migrate flood-and-learn segments to EVPN with authenticated BGP; pin GRE keys and sources everywhere.
- **Enforce:** Compliance checks fail any VTEP reachable from tenant networks, any tunnel without a key/source pin, any GRE/VXLAN peer not on the sanctioned list, and any unauthenticated EVPN BGP session.
- **Compatibility risks:** IPsec reduces MTU (plan inner MTU / adjust `ip tcp adjust-mss`) and adds CPU/crypto load; overly strict underlay ACLs can break legitimate VTEP learning or multicast replication; migrating off flood-and-learn requires an EVPN design. **Rollback:** keep per-device config snapshots; stage ACLs in log mode before deny.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tunnel/overlay and underlay-reachability audit | Network engineering | M |
| Underlay ACLs and uRPF | Network engineering | M |
| GRE keying and IPsec/MACsec | Network engineering / security | L |
| EVPN migration and BGP authentication | Network architecture | L |
| Tunnel-creation RBAC and vSwitch hardening | Platform / virtualisation | M |
| Detections for rogue tunnels/VNIs | SOC / detection engineering | M |

## 7. Verification and testing

- `show nve peers` / `show nve vni` (NX-OS/Arista) list only sanctioned VTEPs and VNIs; `show interfaces tunnel` shows expected source/destination/keys and that IPsec protection is up.
- Underlay ACL counters show drops of UDP 4789/GRE sourced from non-VTEP addresses (`show access-lists UNDERLAY-IN`); `show ip interface` confirms uRPF enabled.
- EVPN: BGP sessions show authentication enabled and expected peers only; route-targets/filters constrain imported MAC/IP routes.
- Compliance assertion fails any VTEP reachable from a tenant/user subnet, any tunnel missing a key, or any unauthenticated EVPN session.
- In an authorized, in-scope lab test, a host on a tenant VLAN sending crafted UDP 4789 to a VTEP should be dropped by the underlay ACL and never decapsulated into another VNI; an unsanctioned GRE peering attempt should fail (source/key/IPsec mismatch).

## 8. Detection and monitoring

- **Log sources:** Switch/router syslog, NetFlow/IPFIX on the underlay, VTEP peer/NVE state changes, EVPN/BGP session logs, NDR capable of parsing VXLAN/GRE.
- **Key signals:** VXLAN (UDP 4789) frames from a source IP that is not a known VTEP; decapsulation into an unexpected VNI; a new GRE tunnel interface or GRE packets from an unexpected peer; underlay ACL deny hits for 4789/GRE; NVE peer appearing that is not in the fabric inventory; EVPN MAC moves to an unexpected VTEP.
- **Example detection (SPL over NetFlow/underlay flow logs; lookup is a placeholder):**

```text
index=netflow (dest_port=4789 OR protocol=47)
| lookup known_vteps.csv src_ip OUTPUT vtep_role
| lookup known_vteps.csv dest_ip AS dest_ip OUTPUT dest_role
| where isnull(vtep_role)
| stats count sum(bytes) as bytes values(dest_ip) as targets by src_ip
| where count > 0
```

`known_vteps.csv` is a placeholder inventory of sanctioned VTEP/GRE endpoints.

- **Expected false positives:** Newly provisioned VTEPs or tunnels not yet added to inventory, multicast replication traffic in flood-and-learn fabrics, and monitoring/telemetry collectors. Keep the endpoint inventory current.

## 9. Incident response playbook

1. **Triage:** Identify the unexpected VTEP/GRE source, the VNIs or networks it reached, and whether it bridged two segments; capture the encapsulated flows (NetFlow, span).
2. **Contain:** Apply/tighten the underlay ACL to drop the rogue source; shut the offending underlay port or tunnel interface; remove the unauthorized VTEP from the fabric.
3. **Scope:** Determine which inner segments were exposed and for how long; treat cleartext inner traffic and any traversing credentials as compromised.
4. **Eradicate:** Remove the rogue device/tunnel, correct the misconfiguration that allowed peering (open ACL, flood-and-learn, missing auth), and rotate EVPN/BGP and IPsec keys if a key was used or exposed.
5. **Recover:** Re-verify VTEP/peer inventory and VNI-to-segment mappings, restore sanctioned connectivity, and rotate exposed credentials.
6. **Lessons learned:** Isolate the underlay, enforce tunnel authentication/encryption, migrate off flood-and-learn, and add rogue-tunnel detection.

## 10. Implementation checklist

- [ ] Tunnels, VTEPs, VNIs and underlay reachability inventoried
- [ ] Underlay isolated (dedicated VRF/network), VTEPs unreachable from tenant nets
- [ ] Underlay ACLs permit UDP 4789/GRE only between known endpoints
- [ ] uRPF/anti-spoofing on underlay edges
- [ ] GRE tunnels pinned by source/destination and key
- [ ] IPsec on transit tunnels / MACsec on underlay where not fully trusted
- [ ] EVPN control plane with authenticated BGP; flood-and-learn retired
- [ ] Tunnel/VTEP creation restricted by RBAC; unused tunnel interfaces disabled
- [ ] Virtual-switch VXLAN origination restricted to transport VLAN
- [ ] NetFlow/NDR parsing VXLAN/GRE with rogue-source alerts
- [ ] Compliance checks fail exposed VTEPs and unauthenticated tunnels

## 11. References

- RFC 2784 (GRE), RFC 2890 (GRE key/sequence), RFC 7348 (VXLAN), RFC 7432 (BGP MPLS-Based EVPN), RFC 8365 (EVPN as NVO3 control plane)
- Cisco NX-OS VXLAN/EVPN configuration and VXLAN BGP EVPN design guides
- Arista EOS VXLAN configuration guide
- Juniper Junos EVPN-VXLAN feature guide
- Cisco DMVPN / GRE over IPsec design guides
- NSA Network Infrastructure Security Guide; NIST SP 800-113 (Guide to SSL/TLS VPNs) and SP 800-77 (Guide to IPsec VPNs)
- MITRE ATT&CK T1599 Network Boundary Bridging; T1572 Protocol Tunneling
