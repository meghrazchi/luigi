# Routing protocol injection (OSPF, EIGRP)

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [BGP hijacking](../10-network/12-bgp-hijacking.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [ICMP redirect](../06-protocol-link-layer/08-icmp-redirect.md), [Packet injection and fragmentation attacks](../06-protocol-link-layer/05-packet-injection-and-fragmentation-attacks.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md)
> **Standards:** CWE-306 / MITRE ATT&CK T1557

## 1. Summary

Interior gateway protocols such as OSPF and EIGRP trust any neighbor that speaks the protocol on an enabled interface. A host that can send OSPF or EIGRP packets onto a routed segment can form an adjacency and advertise false routes, pulling traffic through itself, black-holing it, or destabilizing the routing domain. The control that matters most is cryptographic neighbor authentication (HMAC-SHA key chains) combined with passive interfaces on every segment that has no legitimate router neighbor.

## 2. How the attack works

OSPF (IP protocol 89) and EIGRP (IP protocol 88) discover neighbors with multicast hello packets on every interface where the routing process is enabled. If an interface faces a user, server or guest segment and is not passive, any host on that segment can answer the hellos and become a neighbor. Once adjacent, it is trusted to originate routing information.

In depth:
- **Rogue adjacency.** A device on an access VLAN joins the routing domain because the router's interface is not passive and the protocol has no authentication, or uses a weak shared key that is reused everywhere.
- **Route injection.** The rogue neighbor advertises more specific prefixes or lower-cost paths (for example a more specific route for a server subnet, or a default route), so routers prefer it and send traffic through it. This enables interception (adversary-in-the-middle) or silent black-holing.
- **LSA / topology manipulation.** In OSPF, forged or tampered link-state advertisements can alter the shortest-path calculation for the whole area; flooding many LSAs can exhaust router memory and CPU.
- **Instability and denial of service.** Repeated adjacency flaps, malformed packets and route churn cause reconvergence storms that disrupt the network even without interception.
- **Weak authentication.** OSPF type-1 (plaintext) authentication and MD5 keys provide little protection if the key is guessable, shared across sites, or visible in configuration backups.

Why it matters: routing control is control of where traffic goes. Interior routing protocols were designed for trusted networks, and many enterprises still run them on user-facing interfaces with no or legacy authentication. The issue is well documented in vendor hardening guides and academic research on OSPF attacks; it is usually exploited after initial access or by an insider.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Host on access segment"] --> B["Receives OSPF or EIGRP hellos"]
    B --> C["Forms rogue adjacency"]
    C --> D["Advertises false or more specific routes"]
    D --> E["Routers prefer rogue path"]
    E --> F["Traffic intercepted or black-holed"]
    P1["Passive interfaces on host segments"] -.blocks.-> B
    P2["HMAC-SHA neighbor authentication"] -.blocks.-> C
    P3["ACL and CoPP for protocols 88 and 89"] -.blocks.-> C
    P4["Inbound route filtering and prefix limits"] -.blocks.-> D
    P5["GTSM TTL security"] -.blocks.-> C
    C --> D1["Unexpected neighbor syslog alert"]
    E --> D2["Route table change monitoring"]
```

## 4. Threat model

- **Preconditions:** OSPF or EIGRP enabled on an interface reachable by untrusted hosts; no or weak authentication; no inbound route filtering; attacker has a foothold on that segment (compromised host, rogue device, insider).
- **Assets at risk / impact:** confidentiality and integrity of traffic between subnets (interception, credential capture, tampering), availability of the whole routing domain, and segmentation boundaries that depend on routing.
- **Affected environments:** enterprise campus and data-center networks running OSPFv2/OSPFv3 or EIGRP on Cisco, Juniper, Arista and similar platforms; virtual routers and firewalls that participate in IGP; OT networks where routing is flat and rarely hardened.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Router config | `passive-interface default`, enable only on router-to-router links | Prevent | P1 |
| Router config | HMAC-SHA key-chain authentication for OSPF and EIGRP | Prevent | P1 |
| Router config | Unique keys per area/site, stored in a vault, rotated | Prevent | P2 |
| Router config | GTSM / TTL security on IGP adjacencies | Prevent | P2 |
| Router config | Inbound route filters and prefix / LSA limits | Prevent | P2 |
| Network | ACLs on access VLAN SVIs dropping IP protocols 88 and 89 | Prevent | P2 |
| Control plane | CoPP policing of routing protocol traffic | Prevent | P2 |
| Monitoring | Alert on neighbor changes from unexpected addresses | Detect | P1 |
| Monitoring | Route table and topology change monitoring | Detect | P2 |
| Response | Key rotation and adjacency reset playbook | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export running configurations from all routers and L3 switches (from the config-management system, not by hand) and list every interface in an OSPF or EIGRP process.
- Flag interfaces that face user, server, guest, wireless or DMZ segments and are not passive.
- Record the authentication mode per adjacency: none, plaintext, MD5, or HMAC-SHA; note keys reused across sites.
- Collect the current neighbor tables (`show ip ospf neighbor`, `show ip eigrp neighbors`) as the expected-neighbor baseline.
- Check whether syslog from network devices reaches the SIEM and whether neighbor-change messages are logged.

### Phase 2 — Implement

1. **Passive by default.** Make every interface passive and explicitly enable only transit links.

```text
router ospf 10
 passive-interface default
 no passive-interface TenGigabitEthernet1/0/1
 no passive-interface TenGigabitEthernet1/0/2
!
router eigrp CORE
 address-family ipv4 unicast autonomous-system 100
  af-interface default
   passive-interface
  exit-af-interface
  af-interface TenGigabitEthernet1/0/1
   no passive-interface
  exit-af-interface
```

2. **OSPFv2 HMAC-SHA authentication** (Cisco IOS XE key chain; supported on recent releases — confirm per platform).

```text
key chain OSPF-AREA0
 key 1
  key-string <from-vault>
  cryptographic-algorithm hmac-sha-256
!
interface TenGigabitEthernet1/0/1
 ip ospf authentication key-chain OSPF-AREA0
```

3. **EIGRP named-mode authentication.** Use `authentication mode hmac-sha-256` under `af-interface`; on platforms without it, classic mode `ip authentication mode eigrp <as> md5` with `ip authentication key-chain eigrp <as> <chain>` is the minimum.

```text
router eigrp CORE
 address-family ipv4 unicast autonomous-system 100
  af-interface TenGigabitEthernet1/0/1
   authentication mode hmac-sha-256 <from-vault>
  exit-af-interface
```

4. **Junos equivalent** for OSPF (use the strongest algorithm the release supports; MD5 shown as the floor).

```text
set protocols ospf area 0.0.0.0 interface et-0/0/1.0 authentication md5 1 key "<from-vault>"
set protocols ospf area 0.0.0.0 interface ge-0/0/5.0 passive
```

5. **OSPFv3.** Enable IPsec authentication or the OSPFv3 authentication trailer (RFC 7166) per vendor support; OSPFv3 has no built-in authentication otherwise.
6. **TTL security.** On Cisco OSPF, `ttl-security all-interfaces hops 1` under the process rejects packets that did not originate one hop away.
7. **Limit what neighbors can inject.** Use `max-lsa` (OSPF) and `maximum-prefix` (EIGRP topology) to cap state, and distribute-lists or route-maps to accept only expected prefixes from edge or stub areas.
8. **Filter on access SVIs.** Drop routing protocols sourced from hosts.

```text
ip access-list extended ACCESS-IN
 deny   ospf any any log
 deny   eigrp any any log
 permit ip any any
!
interface Vlan120
 ip access-group ACCESS-IN in
```

9. **Control-plane policing.** Police protocols 88/89 in the CoPP policy so floods cannot starve the route processor.
10. **Key management.** Store keys in the network secrets vault, use unique keys per area or site, and use key-chain `accept-lifetime`/`send-lifetime` for hitless rotation.

### Phase 3 — Roll out

- **Pilot:** one site or area; apply passive-default first (lowest risk), then authentication link by link during a maintenance window, confirming adjacencies re-form.
- **Broad:** roll per area with config templates in the automation pipeline; enable key chains on both ends of each link in the same change.
- **Enforce:** compliance checks in the config-management tool fail on non-passive access interfaces or missing authentication.
- **Compatibility risks:** mismatched keys or algorithms drop adjacencies and can isolate sites; older platforms may lack HMAC-SHA. **Rollback:** keep the pre-change config snapshot; out-of-band management access is mandatory before touching core links.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| IGP interface and auth audit | Network engineering | S |
| Passive-interface and SVI ACL changes | Network engineering | M |
| Key-chain authentication rollout | Network engineering | M |
| Key storage and rotation process | Network security / platform | S |
| Compliance checks in config management | Network automation | S |
| Neighbor and route-change detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Config compliance:** automated checks confirm every IGP interface is passive unless listed as a transit link, and every adjacency uses key-chain authentication.
- **Device commands:** `show ip ospf interface` reports cryptographic authentication enabled with the expected key ID; `show ip ospf neighbor` and `show ip eigrp neighbors` match the baseline.

```text
show ip ospf interface TenGigabitEthernet1/0/1 | include authentication|key
show ip protocols | section Passive
show ip eigrp interfaces detail | include Authentication
show access-lists ACCESS-IN
```

- **Lab test:** in a lab replica, confirm that a test router with the wrong key or on a passive segment never reaches FULL / neighbor state, and that the ACL counters increment.
- **Authorized check:** with written approval, run a routing-protocol exposure check from an access VLAN in scope to confirm no hellos are received.

## 8. Detection and monitoring

**Log sources:** router/switch syslog, SNMP traps, streaming telemetry, route analytics, network IDS on core segments.

**Key signals:**
- Neighbor-up messages (Cisco `%OSPF-5-ADJCHG`, `%DUAL-5-NBRCHANGE`) for an address not in the expected-neighbor list.
- Authentication mismatch messages on an interface, which can indicate a rogue speaker or key drift.
- New more-specific prefixes or a new default route originated by an unexpected router ID; sudden LSA count growth.
- ACL log hits for protocols 88/89 on access SVIs.

```spl
index=network sourcetype=cisco:ios ("%OSPF-5-ADJCHG" OR "%DUAL-5-NBRCHANGE") ("to FULL" OR "is up")
| rex "Nbr (?<nbr>\d+\.\d+\.\d+\.\d+)|neighbor (?<nbr>\d+\.\d+\.\d+\.\d+)"
| lookup expected_igp_neighbors.csv nbr OUTPUT site
| where isnull(site)
| table _time host nbr _raw
```

`expected_igp_neighbors.csv` is a placeholder lookup maintained from the baseline.

**Expected false positives:** planned maintenance, new links, failover to redundant paths, and lab devices; correlate with change tickets.

## 9. Incident response playbook

1. **Triage:** identify the unexpected neighbor (IP, MAC, switch port) and the prefixes it advertised; check whether routers selected its routes.
2. **Contain:** shut the access port or make the interface passive; clear the adjacency; add a temporary ACL for protocols 88/89 on that segment.
3. **Scope:** determine which traffic flowed through the rogue path and for how long (route history, NetFlow); treat traversing credentials as exposed.
4. **Eradicate:** rotate IGP keys if authentication was bypassed with a valid key; investigate how the key leaked (config backups, shared keys); remove the rogue device.
5. **Recover:** verify routing tables against baseline, reset credentials for affected services, and confirm convergence.
6. **Lessons learned:** close the configuration gap that allowed the adjacency, add the interface to compliance checks, and update the neighbor baseline.

## 10. Implementation checklist

- [ ] All OSPF/EIGRP interfaces audited and expected neighbors baselined
- [ ] `passive-interface default` with explicit transit links only
- [ ] HMAC-SHA key-chain authentication on every adjacency
- [ ] OSPFv3 protected with IPsec or authentication trailer
- [ ] Unique keys per area/site stored in a vault with rotation lifetimes
- [ ] TTL security enabled where supported
- [ ] `max-lsa` / `maximum-prefix` and inbound route filters configured
- [ ] Access SVI ACLs drop IP protocols 88 and 89
- [ ] CoPP polices routing protocol traffic
- [ ] Compliance checks fail on non-passive access interfaces
- [ ] Alert on unexpected neighbor-up and auth-mismatch events
- [ ] Playbook covers adjacency reset and key rotation

## 11. References

- Cisco Guide to Harden Cisco IOS Devices (routing protocol security, CoPP)
- Cisco IOS XE configuration guides: OSPFv2 Cryptographic Authentication, EIGRP Named Mode Authentication
- Juniper Junos OS OSPF User Guide — OSPF authentication
- IETF RFC 5709 — OSPFv2 HMAC-SHA Cryptographic Authentication
- IETF RFC 7166 — Supporting Authentication Trailer for OSPFv3
- IETF RFC 5082 — Generalized TTL Security Mechanism (GTSM)
- NSA Network Infrastructure Security Guide
- NIST SP 800-53 Rev. 5 — SC-7 Boundary Protection, SC-8 Transmission Confidentiality and Integrity
