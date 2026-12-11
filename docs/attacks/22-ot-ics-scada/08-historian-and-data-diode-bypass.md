# Historian and data diode bypass

> **Category:** OT, ICS & SCADA · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [HMI compromise](../22-ot-ics-scada/03-hmi-compromise.md), [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [SQL injection](../08-web-application/01-sql-injection.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md)
> **Standards:** MITRE ATT&CK for ICS T0886 Remote Services / T0811 Data from Information Repositories / T0882 Theft of Operational Information / IEC 62443-3-3 / NIST SP 800-82 Rev. 3

## 1. Summary

Process historians collect time-series data from controllers and HMIs and are the main reason OT networks talk to IT at all: business users, analytics and cloud platforms all want that data. Because the historian is trusted by both sides, a poorly architected data path turns it into a bridge for lateral movement into OT, and "one-way" designs are frequently undermined by software diodes, return paths, or forgotten bypass links. The control that matters most is a strictly outbound replication design — the OT historian pushes to a replica in the IDMZ, IT only ever queries the replica, and for high-consequence sites the push crosses a hardware-enforced unidirectional gateway with no bypass.

## 2. How the attack works

A typical plant runs a Level 3 historian that polls or receives data from Level 2 servers and controllers. Business users then need reports, so connections get opened from the corporate network — sometimes directly to the OT historian over its client, SQL or OPC interfaces. Each such inbound connection is a conduit into the control network.

In depth:
- **Historian as pivot.** A historian reachable from IT runs a Windows server, a database and vendor services, often with domain trust and shared service accounts. Compromising it from IT (vulnerable service, reused credential, injection in a reporting interface) places the attacker on a host that legitimately talks to OT.
- **Reverse replication paths.** Replication designed as a pull from the DMZ or IT side, or bidirectional synchronization, means the IT-side system initiates sessions into OT — exactly the direction the architecture should forbid.
- **Data diode bypass.** "Diodes" that are really software-configured firewalls, gateways that keep a return channel for protocol acknowledgements, or dual-homed servers and vendor links installed next to a real diode, all quietly restore two-way connectivity. Physical bypasses (a cable patched around the gateway during commissioning) are a recurring audit finding.
- **Write-back features.** Some historian and integration products can write values or setpoints back to OT; if enabled, the analytics path becomes a control path.
- **Data abuse.** Even without a pivot, historian data reveals process design, operating limits and schedules, useful for planning a targeted attack. Tampering with historian data can mislead engineers and regulators.

Why it matters: the historian conduit is usually the largest, most permitted flow across the IT/OT boundary, so attacks blend in. Root causes are convenience-driven inbound rules, unverified "one-way" claims, and lack of periodic boundary verification.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker in corporate IT"] --> B["Reaches historian interface or replica"]
    B --> C["Compromises historian host or service account"]
    C --> D["Uses historian trust to reach OT servers"]
    D --> E["Pivot to HMI, EWS or controllers"]
    A --> X["Finds bypass link around diode"]
    X --> D
    R["IT queries only the IDMZ replica"] -.blocks.-> B
    P["OT historian pushes outbound only"] -.blocks.-> C
    U["Hardware-enforced unidirectional gateway"] -.blocks.-> D
    V["Periodic boundary and walk-down verification"] -.blocks.-> X
    W["Write-back features disabled"] -.blocks.-> E
    D --> D1["NSM alert on any IT or DMZ initiated session into OT"]
```

## 4. Threat model

- **Preconditions:** a network path lets IT or the DMZ initiate sessions to the OT historian or beyond it; or a unidirectional control has a return path or bypass; or the historian shares credentials or domain trust with IT.
- **Assets at risk / impact:** the OT historian and its database, Level 2 servers it polls, process data confidentiality and integrity, and ultimately the HMIs and controllers reachable from the historian; regulatory reporting that depends on historian data.
- **Affected environments:** commercial process historians, SQL-backed time-series stores, OPC DA/UA and MQTT data collectors, cloud IIoT connectors, and unidirectional gateway deployments in power, water, oil and gas, and manufacturing.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | OT historian replicates outbound to an IDMZ replica; IT queries only the replica | Prevent | P1 |
| Architecture | Hardware-enforced unidirectional gateway for high-consequence sites | Prevent | P1 |
| Network | No firewall rule allows IT or IDMZ to initiate into OT for data | Prevent | P1 |
| Identity | Separate OT domain or local accounts; no shared service accounts with IT | Prevent | P1 |
| Application | Disable historian write-back and tag-write features unless engineered and approved | Prevent | P1 |
| Host | Harden historian servers: patching, allowlisting, minimal services, DB least privilege | Prevent | P2 |
| Verification | Periodic diode/boundary verification and physical walk-downs | Detect | P1 |
| Monitoring | NSM alert on reverse-direction sessions and new conduits | Detect | P2 |
| Integrity | Compare replica and source data; protect regulatory data stores | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the actual data flows from controllers to business consumers, including cloud connectors and vendor analytics; mark which side initiates each TCP session.
- Export IT/OT and IDMZ firewall rules; flag any rule whose source is IT or IDMZ and destination is Level 3 or below.
- For each "data diode", determine whether it is hardware-enforced (optical one-way transmitter/receiver) or a software/firewall configuration, and whether any return channel exists.
- Physically inspect boundary racks for patch cables, second NICs and vendor devices bypassing the gateway.
- Check historian product settings for write-back, remote configuration, and the accounts used for replication.

### Phase 2 — Implement

1. **Outbound-only replication.** Configure the OT historian (or a dedicated OT-side collector) to push data to an IDMZ replica historian. Point all IT clients, reports and cloud connectors at the replica.
2. **Firewall intent.** Allow only the OT historian to initiate to the replica on the vendor's replication port; deny everything initiated in the opposite direction and log it.

```text
# IT/OT boundary rule intent (translate to your firewall syntax)
permit  OT-historian        -> IDMZ-replica      tcp/<replication-port>  log
permit  IT-clients          -> IDMZ-replica      tcp/<client-port>       log
deny    IT-any              -> OT-any            any                     log
deny    IDMZ-any            -> OT-any            any                     log   # no pull, no RDP
```

3. **Unidirectional gateway where consequence warrants.** For high-consequence systems, insert a hardware-enforced unidirectional gateway between the OT historian and the replica, using the gateway's proxy agents for the historian protocol. Confirm the product has no return path, and that no separate vendor-management link is required on the OT side.
4. **Separate identity.** Run the OT historian in an OT domain or with local accounts; replication uses a dedicated, non-interactive account with only the rights it needs; no IT domain trust into OT.
5. **Disable write-back.** Turn off tag-write, setpoint-write and remote configuration features on the historian and any IIoT connector; if a write path is required, engineer it as a separate, approved conduit with its own controls.
6. **Harden the replica too.** The IDMZ replica is internet-adjacent: patch it, restrict reporting interfaces, use parameterized queries in custom reports, and keep no credentials to OT on it.

```sql
-- Least-privilege reader role for IT reporting against the replica (SQL Server example)
CREATE ROLE report_reader;
GRANT SELECT ON SCHEMA::reporting TO report_reader;
DENY INSERT, UPDATE, DELETE, ALTER ON SCHEMA::reporting TO report_reader;
DENY EXECUTE ON SCHEMA::dbo TO report_reader;
```

7. **Bypass control.** Label and seal boundary cabling, record approved boundary devices in the asset inventory, and include the boundary in change management so commissioning shortcuts cannot persist.

### Phase 3 — Roll out

- **Pilot:** stand up the replica and point a small group of report users at it while the old path remains; compare data completeness and latency.
- **Broad:** migrate all consumers, then remove inbound rules to the OT historian one at a time with operations aware.
- **Enforce:** install unidirectional gateways at high-consequence sites during a planned outage; schedule semi-annual boundary verification.
- **Compatibility risks:** some products expect bidirectional acknowledgement; buffering or store-and-forward must be configured so data gaps do not affect regulatory reporting. Alarms or setpoints previously managed from IT will stop working — identify these first. **Rollback:** keep removed rules documented and disabled (not deleted) for one cycle; historian buffering covers short replication outages.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Data flow and initiation-direction mapping | OT security / OT network | M |
| IDMZ replica historian | OT applications / historian admin | M |
| Firewall rule clean-up | OT network team | S |
| Unidirectional gateway procurement and install | OT network with operations | L |
| Identity separation and write-back disable | OT applications / IAM | M |
| Boundary verification program | OT security / internal audit | S |

## 7. Verification and testing

- **Direction test:** from an IT host and from the IDMZ replica, attempt (authorized, in scope) TCP connections to the OT historian and Level 2 hosts; all must fail and be logged as denies.
- **Gateway verification:** review the vendor's assurance documentation (for example third-party certification) and confirm with NSM on the OT side that no packets arrive from the replica side.
- **Walk-down:** physical inspection finds no cables, NICs or wireless devices bypassing the boundary; results are signed off.
- **Configuration:** historian settings export confirms write-back is disabled; replication account cannot log on interactively.
- **Data integrity:** a periodic job compares sample tags between source and replica and flags divergence.

## 8. Detection and monitoring

**Log sources:** boundary firewall logs, OT NSM / Zeek `conn.log` on the OT side of the boundary, historian audit logs (configuration changes, tag writes), Windows logs on historian servers, unidirectional gateway health logs.

**Key signals:**
- Any session initiated from IT or IDMZ addresses into OT, even if denied.
- New protocols or ports on the historian conduit, or a change in replication volume or direction.
- Interactive logons to the OT historian by accounts other than OT administrators; tag-write events on the historian.

```kql
// Placeholder table: OtNsmConn_CL, populated from Zeek conn.log on the OT side
let ot_nets = dynamic(["10.20.0.0/16"]);        // placeholder OT ranges
let idmz_it_nets = dynamic(["10.10.0.0/16", "172.16.0.0/12"]); // placeholder
OtNsmConn_CL
| where ipv4_is_in_any_range(id_resp_h, ot_nets)
| where ipv4_is_in_any_range(id_orig_h, idmz_it_nets)
| summarize sessions = count(), ports = make_set(id_resp_p) by id_orig_h, id_resp_h
```

**Expected false positives:** approved maintenance conduits routed through the jump host (allowlist those source addresses explicitly), monitoring probes, and time synchronization if it is mis-architected (fix rather than suppress).

## 9. Incident response playbook

1. **Triage:** confirm whether the reverse-direction session or bypass is real; identify the source host and what it reached in OT.
2. **Contain:** block the conduit at the boundary firewall or physically disconnect the bypass; historian buffering keeps OT running without the IT link. Do not shut down the OT historian without operations agreement.
3. **Scope:** review historian and Level 2 server logs for logons, new services and tag writes; check the IT-side source for compromise.
4. **Eradicate:** rebuild compromised historian or replica servers; rotate replication and service account credentials; remove any write-back configuration.
5. **Recover:** restore replication outbound only; backfill data from OT buffers; validate regulatory data completeness.
6. **Lessons learned:** add the bypass type to the walk-down checklist and update the data-flow diagram and change process.

## 10. Implementation checklist

- [ ] Data-flow map with session initiation direction for every IT/OT flow
- [ ] IDMZ replica historian serving all IT and cloud consumers
- [ ] No IT or IDMZ initiated rules into OT
- [ ] Hardware-enforced unidirectional gateway at high-consequence sites
- [ ] OT historian uses separate identity, no IT domain trust
- [ ] Historian and connector write-back disabled or separately engineered
- [ ] Replica hardened, reporting uses least-privilege read role
- [ ] Boundary cabling labelled and walk-downs scheduled
- [ ] NSM alert on any reverse-direction session
- [ ] Source and replica data integrity comparison in place
- [ ] IR playbook relies on historian buffering during isolation

## 11. References

- NIST SP 800-82 Rev. 3 — Guide to Operational Technology (OT) Security
- ISA/IEC 62443-3-2 — Security risk assessment for system design (zones and conduits)
- ISA/IEC 62443-3-3 — System security requirements and security levels
- CISA guidance on layering network security through segmentation and on IDMZ design
- NERC CIP-005 — Electronic Security Perimeters (bulk electric system)
- MITRE ATT&CK for ICS — T0886 Remote Services, T0811 Data from Information Repositories
- Unidirectional gateway vendor assurance documentation and certification reports
