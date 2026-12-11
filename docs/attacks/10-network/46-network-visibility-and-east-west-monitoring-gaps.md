# Network visibility and east-west monitoring gaps

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md), [Network pivoting and port forwarding through compromised hosts](../10-network/30-network-pivoting-and-port-forwarding-through-compromised-hos.md), [QUIC and HTTP-3 visibility gaps](../10-network/39-quic-and-http-3-visibility-gaps.md), [DNS tunneling](../10-network/04-dns-tunneling.md)
> **Standards:** CWE-778 / NIST SP 800-53 SI-4, AU-12 / CIS Controls v8 13.3, 13.6

## 1. Summary

Many organizations watch traffic only at the internet edge (north-south) and have little or no telemetry for traffic between internal hosts (east-west): server to server, workstation to workstation, VM to VM on the same hypervisor, or between cloud subnets. Most of an intrusion after initial access — discovery, credential relay, lateral movement, staging — happens east-west, so those stages go unseen and responders cannot reconstruct them later. General logging failures are covered in [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md); this document focuses on network telemetry coverage. The control that matters most is a documented visibility map with flow logs on every internal routing point and cloud network, plus packet-level sensors at the high-value internal choke points, with health monitoring so gaps are noticed.

## 2. How the attack works

This is a defensive gap that attackers exploit, often without knowing it exists.

In depth:
- **Perimeter-only sensors.** IDS, NDR and proxy inspection sit at the internet edge. Once inside, an attacker's internal scanning, SMB and RDP lateral movement, Kerberos and LDAP abuse, and data staging never cross a sensor.
- **No flow telemetry.** Core and distribution switches do not export NetFlow/IPFIX; cloud VPCs and VNets have flow logs disabled or only on some subnets; firewall logs record only denies.
- **Virtualization blind spots.** Traffic between VMs on the same host, or between containers on the same node, never touches a physical switch, so a physical SPAN or tap never sees it.
- **Sensor capacity and placement.** SPAN ports oversubscribe and drop packets silently; packet brokers filter more than intended; a new data center hall or cloud region is added without sensors; sensors fail and nobody notices for weeks.
- **Encryption and new protocols.** Internal TLS, SMB encryption and QUIC reduce payload visibility; without metadata (JA3/JA4-style fingerprints, certificate data, flow records) and endpoint telemetry to compensate, the network view becomes empty.
- **DNS blindness.** Internal DNS queries are not logged, removing one of the best sources for detecting malware callbacks and tunneling.
- **No baseline.** Even with data, there is no record of which hosts normally talk to which, so unusual fan-out or new admin protocols cannot be recognized.

Why it matters: dwell time grows, lateral movement is discovered only when ransomware detonates, and forensic scoping must rely on host artefacts that the attacker may have erased.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial foothold on one host"] --> B["Internal discovery scanning"]
    B --> C["Lateral movement over SMB, RDP, WinRM"]
    C --> D["Staging and internal data collection"]
    D --> E["Exfiltration at the edge"]
    V1["Flow logs on all internal L3 points and cloud networks"] -.detects.-> B
    V2["Packet sensors at data center and AD choke points"] -.detects.-> C
    V3["Virtual taps or host-based sensors for VM to VM"] -.detects.-> C
    V4["Internal DNS query logging"] -.detects.-> D
    V5["Edge NDR and proxy"] -.detects.-> E
    H1["Sensor health: drops, silence, coverage map"] -.blocks.-> V2
    C --> D1["Alert: new host fan-out on admin ports"]
```

## 4. Threat model

- **Preconditions:** network monitoring limited to the perimeter; no flow export inside; cloud flow logs off; no internal DNS logs; sensors unmonitored for health.
- **Assets at risk / impact:** the ability to detect and scope intrusions; longer dwell time; incomplete incident scoping and notification decisions; compliance gaps for monitoring requirements.
- **Affected environments:** campus and data center networks, virtualized clusters, public cloud VPCs/VNets, Kubernetes clusters, OT networks, branch sites connected by SD-WAN.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Visibility map: every segment, its telemetry sources and owner | Prevent | P1 |
| Flow | NetFlow/IPFIX on core, distribution and data center routing points | Detect | P1 |
| Cloud | VPC/VNet flow logs on all networks, centralized | Detect | P1 |
| Packet | NDR/IDS sensors (for example Zeek, Suricata) at data center, AD and crown-jewel choke points | Detect | P2 |
| Virtual | Cloud traffic mirroring or host-based network sensors for VM-to-VM traffic | Detect | P2 |
| DNS | Internal resolver query logging | Detect | P1 |
| Endpoint | EDR network events to complement encrypted traffic | Detect | P1 |
| Health | Sensor drop, throughput and silence monitoring | Detect | P1 |
| Analytics | Baselines and detections for internal fan-out and new admin protocol use | Detect | P2 |
| Retention | Flow and metadata retained long enough to cover typical dwell time | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the visibility map: for every site, data center zone, virtualization cluster and cloud network, record which telemetry exists (flow, packet, DNS, firewall, EDR) and where it lands.
- Identify the crown-jewel paths (domain controllers, identity systems, databases, backup infrastructure, hypervisor management) and check whether traffic to them is observed.
- Check cloud accounts for networks without flow logs; check switches and routers for flow export configuration.
- Review sensor statistics for packet loss and for interfaces that are oversubscribed.
- Use tabletop or purple-team results: which lateral-movement steps produced no network evidence?

### Phase 2 — Implement

1. **Flow export everywhere you route.** Configure Flexible NetFlow or IPFIX on core and distribution layers and data center gateways, exporting to a collector or SIEM:

```text
flow record FR-V4
 match ipv4 source address
 match ipv4 destination address
 match transport source-port
 match transport destination-port
 match ipv4 protocol
 collect counter bytes long
 collect counter packets long
 collect timestamp absolute first
 collect timestamp absolute last
flow exporter EXP-COLLECTOR
 destination 10.50.0.20
 transport udp 4739
 export-protocol ipfix
flow monitor FM-V4
 record FR-V4
 exporter EXP-COLLECTOR
interface Vlan100
 ip flow monitor FM-V4 input
```

2. **Cloud flow logs on every network** through organization-level automation, with central storage:

```hcl
resource "aws_flow_log" "vpc_all" {
  for_each                 = toset(var.vpc_ids)
  vpc_id                   = each.value
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = var.central_flow_log_bucket_arn
  max_aggregation_interval = 60
}
```

   In Azure, use virtual network flow logs (NSG flow logs are being retired); in Google Cloud, enable VPC Flow Logs per subnet with an appropriate sampling rate.
3. **Packet sensors at choke points.** Place Zeek and Suricata (or a commercial NDR) on taps or packet-broker outputs in front of domain controllers, database and backup zones and inter-zone firewalls; size them for peak throughput.
4. **Virtual traffic.** Use cloud traffic mirroring (AWS VPC Traffic Mirroring, Google Cloud Packet Mirroring) for high-value workloads, hypervisor distributed-switch port mirroring, or host-based sensors and EDR network telemetry where mirroring is impractical. For Kubernetes, use CNI flow logs (see the [east-west cluster segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md) document).
5. **Internal DNS logging.** Enable query logging on internal resolvers (Windows DNS Server analytical event logging, BIND `querylog`, cloud resolver query logs such as Route 53 Resolver query logging) and forward to the SIEM.
6. **Health monitoring.** Alert on sensor packet loss and on any telemetry source going silent:

```bash
# Zeek: report capture loss above 1 percent in the last log rotation
zeek-cut ts peer percent_lost < /opt/zeek/logs/current/capture_loss.log |
  awk '$3 > 1.0 {print "capture loss", $2, $3 "%"}'
# Suricata: kernel drops from stats (eve.json stats events)
jq -r 'select(.event_type=="stats") | .stats.capture.kernel_drops' \
  /var/log/suricata/eve.json | tail -1
```

7. **Retention.** Keep flow and network metadata for at least the period your incident history suggests attackers dwell (commonly 90 days hot, longer in cheaper storage).

### Phase 3 — Roll out

- **Pilot:** one data center zone and one cloud account end to end: flow, packet sensor, DNS logs, health alerts and two east-west detections.
- **Broad:** extend by priority (identity and backup zones first, then server zones, then campus); add flow logs via organization-wide policy for all cloud accounts.
- **Enforce:** new segments, sites and cloud networks require telemetry before go-live (part of the network change checklist); visibility map reviewed quarterly.
- **Compatibility risks:** flow export CPU load on older devices (use sampling), SPAN oversubscription, cloud log storage cost, privacy rules for packet capture in some jurisdictions. **Rollback:** reduce sampling rates or packet-capture scope rather than disabling telemetry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Visibility map and gap analysis | Security architecture | M |
| Flow export on network devices | Network engineering | M |
| Cloud flow logs via policy | Cloud platform team | S |
| Packet sensors and taps | Network security / NDR team | L |
| DNS query logging | Infrastructure / DNS team | S |
| Health monitoring and east-west detections | SOC / detection engineering | M |

## 7. Verification and testing

- **Coverage:** the visibility map shows a telemetry source for every segment; any gap has an owner and date.
- **Flow:** `show flow monitor FM-V4 statistics` (or the platform equivalent) shows records exported; the collector receives flows from every configured device.
- **Cloud:** an organization-wide query of VPC/VNet flow log configuration returns no networks without logs.
- **End-to-end:** in an authorized test, generate benign east-west connections (for example an SMB connection between two test servers in different zones) and confirm the flow, sensor log and DNS query all appear in the SIEM within the expected latency.
- **Detection:** purple-team exercises of internal discovery and lateral movement produce alerts, not just raw data.
- **Health:** stopping a test sensor or exporter raises a silence alert within the defined threshold.

## 8. Detection and monitoring

**Log sources:** NetFlow/IPFIX collector, cloud flow logs, Zeek (`conn.log`, `dns.log`, `smb_files.log`, `dce_rpc.log`, `capture_loss.log`), Suricata `eve.json`, internal DNS logs, EDR network events, SIEM ingestion health metrics.

**Key signals:**
- A host connecting to many internal hosts on admin and file ports (445, 3389, 5985/5986, 135, 22) when it has no such baseline.
- Workstation-to-workstation SMB or RDP; new paths to domain controllers or backup servers.
- Large internal transfers to a single staging host.
- A telemetry source, sensor or exporter that stops sending data.

```spl
index=netflow earliest=-1h
  (dest_port=445 OR dest_port=3389 OR dest_port=5985 OR dest_port=5986 OR dest_port=135)
  src_zone="user" dest_zone IN ("user","server")
| stats dc(dest_ip) AS targets values(dest_port) AS ports BY src_ip
| where targets > 20
| lookup admin_hosts ip AS src_ip OUTPUT role
| where isnull(role)
```

`index=netflow`, the zone fields and the `admin_hosts` lookup are placeholders for your own data model. Pair this with a silence alert on each telemetry source (no events for longer than its normal interval).

**Expected false positives:** vulnerability scanners, IT management and inventory servers, backup and patch distribution systems, domain controllers replicating. Maintain these in the admin-host lookup with owners.

## 9. Incident response playbook

1. **Triage:** when an alert or incident arrives, check the visibility map to know which telemetry should exist for the affected segments and what is missing.
2. **Contain:** contain affected hosts through EDR or switch/firewall controls; where no network telemetry existed, deploy temporary capture (tap, mirror session or cloud traffic mirroring) on the affected segment immediately.
3. **Scope:** use flow records and DNS logs to list every internal peer of the compromised hosts during the incident window; expand containment to newly identified hosts.
4. **Eradicate:** remove attacker access on all identified hosts; close the visibility gap that hid the activity before declaring eradication complete.
5. **Recover:** restore services with sensors and flow logs in place; monitor the affected segments with heightened detection for a defined period.
6. **Lessons learned:** record which stages lacked evidence, update the visibility map, and add the missing source and detection to the roadmap with a date.

## 10. Implementation checklist

- [ ] Visibility map documents telemetry per segment with owners
- [ ] Flow export on core, distribution and data center routing points
- [ ] Flow logs enabled on all cloud networks through policy
- [ ] Packet sensors at identity, database, backup and inter-zone choke points
- [ ] VM-to-VM and container traffic covered by mirroring or host sensors
- [ ] Internal DNS query logging forwarded to the SIEM
- [ ] EDR network telemetry collected
- [ ] Sensor drop and telemetry silence alerts active
- [ ] East-west fan-out and admin-protocol detections tested
- [ ] Retention covers typical dwell time
- [ ] New segments require telemetry before go-live
- [ ] Purple-team exercise validates east-west detection annually

## 11. References

- NIST SP 800-53 Rev. 5 — SI-4 System Monitoring and AU-12 Audit Record Generation
- NIST SP 800-92 — Guide to Computer Security Log Management
- CIS Controls v8 — Safeguards 13.3 Deploy a Network Intrusion Detection Solution and 13.6 Collect Network Traffic Flow Logs
- RFC 7011 — IP Flow Information Export (IPFIX) Protocol
- AWS documentation: VPC Flow Logs and VPC Traffic Mirroring; Azure documentation: virtual network flow logs; Google Cloud documentation: VPC Flow Logs and Packet Mirroring
- Zeek and Suricata documentation: deployment, capture loss and statistics
- CISA and partner guidance on SIEM and SOAR implementation and on network visibility for detecting lateral movement
