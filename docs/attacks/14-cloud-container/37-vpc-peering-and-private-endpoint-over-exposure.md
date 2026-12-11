# VPC peering and private endpoint over-exposure

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Virtual network and vSwitch attacks](../26-virtualization/07-virtual-network-and-vswitch-attacks.md)
> **Standards:** CWE-668 / CWE-923 / MITRE ATT&CK T1021 / MITRE ATT&CK T1133 / MITRE ATT&CK T1210

## 1. Summary

VPC peering, transit gateways, VNet peering and private-connectivity services (AWS PrivateLink, Azure Private Endpoint/Private Link, GCP Private Service Connect) extend a private network to other networks and accounts without touching the internet. When these connections are too broad — a full-mesh peering that routes an entire CIDR, a transit gateway with a flat route table, or a private endpoint service that accepts connections from any account — a compromise in one environment reaches far more than it should (ATT&CK T1021 remote services, T1210 exploitation of remote services). The control that matters most is treating every private connection as a trust boundary: scope routes and security groups to the minimum, and restrict private-endpoint services to explicitly allowlisted principals.

## 2. How the attack works

Private connectivity is sold as "safe because it is not on the internet," so teams often skip the segmentation they would apply to an internet-facing link. But a peering or endpoint simply changes where the perimeter is: whatever can reach across it inherits that reach. An attacker who lands in a lightly guarded account — a sandbox, a partner environment, a vendor's network on the other side of a PrivateLink — follows the connection into production.

In depth:
- **Over-broad peering and routing.** A VPC peering or transit-gateway attachment that routes the full RFC1918 space, letting any host in the peer reach any host locally; peering is not transitive, but a transit gateway with a shared route table effectively makes it so.
- **Permissive cross-boundary security groups.** Security groups or NSGs that allow the peer's entire CIDR (or `0.0.0.0/0` left over from testing) rather than specific ports and source groups, so segmentation exists on paper only.
- **Open private-endpoint services.** An AWS VPC endpoint service (PrivateLink) with `AcceptanceRequired` off and no allowed-principals list, an Azure Private Link service with auto-approval, or a GCP Private Service Connect service accepting any consumer — exposing an internal service to unintended accounts.
- **Private endpoints bypassing egress controls.** Private endpoints into shared services (storage, databases) that are reachable from segments that should not have data-plane access, bypassing firewalls that only inspect internet egress.
- **Stale and partner connections.** Peerings or endpoints to decommissioned, acquired or partner environments that remain routable long after they are needed, and DNS that resolves private endpoints org-wide.

Why it matters: these links carry lateral movement and data exfiltration that never crosses an inspected internet boundary, so they are under-monitored. Root causes are default-wide route tables, security groups keyed to whole CIDRs, endpoint services without principal allowlists, and no inventory of who is connected to whom.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker compromises low-trust peer or consumer account"] --> B["Follows peering, transit gateway or private endpoint"]
    B --> C["Reaches production hosts across broad routes"]
    C --> D["Lateral movement and data access"]
    D --> E["Exfiltration over private link, uninspected"]
    F["Minimal scoped routes, no flat full-mesh"] -.blocks.-> B
    G["Security groups by source group and port"] -.blocks.-> C
    H["Endpoint service allowed-principals and acceptance"] -.blocks.-> B
    I["Flow log inspection on private links"] -.blocks.-> E
    B --> D1["Alert on new peering or endpoint connection"]
    C --> D2["Flow log alert on cross-segment traffic"]
```

## 4. Threat model

- **Preconditions:** a private connection exists between a lower-trust and a higher-trust network; routes and security groups permit broad reachability across it; endpoint services accept unapproved principals; no monitoring on the private path.
- **Assets at risk / impact:** lateral movement into production, access to databases and internal services, data exfiltration that bypasses internet egress inspection, and blast-radius expansion from any single compromised environment.
- **Affected environments:** AWS VPC peering, Transit Gateway, PrivateLink/VPC endpoint services; Azure VNet peering, Virtual WAN, Private Link/Private Endpoint; GCP VPC Network Peering, Network Connectivity Center, Private Service Connect; hybrid links via Direct Connect/ExpressRoute/Interconnect.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Routing | Scope peering/transit routes to specific subnets, not whole CIDRs | Prevent | P1 |
| Segmentation | Security groups/NSGs by source group and port, not peer CIDR | Prevent | P1 |
| Endpoint | PrivateLink/Private Link services require acceptance and allowed principals | Prevent | P1 |
| Architecture | Hub-and-spoke with inspection, avoid flat full-mesh | Prevent | P2 |
| DNS | Scope private DNS resolution to networks that need the endpoint | Prevent | P2 |
| Lifecycle | Inventory and remove stale/partner peerings and endpoints | Prevent | P2 |
| Egress | Inspect/allowlist traffic over private links where feasible | Detect | P2 |
| Monitoring | Alert on new peerings, endpoint connections and cross-segment flows | Detect | P2 |
| Governance | SCP/policy restricting who can create peerings and endpoint services | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: inventory peerings, transit-gateway attachments and route tables (`aws ec2 describe-vpc-peering-connections`, `describe-transit-gateway-route-tables`); list VPC endpoint services and whether `AcceptanceRequired` is set and principals are allowlisted.
- Review security groups referenced across peerings for whole-CIDR or `0.0.0.0/0` rules.
- Azure: review VNet peerings, `allowForwardedTraffic`/`allowGatewayTransit` settings, and Private Link services with auto-approval.
- GCP: review VPC peerings and Private Service Connect published services and their consumer accept lists.
- Map which private endpoints resolve via org-wide private DNS and which networks can reach them; flag connections to decommissioned or partner environments.

### Phase 2 — Implement

1. **Scope routes.** Replace broad peering routes with specific destination subnets; on transit gateways, use separate route tables per segment (prod, non-prod, shared) and associate attachments so only intended segments route to each other.
2. **Segment with source-group security rules.** Allow only specific ports from specific source security groups / application security groups, never the peer's whole CIDR.

```hcl
resource "aws_security_group_rule" "db_from_app" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.app.id   # not a CIDR
}
```

3. **Lock down endpoint services.** Require acceptance and an explicit allowed-principals list on PrivateLink endpoint services.

```bash
aws ec2 modify-vpc-endpoint-service-configuration \
  --service-id vpce-svc-EXAMPLE --acceptance-required
aws ec2 modify-vpc-endpoint-service-permissions \
  --service-id vpce-svc-EXAMPLE \
  --add-allowed-principals arn:aws:iam::999988887777:root
```

4. **Azure.** Disable auto-approval on Private Link services (require manual connection approval), set VNet peering `allowForwardedTraffic=false` unless needed, and route inter-spoke traffic through a firewalled hub (forced tunneling via UDRs).
5. **GCP.** For Private Service Connect published services, use explicit consumer accept lists rather than auto-accept; keep VPC peerings minimal and avoid exporting custom routes broadly.
6. **Scope private DNS.** Associate private DNS zones / Route 53 resolver rules only with the VPCs/VNets that must reach a given endpoint, so other segments cannot even resolve it.
7. **Governance.** Add an SCP/policy restricting creation of peerings, transit-gateway attachments and endpoint services to a network team, and inventory/expire stale and partner connections.

### Phase 3 — Roll out

- **Pilot:** re-scope one transit-gateway route table and one endpoint service; confirm required flows still work.
- **Broad:** migrate full-mesh peerings to hub-and-spoke with inspection; tighten security groups to source-group references; apply acceptance/allowlists to all endpoint services.
- **Enforce:** policy denies broad routes and open endpoint services; new connections require network-team review; stale connections removed on a schedule.
- **Compatibility risks:** re-scoping routes and security groups can break undocumented dependencies; requiring endpoint acceptance adds a step for consumers. **Rollback:** stage changes behind flow-log observation, keep the previous route table/security-group as a quick revert, and document approved consumer principals.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Route-table segmentation (hub-and-spoke) | Network engineering | L |
| Security-group source-group refactor | Platform / network | M |
| Endpoint-service acceptance and allowlists | Network / cloud security | S |
| Private DNS scoping | Network engineering | S |
| Connection inventory and lifecycle | Cloud platform team | M |
| Detection rules and flow-log analysis | Detection engineering | S |

## 7. Verification and testing

- **Routing:** confirm transit-gateway route tables isolate prod from non-prod; a host in a non-prod spoke cannot route to a prod subnet.
- **Security groups:** audit shows no cross-peering rule using a whole CIDR or `0.0.0.0/0`; rules reference source groups.
- **Endpoint services:** `describe-vpc-endpoint-service-configurations` shows `AcceptanceRequired: true` and an allowed-principals list; a non-allowlisted account cannot connect.
- **DNS:** a VPC not associated with the private zone cannot resolve the endpoint name.
- **Negative test:** from a sandbox peer, attempt to reach a prod database port and confirm it is blocked by routing or security group.
- **Inventory:** no peerings/endpoints to decommissioned or partner environments remain.

## 8. Detection and monitoring

**Log sources:** VPC Flow Logs (AWS), NSG flow logs / VNet flow logs (Azure), VPC Flow Logs (GCP), CloudTrail/Activity/Admin logs for connection changes, DNS resolver query logs.

**Key signals:**
- `CreateVpcPeeringConnection`, `CreateTransitGatewayPeeringAttachment`, `CreateVpcEndpointServiceConfiguration`, or `ModifyVpcEndpointServicePermissions` adding broad principals.
- Flow-log traffic crossing segments that policy says should not communicate (prod to non-prod, partner to internal).
- New endpoint-service connections from accounts outside the allowlist.
- Spikes of data volume over a private link to an unusual peer.

```spl
index=vpcflowlogs action=ACCEPT
  src_cidr="10.20.0.0/16" dst_cidr="10.10.0.0/16"
| stats sum(bytes) AS total count BY src_ip dst_ip dst_port
| where total > 100000000
| sort - total
```
Note: `src_cidr`/`dst_cidr` values above are placeholders for your non-prod and prod ranges.

**Expected false positives:** approved shared-service traffic (logging, DNS, patching) across the hub, legitimate partner integrations, and backup/replication flows.

## 9. Incident response playbook

1. **Triage:** identify the connection involved (peering, transit attachment, endpoint), the source and destination, and whether the source is a lower-trust environment.
2. **Contain:** remove or disable the offending route/attachment, tighten the relevant security group, or revoke the endpoint-service principal; isolate the compromised peer.
3. **Scope:** use flow logs to reconstruct what was reached across the link and how much data moved; check for other over-broad connections.
4. **Eradicate:** re-scope routes and security groups, remove stale connections, and close the entry point in the compromised environment.
5. **Recover:** restore least-privilege connectivity, rotate credentials reachable over the link, and validate production services.
6. **Lessons learned:** add the connection to the inventory with an owner, add flow-log alerting for that segment pair, and tighten governance on new connections.

## 10. Implementation checklist

- [ ] Peering/transit routes scoped to specific subnets, not whole CIDRs
- [ ] Transit gateways use per-segment route tables (prod/non-prod/shared)
- [ ] Cross-connection security groups use source groups and specific ports
- [ ] PrivateLink/Private Link services require acceptance and allowed principals
- [ ] Private DNS zones associated only with networks that need them
- [ ] Hub-and-spoke with inspection instead of flat full-mesh
- [ ] Inventory of all peerings and endpoints with named owners
- [ ] Stale and partner connections removed
- [ ] Flow logs enabled and inspected on private links
- [ ] Alerts on new peerings, endpoint connections and cross-segment flows
- [ ] SCP/policy restricts who can create peerings and endpoint services

## 11. References

- AWS — VPC peering and Transit Gateway routing documentation
- AWS PrivateLink — Controlling access to VPC endpoint services (acceptance and allowed principals)
- Microsoft Learn — Virtual network peering and Azure Private Link service approval
- Google Cloud — VPC Network Peering and Private Service Connect published-service access
- CIS Benchmarks for AWS, Azure and Google Cloud — Networking sections
- MITRE ATT&CK T1021 Remote Services and T1210 Exploitation of Remote Services
- NIST SP 800-53 Rev. 5 — SC-7 Boundary Protection
