# Overly permissive security groups and firewall rules

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed RDP](../10-network/17-exposed-rdp.md), [SSH weak configuration](../10-network/21-ssh-weak-configuration.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md), [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [VPC peering and private endpoint over-exposure](../14-cloud-container/37-vpc-peering-and-private-endpoint-over-exposure.md)
> **Standards:** CWE-284 / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / T1133 (External Remote Services) / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Cloud network filters (AWS security groups and network ACLs, Azure network security groups, Google Cloud VPC firewall rules) decide which sources can reach each workload. Rules that admit `0.0.0.0/0` or `::/0` on management and data ports, "allow all" rules left from troubleshooting, and broad internal rules turn every software flaw or weak password on those hosts into an internet-reachable one. The control that matters most is a centrally enforced baseline: no inbound internet access except through designated load balancers, with management access replaced by identity-aware proxies, and organization-level policies that deny or auto-remediate violating rules.

## 2. How the attack works

Cloud firewalls are attached per instance, interface or network and are edited by API, so they drift quickly. Each team can open a port in seconds, and nothing forces the rule to be removed later.

In depth:
- **Internet-wide management ports.** SSH (22), RDP (3389), WinRM (5985/5986), and database or cache ports open to `0.0.0.0/0` or `::/0`. IPv6 rules are often forgotten when IPv4 is tightened.
- **"Allow all" rules.** All protocols and all ports from anywhere, typically added to debug a connectivity problem and never removed.
- **Overly wide internal rules.** Security groups referencing the whole VPC CIDR, Azure `VirtualNetwork` service tag, or GCP rules targeting every instance in the network, which gives a compromised host lateral reach to everything (see [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)).
- **Defaults and shadowed rules.** Default security groups that allow intra-group traffic and get attached by accident; GCP default networks with `default-allow-ssh` and `default-allow-rdp`; NSG priorities that let a broad allow win over a specific deny.
- **Outbound openness.** Unrestricted egress lets compromised workloads reach command-and-control and exfiltrate data, and hides abuse such as cryptomining.

Internet scanners find newly opened ports within minutes, then run password spraying, exploit public CVEs in exposed services, or abuse unauthenticated admin panels. It matters because the firewall rule is frequently the only control between the internet and an unpatched or default-configured service. This page covers generic network rules; database-specific public endpoints are in [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Scanner sweeps cloud IP ranges"] --> B["Finds port open to any source"]
    B --> C["Reaches management or data service"]
    C --> D["Brute force or exploit of exposed service"]
    D --> E["Host compromise"]
    E --> F["Lateral movement via wide internal rules"]
    G1["Org policy: deny 0.0.0.0/0 on admin ports"] -.blocks.-> B
    G2["No public IPs, ingress only via load balancer"] -.blocks.-> B
    G3["IAP, SSM Session Manager, Azure Bastion for admin access"] -.blocks.-> C
    G4["Security-group references and microsegmentation"] -.blocks.-> F
    G5["Egress allowlists and NAT with filtering"] -.blocks.-> E
    B --> D1["Config or Policy noncompliance alert"]
    D --> D2["Flow logs show inbound sweeps and logins"]
```

## 4. Threat model

- **Preconditions:** a workload has a public IP or sits behind a path that forwards traffic; a rule admits untrusted sources to a listening service; the service has a weakness (weak auth, unpatched software, no auth).
- **Assets at risk / impact:** hosts and data on them, credentials and instance roles reachable from compromised hosts, the rest of the network via lateral movement, cost from abuse (cryptomining).
- **Affected environments:** AWS VPC security groups, network ACLs and Network Firewall; Azure NSGs, application security groups and Azure Firewall; Google Cloud VPC firewall rules, hierarchical firewall policies and Cloud NGFW; Kubernetes node pools and load balancers created by controllers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | AWS Firewall Manager security group policies; Azure Policy deny on NSG rules; GCP hierarchical firewall policies at org/folder | Prevent | P1 |
| Network | No public IPs on instances (GCP `compute.vmExternalIpAccess`, Azure Policy, VPC Block Public Access) | Prevent | P1 |
| Access | Replace SSH/RDP exposure with SSM Session Manager, Azure Bastion / JIT, IAP TCP forwarding | Prevent | P1 |
| Rules | Source = security group / ASG / service account tag, not CIDRs, for internal traffic | Prevent | P2 |
| Rules | Default security groups closed; GCP default network deleted | Prevent | P2 |
| Egress | Egress allowlists via firewall or proxy | Prevent | P2 |
| IaC | Checkov / tfsec / policy-as-code gate on rule changes | Prevent | P1 |
| Monitoring | Config rules, Defender for Cloud, Security Command Center; VPC / NSG flow logs | Detect | P1 |
| Response | Auto-remediation that revokes violating rules | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all rules with sources of `0.0.0.0/0` or `::/0` (AWS `describe-security-groups`, Azure Resource Graph on `Microsoft.Network/networkSecurityGroups`, `gcloud compute firewall-rules list --filter="sourceRanges:0.0.0.0/0"`).
- Rank by port: management (22, 3389, 5985/5986), databases and caches, admin UIs, then everything else.
- Identify instances with public IPs and whether traffic actually arrives (flow logs over 30 days) to separate live dependencies from dead rules.
- Find default security groups in use and GCP projects still carrying the default network.
- Review egress: which subnets reach the internet directly and what destinations they actually use.

### Phase 2 — Implement

1. **Remove internet-wide admin access** and move operators to SSM Session Manager, Azure Bastion with JIT, or IAP TCP forwarding.

```bash
# AWS: revoke SSH from anywhere on a group
aws ec2 revoke-security-group-ingress --group-id sg-0abc1234 \
  --ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]'
# GCP: allow SSH only from the IAP range to tagged instances
gcloud compute firewall-rules create allow-iap-ssh --network=app-vpc \
  --direction=INGRESS --action=ALLOW --rules=tcp:22 \
  --source-ranges=35.235.240.0/20 --target-tags=iap-ssh
gcloud compute firewall-rules delete default-allow-ssh default-allow-rdp
```

2. **Reference identities, not CIDRs**, for tier-to-tier traffic.

```hcl
resource "aws_security_group_rule" "db_from_app" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.app.id
  description              = "App tier to Postgres only"
}
```

3. **Close default security groups** (no inbound or outbound rules) so accidental attachment grants nothing; AWS Config rule `vpc-default-security-group-closed` checks this.
4. **Org-level enforcement.**
   - AWS: Firewall Manager "content audit" security group policies that flag or remediate rules allowing `0.0.0.0/0` on non-approved ports; Config rules `restricted-ssh`, `restricted-common-ports`, `vpc-sg-open-only-to-authorized-ports`; consider VPC Block Public Access for VPCs that must never be internet-reachable.
   - Azure: Azure Policy with `Deny` effect on NSG rules whose source is `*`, `Internet` or `0.0.0.0/0` on management ports; Defender for Cloud just-in-time VM access.
   - GCP: hierarchical firewall policy at the organization that denies admin ports from the internet before VPC rules evaluate, plus `compute.vmExternalIpAccess` allowlist.

```bash
gcloud compute firewall-policies rules create 1000 \
  --firewall-policy=org-baseline --organization=ORG_ID \
  --direction=INGRESS --action=deny --layer4-configs=tcp:22,tcp:3389 \
  --src-ip-ranges=0.0.0.0/0 --description="No internet admin ports"
```

5. **Policy-as-code in CI.** Fail merges that add open ingress (Checkov `CKV_AWS_24` SSH, `CKV_AWS_25` RDP; tfsec/Trivy equivalents; OPA/Conftest for custom ports).
6. **Egress control.** Route outbound through AWS Network Firewall, Azure Firewall or Cloud NGFW / Secure Web Proxy with domain allowlists for sensitive tiers.
7. **Flow logs.** Enable VPC Flow Logs, NSG/VNet flow logs and GCP firewall rules logging on internet-facing rules for verification and investigation.

### Phase 3 — Roll out

- **Pilot:** apply guardrails in audit mode (Firewall Manager audit, Azure Policy `Audit`, hierarchical policy with `goto_next` logging) to measure impact for 2–4 weeks.
- **Broad:** remove dead rules first (no flow-log hits), then migrate admin access to proxies team by team.
- **Enforce:** switch to `Deny` and auto-remediation; production changes only via IaC.
- **Compatibility risks:** vendor appliances and partners that connect by IP, health checks from provider ranges, legacy scripts relying on SSH from laptops. **Rollback:** rule changes are instant to revert; keep a ticketed, time-boxed exception path scoped to specific source IPs.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Rule inventory and flow-log analysis | Cloud network engineer | M |
| Admin access migration to proxies | Platform / operations | M |
| Org policies, Firewall Manager, hierarchical rules | Cloud platform team | M |
| CI policy-as-code checks | DevOps | S |
| Detection and auto-remediation | Security operations | S |

## 7. Verification and testing

- No security group, NSG or firewall rule allows `0.0.0.0/0` or `::/0` to 22, 3389 or database ports: Config rules `restricted-ssh` and `restricted-common-ports` compliant; Azure Policy compliance 100%; Security Command Center shows no `OPEN_SSH_PORT` or `OPEN_RDP_PORT` findings.
- Default security groups have zero rules (`aws ec2 describe-security-groups --filters Name=group-name,Values=default`).
- Attempting to create a violating rule in a test project or subscription is denied by policy.
- CI: a test Terraform module with an open SSH rule fails the pipeline.
- Authorized, in-scope external scan of your own public IP ranges shows only the intended listener ports (443 on load balancers).

## 8. Detection and monitoring

- **Log sources:** CloudTrail EC2 API events, Azure Activity log, GCP Admin Activity logs for `compute.firewalls.*`, VPC/NSG flow logs, GuardDuty, Defender for Cloud, Security Command Center.
- **Key signals:** `AuthorizeSecurityGroupIngress` or `ModifySecurityGroupRules` with an any-source CIDR; NSG `securityRules/write` with source `*` or `Internet`; GCP `v1.compute.firewalls.insert` or `patch` with `0.0.0.0/0`; flow logs showing accepted inbound connections to admin ports from many sources.

```yaml
title: Security group opened to the internet
logsource: { product: aws, service: cloudtrail }
detection:
  selection:
    eventSource: ec2.amazonaws.com
    eventName:
      - AuthorizeSecurityGroupIngress
      - ModifySecurityGroupRules
  open_any:
    - requestParameters|contains: '0.0.0.0/0'
    - requestParameters|contains: '::/0'
  condition: selection and open_any
falsepositives:
  - Rules for public load balancers on 80 and 443 created by IaC
level: medium
```

- **Expected false positives:** public web tiers on 80/443 and provider-managed load balancer rules; filter by port and by the deployment role.

## 9. Incident response playbook

1. **Triage:** identify the rule, who created it and when; use flow logs to see which sources connected during the exposure window.
2. **Contain:** revoke the rule or apply a deny at the hierarchical/NACL layer; isolate any host showing successful logins from unknown sources.
3. **Eradicate:** investigate exposed hosts for compromise (auth logs, new users, persistence), rebuild from trusted images where in doubt, patch the exposed service.
4. **Recover:** restore service through the approved path (load balancer or proxy); rotate credentials used on the exposed hosts and their instance roles.
5. **Lessons learned:** record why the rule was opened and provide a safe alternative; tighten the guardrail from audit to deny.

## 10. Implementation checklist

- [ ] Inventory of any-source rules ranked by port and flow-log usage
- [ ] SSH, RDP and WinRM closed to the internet; admin via SSM, Bastion/JIT or IAP
- [ ] IPv6 `::/0` rules reviewed alongside IPv4
- [ ] Tier-to-tier rules reference security groups, ASGs or service accounts
- [ ] Default security groups closed; GCP default networks removed
- [ ] Firewall Manager, Azure Policy and hierarchical firewall policies enforce baseline
- [ ] Public IPs restricted by org policy
- [ ] Egress allowlists on sensitive tiers
- [ ] CI blocks open-ingress IaC changes
- [ ] Flow logs enabled on internet-facing networks
- [ ] Alerts on any-source rule creation tested
- [ ] Exception process is time-boxed and ticketed

## 11. References

- AWS Firewall Manager — Security group policies
- AWS Config managed rules — `restricted-ssh`, `restricted-common-ports`, `vpc-default-security-group-closed`
- Microsoft Learn — Network security groups overview; Defender for Cloud just-in-time VM access
- Google Cloud — Hierarchical firewall policies; Using IAP for TCP forwarding
- CIS AWS, Azure and Google Cloud Foundations Benchmarks — Networking sections
- NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy
- NIST SP 800-53 Rev. 5 — SC-7 Boundary Protection
