# Volumetric DDoS

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [SYN flood](../10-network/08-syn-flood.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [BGP hijacking](../10-network/12-bgp-hijacking.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [Slowloris / slow DoS](../16-denial-of-service/01-slowloris-slow-dos.md)
> **Standards:** CWE-400 / MITRE ATT&CK T1498, T1498.001 / CAPEC-125

## 1. Summary

A volumetric distributed denial-of-service (DDoS) attack floods a target with traffic from many sources until its bandwidth, network devices or servers are saturated. The goal is outage, not compromise, and modern attacks mix volumetric, protocol and application-layer vectors at rates far beyond what any single site can absorb. The control that matters most is placing public services behind an anycast scrubbing/CDN provider with large capacity, hiding the origin so it cannot be attacked directly, and having a rehearsed runbook with that provider.

## 2. How the attack works

Massive traffic from many sources saturates bandwidth or server resources to deny service.

Botnets or reflectors generate traffic far exceeding the target's capacity; the goal is exhaustion rather than compromise, and attacks increasingly combine volumetric, protocol, and application layers. Volumetric floods (UDP floods, reflection/amplification) fill upstream links so no on-premises device can help once the pipe is full; protocol attacks (SYN floods, fragment floods) exhaust state in firewalls and load balancers; application-layer floods (HTTP request floods) exhaust servers with requests that look legitimate. Attackers frequently shift vectors during an incident and may target origin IPs directly if they can discover them (historic DNS records, mail headers, misconfigured subdomains).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Botnet and reflectors generate traffic"] --> A2["Traffic converges on target prefix or hostname"]
    A2 --> A3["Upstream links and edge devices saturated"]
    A3 --> A4["Origin servers overwhelmed"]
    A4 --> A5["Service outage"]
    C1["Anycast scrubbing or CDN absorbs volume"] -.blocks.-> A2
    C2["RTBH and FlowSpec with upstream ISPs"] -.blocks.-> A3
    C3["Origin accepts only CDN prefixes"] -.blocks.-> A4
    C4["WAF rate-based rules and geo filtering"] -.blocks.-> A4
    C5["Runbook and provider response team"] -.blocks.-> A5
    D1["Detect: DDoSDetected metrics, NetFlow bps and pps baselines"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Public service with finite bandwidth or capacity; attacker with access to a botnet, booter service or reflector population; origin reachable directly or protection capacity insufficient.
- **Assets at risk / impact:** Availability of websites, APIs, DNS, VPN, and anything sharing the same uplinks; revenue loss; collateral damage to co-hosted services; DDoS may also be used as a smokescreen for other intrusions.
- **Affected environments:** On-premises data centres and offices with Internet links, cloud workloads with public IPs, authoritative DNS, gaming and financial services, VPN gateways.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Edge | Anycast scrubbing / CDN (Shield Advanced, Azure DDoS Network Protection, Cloud Armor, Cloudflare, Akamai Prolexic) | Prevent | P1 |
| Origin | Accept traffic only from the CDN (managed prefix lists, Authenticated Origin Pulls) | Prevent | P1 |
| ISP | RTBH (community 65535:666) and FlowSpec agreements | Respond | P2 |
| Application | WAF rate-based rules, geo filtering, bot management | Prevent | P1 |
| Architecture | Auto-scaling and caching to absorb application floods | Prevent | P2 |
| DNS | Authoritative DNS on anycast provider | Prevent | P2 |
| Monitoring | Provider DDoS metrics, NetFlow/sFlow baselines | Detect | P1 |
| Process | Runbook, pre-authorized provider response team | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List all public endpoints (IPs, hostnames, DNS, VPN) and which are protected by a scrubbing/CDN service.
- Find origin exposure: historic DNS records, direct A records, mail and SPF records pointing to origin, subdomains bypassing the CDN.
- Record uplink capacities, ISP contacts and whether RTBH/FlowSpec are contracted.
- Define business tolerance (RTO) per service to decide always-on versus on-demand mitigation.

### Phase 2 — Implement

1. Put public services behind anycast scrubbing/CDN: AWS Shield Advanced on CloudFront/Global Accelerator/ALB, Azure DDoS Network Protection on the VNet, Google Cloud Armor (with Adaptive Protection), or Cloudflare/Akamai Prolexic.

```bash
aws shield create-subscription
aws shield create-protection --name web-cf \
  --resource-arn arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE
aws shield associate-drt-role --role-arn arn:aws:iam::111122223333:role/ShieldDRTAccess
aws shield update-emergency-contact-settings --emergency-contacts \
  EmailAddress=noc@example.com,PhoneNumber=+15555550100
```

2. Hide origins: accept traffic only from the CDN (e.g. AWS managed prefix list `com.amazonaws.global.cloudfront.origin-facing` in the security group, Cloudflare Authenticated Origin Pulls):

```hcl
data "aws_ec2_managed_prefix_list" "cf" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}
resource "aws_security_group_rule" "origin_from_cf" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  prefix_list_ids   = [data.aws_ec2_managed_prefix_list.cf.id]
  security_group_id = aws_security_group.origin.id
}
```

3. Layer WAF rate-based rules and geo filtering:

```json
{
  "Name": "rate-limit-per-ip",
  "Priority": 1,
  "Action": { "Block": {} },
  "Statement": { "RateBasedStatement": { "Limit": 2000, "AggregateKeyType": "IP" } },
  "VisibilityConfig": { "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true, "MetricName": "rateLimitPerIp" }
}
```

4. Azure: enable DDoS Network Protection on VNets hosting public IPs:

```bash
az network ddos-protection create -g rg-net -n ddos-plan
az network vnet update -g rg-net -n vnet-prod \
  --ddos-protection-plan ddos-plan --ddos-protection true
```

5. Agree remotely triggered blackhole (RFC 7999 `BLACKHOLE` community 65535:666) and FlowSpec procedures with upstream ISPs, and document which prefixes may be blackholed.
6. Move authoritative DNS to an anycast provider with DDoS protection; use multiple providers for critical zones if possible.
7. Pre-authorize the provider's response team (e.g. AWS Shield Response Team access) and keep a runbook with contacts and escalation steps.

### Phase 3 — Roll out

- **Pilot:** Put one site behind the CDN in "log/count" WAF mode; validate origin lock-down does not break health checks or admin access.
- **Broad:** Migrate remaining public services; rotate origin IPs after lock-down so historic IPs are useless.
- **Enforce:** Policy-as-code that forbids public origins outside the CDN path; WAF rules switched to block.
- **Compatibility risks:** Rate limits blocking customers behind large NATs or API integrations; geo blocking legitimate travellers; cache rules breaking dynamic pages. **Rollback:** switch WAF rules to Count, revert DNS to previous targets (keep TTLs low during migration).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Provider selection and contract | Security leadership / procurement | M |
| CDN/scrubbing onboarding | Platform engineering | M |
| Origin lock-down and IP rotation | Cloud / network engineering | M |
| WAF rate rules | AppSec / platform | S |
| ISP RTBH/FlowSpec agreements | Network engineering | M |
| Runbook and exercises | SRE / incident management | S |

## 7. Verification and testing

- `aws shield describe-subscription` and `aws shield list-protections` (or `az network ddos-protection show`) confirm coverage.
- Direct requests to origin IPs from outside the CDN fail (connection refused or timeout).
- WAF rule shows in `aws wafv2 get-web-acl` and CloudWatch metric `rateLimitPerIp` receives samples.
- Run provider-approved DDoS simulation exercises only through the provider's authorized testing programme, with change control and ISP notification.
- Tabletop the runbook at least annually, including provider escalation.

## 8. Detection and monitoring

- **Log sources:** CloudWatch `AWS/DDoSProtection`, Azure Monitor DDoS metrics and diagnostic logs, Cloud Armor logs, CDN analytics, NetFlow/sFlow/IPFIX from edge routers, LB and WAF logs.
- **Key signals:** CloudWatch `DDoSDetected`, the Azure "Under DDoS attack or not" metric, Cloud Armor Adaptive Protection alerts, NetFlow/sFlow bps/pps exceeding baseline (e.g. FastNetMon), sudden 5xx or latency rise at the edge.
- **Example detection (CloudWatch alarm, CLI):**

```bash
aws cloudwatch put-metric-alarm --alarm-name ddos-detected-cf \
  --namespace AWS/DDoSProtection --metric-name DDoSDetected \
  --dimensions Name=ResourceArn,Value=arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE \
  --statistic Sum --period 60 --evaluation-periods 1 --threshold 0 \
  --comparison-operator GreaterThanThreshold \
  --alarm-actions arn:aws:sns:us-east-1:111122223333:sec-pager
```

- **Expected false positives:** Marketing campaigns and launches, search-engine crawls, legitimate traffic surges after news coverage.

## 9. Incident response playbook

1. **Triage:** Confirm the attack (provider metrics, NetFlow), identify vectors (UDP, SYN, HTTP), targets and business impact.
2. **Contain:** Engage the provider's response team; enable always-on or stricter mitigation; apply targeted WAF/geo rules; request ISP FlowSpec filters or RTBH for non-critical targeted IPs.
3. **Eradicate:** Close any origin exposure discovered; rotate origin IPs if they were attacked directly.
4. **Recover:** Gradually relax emergency rules while watching error rates; confirm all services healthy; keep heightened monitoring for repeat waves.
5. **Lessons learned:** Review time-to-mitigate, update thresholds and runbook; check for parallel intrusion activity during the event; request cost protection credits where applicable.

## 10. Implementation checklist

- [ ] Public endpoints inventoried with protection status
- [ ] Scrubbing/CDN or cloud DDoS protection enabled for all critical services
- [ ] Origins restricted to CDN prefixes; origin IPs rotated
- [ ] WAF rate-based and geo rules deployed
- [ ] Authoritative DNS on anycast provider
- [ ] RTBH (65535:666) and FlowSpec agreed with ISPs
- [ ] Provider response team pre-authorized and emergency contacts set
- [ ] DDoSDetected and NetFlow baseline alarms paging on-call
- [ ] Runbook written and tabletop exercised
- [ ] Authorized simulation test completed via provider programme

## 11. References

- AWS Best Practices for DDoS Resiliency (whitepaper); AWS Shield Advanced documentation
- Azure DDoS Protection documentation and reference architectures
- Google Cloud Armor documentation (Adaptive Protection)
- CISA, Understanding and Responding to Distributed Denial-of-Service Attacks
- NIST SP 800-189, Resilient Interdomain Traffic Exchange: BGP Security and DDoS Mitigation
- RFC 7999 (BLACKHOLE Community), RFC 8955 (BGP Flow Specification)
- MITRE ATT&CK T1498 Network Denial of Service
