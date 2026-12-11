# Data exfiltration

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** Critical · **Related:** [DNS tunneling](../10-network/04-dns-tunneling.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Insider threat](../17-other/03-insider-threat.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [Spyware](../11-malware-endpoint/06-spyware.md)
> **Standards:** CWE-200 / MITRE ATT&CK TA0010 Exfiltration — T1048 (Exfiltration Over Alternative Protocol), T1567.002 (Exfiltration to Cloud Storage), T1041 (Exfiltration Over C2 Channel), T1071.004 (Application Layer Protocol: DNS), T1560 (Archive Collected Data), T1074 (Data Staged)

## 1. Summary
Data exfiltration is the final stage of most breaches and of double-extortion ransomware: after collecting and staging data, the attacker moves it out over channels that blend into normal traffic — HTTPS to cloud storage, DNS queries, or an existing C2 channel. Because the destination and protocol often look legitimate, prevention relies on limiting where data can go and who can touch it. The most important control is default-deny egress (authenticated proxy with a domain allowlist, internal-only DNS, cloud data perimeters), backed by DLP and volume/destination anomaly detection.

## 2. How the attack works
Stolen data is moved out of the environment over covert or permitted channels.

Attackers tunnel data via DNS, HTTPS to cloud storage, or encrypted channels that blend with normal traffic; staging and compression precede the transfer. A typical sequence: discover and collect sensitive data (file shares, databases, cloud buckets, SaaS), stage it on one host, compress and often encrypt it into archives, then transfer it — in bulk at night, or slowly to stay under thresholds. Common channels are personal or attacker-controlled cloud storage and file-sharing services, legitimate sync tools, direct HTTPS uploads, DNS queries encoding data in subdomains, and copying between cloud accounts (e.g. snapshot sharing or cross-account bucket copy). Insiders may use email, removable media or personal SaaS accounts.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker or insider accesses sensitive data"] --> A2["Collects and stages data on one host"]
    A2 --> A3["Compresses and encrypts archives"]
    A3 --> A4["Transfers out - HTTPS cloud storage, DNS, C2"]
    A4 --> A5["Data published or used for extortion"]
    C1["Least-privilege access, CMK encryption with logged key use"] -.blocks.-> A1
    C2["DLP on endpoints, email, SaaS - CASB"] -.blocks.-> A3
    C3["Default-deny egress via authenticated proxy allowlist"] -.blocks.-> A4
    C4["Internal-only DNS, RPZ / protective DNS"] -.blocks.-> A4
    C5["VPC endpoint policies, VPC Service Controls, Private Endpoints"] -.blocks.-> A4
    D1["Outbound volume and new-destination anomalies"] -.detects.-> A4
    D2["High-entropy DNS, GuardDuty exfiltration, DLP matches"] -.detects.-> A4
    D3["Bulk access and archive creation on servers"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** attacker (external or insider) has access to sensitive data; outbound network paths to arbitrary destinations exist; monitoring cannot distinguish the transfer from normal traffic.
- **Assets at risk / impact:** PII, PHI, payment data, intellectual property, credentials, customer data; regulatory penalties, extortion, reputational damage.
- **Affected environments:** on-premises networks, endpoints, cloud accounts (AWS, Azure, GCP), SaaS (M365, Google Workspace, Salesforce), email.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Default-deny egress; authenticated proxy with domain allowlist | Prevent | P1 |
| DNS | Block direct outbound DNS (53/853) except internal resolvers; RPZ / protective DNS | Prevent | P1 |
| Cloud | VPC endpoint policies (`aws:ResourceAccount`), VPC Service Controls, Private Endpoints | Prevent | P1 |
| Data | Classification and DLP (Purview, Sensitive Data Protection, Macie); CASB | Prevent | P2 |
| Data | Customer-managed keys with logged key use; least-privilege access | Prevent | P2 |
| Endpoint | Removable media control; EDR | Prevent | P2 |
| Monitoring | Flow-log volume/destination anomalies; DNS entropy; GuardDuty | Detect | P1 |
| Response | Exfiltration IR runbook with legal/notification steps | Respond | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Map where sensitive data lives (data discovery scans with Macie, Purview, Sensitive Data Protection) and who can access it.
- Enumerate egress paths: security groups/NACLs with `0.0.0.0/0` outbound, NAT gateways, direct internet breakouts, hosts able to query external DNS directly.
- Baseline normal outbound volumes and destinations per segment from flow logs.
- Review cloud resource policies for cross-account sharing (snapshots, AMIs, buckets).

### Phase 2 — Implement
1. Default-deny egress: route outbound traffic through an authenticated proxy with a domain allowlist; block direct outbound DNS (port 53/853) except from internal resolvers, and apply DNS RPZ / protective DNS.
```bash
# Linux host egress baseline (nftables): only proxy and internal resolvers
nft add table inet egress
nft add chain inet egress out '{ type filter hook output priority 0; policy drop; }'
nft add rule inet egress out oif lo accept
nft add rule inet egress out ct state established,related accept
nft add rule inet egress out ip daddr 10.0.0.53 udp dport 53 accept
nft add rule inet egress out ip daddr 10.0.0.10 tcp dport 3128 accept
```
2. Cloud: restrict S3/Storage access via VPC endpoint policies (condition `aws:ResourceAccount`), GCP VPC Service Controls perimeters, Azure Private Endpoints with public network access disabled.
```json
{ "Statement": [{
    "Effect": "Allow", "Principal": "*",
    "Action": ["s3:GetObject","s3:PutObject","s3:ListBucket"],
    "Resource": "*",
    "Condition": {"StringEquals": {"aws:ResourceAccount": ["111122223333"]}} }] }
```
```bash
az storage account update -n mystorage -g rg --public-network-access Disabled
```
3. Use Route 53 Resolver DNS Firewall (or equivalent) to block known-bad and newly registered domains from VPCs.
4. Classify and protect data with DLP (Microsoft Purview DLP, Google Cloud DLP / Sensitive Data Protection, Amazon Macie) and a CASB for SaaS uploads; block uploads of labelled data to unsanctioned services and personal accounts (tenant restrictions).
5. Encrypt sensitive stores with customer-managed keys and log key use so bulk decryption is visible (CloudTrail KMS `Decrypt` events, Key Vault logs).
6. Control removable media via Intune/GPO device control and EDR; restrict personal email/webmail via proxy categories.
7. Limit cloud sharing paths: SCPs denying `ec2:ModifySnapshotAttribute` / `ec2:ModifyImageAttribute` to external accounts, and org policies restricting resource sharing to your organization (e.g. GCP `iam.allowedPolicyMemberDomains`).

### Phase 3 — Roll out
- **Pilot:** run proxy allowlist in monitor mode for one segment to build the allowlist from observed legitimate destinations.
- **Broad:** enforce egress per segment, starting with servers (predictable traffic) before user endpoints; DLP in audit mode, then block for highest-sensitivity labels.
- **Enforce:** remove direct internet routes; enforce data perimeters and DNS restrictions organization-wide.
- **Compatibility risks:** broken updates, telemetry and SaaS integrations; DLP false positives disrupting business. **Rollback:** temporary allowlist entries with expiry; switch DLP policies back to audit.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Data discovery and classification | Data governance / security | L |
| Egress proxy and DNS controls | Network team | L |
| Cloud data perimeters | Cloud platform team | M |
| DLP and CASB policies | Security engineering | M |
| Detection engineering | Security operations | M |

## 7. Verification and testing
- Review firewall/security-group egress rules and endpoint policies in config audits (e.g. AWS Config, Azure Policy compliance).
- Confirm from a test host that direct external DNS and non-allowlisted HTTPS are blocked (authorized, in scope).
- From inside the VPC, attempt to write to a bucket in an account outside the organization and confirm the VPC endpoint policy denies it.
- DLP test: upload a synthetic test document containing test-pattern data (e.g. published test card numbers) to an unsanctioned service and confirm block and alert.
- Purple-team exercise (authorized, in scope) simulating staged archive transfer to validate detections.

## 8. Detection and monitoring
- **Log sources:** VPC Flow Logs / firewall logs, proxy logs, Route 53 Resolver query logs or Zeek `dns.log`, GuardDuty, CloudTrail (S3 data events, KMS), DLP/CASB alerts, EDR.
- **Signals:** outbound byte spikes to new destinations; long or high-entropy subdomains in DNS query logs; GuardDuty `Exfiltration:S3/AnomalousBehavior`; DLP policy matches; archive tools run on servers; bulk KMS `Decrypt` calls.

```spl
index=netflow direction=outbound
| stats sum(bytes_out) as bytes values(dest_ip) as dests by src_ip, _time span=1h
| eventstats avg(bytes) as avg_b stdev(bytes) as sd_b by src_ip
| where bytes > avg_b + 4*sd_b AND bytes > 500000000
| lookup known_destinations dest_ip as dests OUTPUT known
| where isnull(known)
```
- **Expected false positives:** backups and replication jobs, software distribution, large legitimate uploads (video, datasets); allowlist known jobs by source and destination.

## 9. Incident response playbook
1. **Triage:** confirm the transfer, source host/identity, destination, volume and time window; identify what data was in scope.
2. **Contain:** block the destination at proxy/DNS/firewall; isolate the source host; disable the identity and revoke tokens; request takedown from the receiving provider where possible.
3. **Eradicate:** remove attacker access and tooling (C2, scheduled tasks, cloud access keys); close the egress path used.
4. **Recover:** rotate credentials and keys exposed in the data; restore normal egress with tightened allowlists.
5. **Lessons learned:** engage legal for breach notification; tune detections for the channel used; extend data perimeters.

## 10. Implementation checklist
- [ ] Sensitive data discovered and classified
- [ ] Egress baseline captured from flow logs
- [ ] Authenticated egress proxy with domain allowlist enforced
- [ ] Direct outbound DNS blocked; internal resolvers with RPZ / DNS firewall
- [ ] VPC endpoint policies restrict to organization accounts
- [ ] VPC Service Controls / Private Endpoints for sensitive services
- [ ] Cross-account snapshot/AMI sharing restricted by policy
- [ ] DLP policies active on endpoints, email and SaaS
- [ ] CMK encryption with key-use logging on sensitive stores
- [ ] Removable media controlled
- [ ] Volume, DNS-entropy and GuardDuty exfiltration alerts live
- [ ] Exfiltration IR runbook includes legal and notification steps

## 11. References
- MITRE ATT&CK Exfiltration tactic (TA0010) and related techniques
- NIST SP 800-53 SC-7 (Boundary Protection) and SI-4 (System Monitoring)
- NIST SP 1800-28 Data Confidentiality: Identifying and Protecting Assets Against Data Breaches
- AWS — "Building a data perimeter on AWS" whitepaper
- Google Cloud — "VPC Service Controls overview"
- Microsoft Purview Data Loss Prevention documentation
- CISA — Protective DNS guidance
