# Port scanning / recon

> **Category:** Network · **Part:** Part II — Common · **Severity:** Low · **Related:** [Packet sniffing](../10-network/07-packet-sniffing.md), [Enumeration / rate-limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md)
> **Standards:** CWE-200 / MITRE ATT&CK T1046, T1595 / CAPEC-300

## 1. Summary

Port scanning and reconnaissance map which hosts are up, which ports are open and which service versions run, so an attacker can choose an exploit. It causes no direct damage but is the foundation of most intrusions, and on the Internet it is constant background noise. The control that matters most is a minimal attack surface: default-deny inbound at every layer, admin services only through a VPN or bastion, and a continuously compared inventory of what you actually expose.

## 2. How the attack works

The attacker probes hosts to map open ports, services, and versions before attacking.

Techniques range from loud full-connect scans to stealthy SYN (half-open) or decoy scans; service and version detection then guides which exploits to try, making recon the foundation of most intrusions. Attackers also use passive sources (Internet-wide scan databases such as Shodan and Censys, certificate transparency logs, DNS) that never touch your network. Internally, an attacker on a compromised host scans for SMB, RDP, WinRM, databases and management interfaces to move laterally. Banners and verbose error pages reduce the attacker's effort by revealing exact product versions.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Passive recon: Shodan, Censys, CT logs, DNS"] --> A2["Active host discovery and port scan"]
    A2 --> A3["Service and version fingerprinting"]
    A3 --> A4["Exploit selected for exposed service"]
    C1["Attack surface inventory and approved-ports baseline"] -.blocks.-> A1
    C2["Default-deny firewalls, SGs and NSGs"] -.blocks.-> A2
    C3["Admin services only via VPN or bastion"] -.blocks.-> A2
    C4["Banner suppression"] -.blocks.-> A3
    C5["Patching and hardening of exposed services"] -.blocks.-> A4
    D1["Detect: Zeek Scan notices, Suricata ET SCAN, VPC Flow REJECT, GuardDuty Recon"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** Hosts reachable from the attacker's position (Internet or internal); permissive firewall rules; services exposing version information.
- **Assets at risk / impact:** Indirect: discovery of vulnerable or forgotten services (admin panels, databases, RDP, Kubernetes APIs) leads to compromise; information disclosure of software versions.
- **Affected environments:** Internet edges, cloud security groups/NSGs/firewall rules, internal flat networks, container platforms with NodePorts, OT networks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Default-deny inbound (nftables, firewalld, SGs/NSGs) | Prevent | P1 |
| Access | Admin services only via VPN or bastion | Prevent | P1 |
| Governance | External attack-surface inventory vs approved baseline | Detect | P1 |
| Application | Banner and version suppression | Prevent | P3 |
| Host | Connection-rate limits, `psad` | Detect | P3 |
| Network | IDS/IPS scan detection (Suricata/Snort ET SCAN, Zeek scan policy) | Detect | P2 |
| Cloud | GuardDuty / Defender for Cloud recon findings | Detect | P2 |
| Internal | Host firewalls blocking workstation-to-workstation ports | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build the inventory: all public IP ranges, cloud accounts and subscriptions, DNS names (including CT-discovered ones).
- Run scheduled authorized scans of your own ranges and compare them with an approved-ports baseline.
- Search Shodan/Censys for your IPs and organisation names to see what the world already knows.
- Audit cloud rules for world-open ingress: `aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0`.

### Phase 2 — Implement

1. Default-deny inbound at every layer (nftables/`firewalld` policy drop, cloud security groups/NSGs with no `0.0.0.0/0` except intended ports):

```conf
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip saddr 10.10.0.0/24 tcp dport 22 accept
    tcp dport 443 accept
    limit rate 10/second log prefix "nft-drop "
  }
}
```

2. Expose admin services only through a VPN or bastion (or identity-aware access such as AWS Systems Manager Session Manager) and remove public SSH/RDP rules.
3. Codify the guardrail as policy, for example an AWS Config managed rule (`restricted-ssh`, `restricted-common-ports`) or an OPA/Conftest check on Terraform plans:

```rego
package terraform.sg
deny[msg] {
  r := input.resource_changes[_]
  r.type == "aws_security_group_rule"
  r.change.after.type == "ingress"
  r.change.after.cidr_blocks[_] == "0.0.0.0/0"
  not r.change.after.from_port == 443
  msg := sprintf("%s opens port %v to the Internet", [r.address, r.change.after.from_port])
}
```

4. Strip banners: nginx `server_tokens off;`, Apache `ServerTokens Prod` + `ServerSignature Off`, Postfix `smtpd_banner = $myhostname ESMTP`, Debian sshd `DebianBanner no`.
5. Deploy network IDS with scan detection (Suricata/Snort ET SCAN rules, Zeek `policy/misc/scan.zeek`) and, on hosts, `psad` or connection-rate limits.
6. Internally, use host firewalls (Windows Defender Firewall GPO) to block inbound SMB/RDP/WinRM between workstations.
7. Enable GuardDuty or Microsoft Defender for Cloud and VPC/NSG flow logs.

### Phase 3 — Roll out

- **Pilot:** Apply default-deny to a non-production environment; use flow logs to discover required flows before tightening.
- **Broad:** Remove world-open admin rules account by account; move admins to VPN/bastion.
- **Enforce:** Make policy-as-code checks blocking in CI and enable preventive guardrails (SCPs, Azure Policy deny).
- **Compatibility risks:** Breaking undocumented dependencies; monitoring probes blocked; partners relying on fixed open ports. **Rollback:** reapply the previous rule set from IaC; keep a break-glass bastion path.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Attack-surface inventory and baseline | Security engineering | M |
| Firewall/SG default-deny cleanup | Network / cloud platform | M |
| VPN or bastion for admin access | Infrastructure | M |
| Banner hardening | System administrators | S |
| IDS scan detection and alerting | SOC / detection engineering | S |

## 7. Verification and testing

- Compare an authorized external scan of your ranges against the approved baseline; any difference is a finding.
- Audit cloud rules (e.g. `aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0`, `az network nsg list` with a query for `sourceAddressPrefix == '*'`).
- `curl -sI https://host | grep -i server` should not reveal versions; `ssh -v` banner should not include distro patch strings.
- `nft list ruleset` shows `policy drop` on the input chain.
- CI: Conftest/OPA test fails on a plan that opens 22 or 3389 to `0.0.0.0/0`.

## 8. Detection and monitoring

- **Log sources:** Zeek `notice.log`, Suricata `eve.json`, firewall drop logs, VPC Flow Logs, NSG flow logs, GuardDuty, EDR network events.
- **Key signals:** Zeek `Scan::Port_Scan` / `Scan::Address_Scan` notices, Suricata ET SCAN alerts, one source hitting many ports in firewall drop logs or VPC Flow Logs (REJECT), GuardDuty `Recon:EC2/Portscan`; internal sources scanning are far more important than Internet noise.
- **Example detection (SPL on VPC Flow Logs, internal scanner):**

```text
index=aws sourcetype=aws:cloudwatchlogs:vpcflow action=REJECT
| where cidrmatch("10.0.0.0/8", src_ip)
| bin _time span=10m
| stats dc(dest_port) as ports dc(dest_ip) as hosts by _time src_ip
| where ports > 50 OR hosts > 100
```

- **Expected false positives:** Authorized vulnerability scanners, monitoring systems, asset discovery tools, load-balancer health checks. Allowlist by source with ticket references.

## 9. Incident response playbook

1. **Triage:** Classify source as external noise, partner, authorized scanner or internal host. Internal scanning from a non-scanner host is treated as a probable compromise.
2. **Contain:** For internal sources, isolate the host via EDR or NAC; for persistent external sources targeting sensitive services, block at the edge or WAF.
3. **Eradicate:** Investigate the internal host for malware or unauthorized tools; close any unexpectedly open ports found by the scan.
4. **Recover:** Patch services the scanner touched; verify no successful logins followed the scan.
5. **Lessons learned:** Update the approved-ports baseline, tighten rules that allowed broad reachability, and add segmentation.

## 10. Implementation checklist

- [ ] Public IP ranges, cloud accounts and DNS names inventoried
- [ ] Approved-ports baseline documented
- [ ] Scheduled authorized external scans compared to baseline
- [ ] Default-deny inbound on hosts, firewalls and cloud SGs/NSGs
- [ ] No public SSH/RDP; admin access via VPN or bastion
- [ ] Policy-as-code guardrail blocks world-open admin ports
- [ ] Banners suppressed on web, mail and SSH services
- [ ] Workstation-to-workstation SMB/RDP/WinRM blocked
- [ ] Zeek/Suricata scan detection and cloud recon findings alerting
- [ ] Shodan/Censys monitoring of owned IPs

## 11. References

- CIS Critical Security Controls v8: Control 4 (Secure Configuration), Control 12 (Network Infrastructure Management), Control 13 (Network Monitoring and Defense)
- NIST SP 800-41 Rev. 1, Guidelines on Firewalls and Firewall Policy
- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment
- AWS Config managed rules: restricted-ssh, restricted-common-ports; GuardDuty finding types
- Zeek documentation: policy/misc/scan.zeek; Emerging Threats ET SCAN ruleset
- CIS Benchmarks for NGINX, Apache HTTP Server, and OpenSSH configuration guidance
- MITRE ATT&CK T1046 Network Service Discovery; T1595 Active Scanning
