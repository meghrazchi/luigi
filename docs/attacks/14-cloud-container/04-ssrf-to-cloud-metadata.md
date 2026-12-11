# SSRF to cloud metadata

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-918 / MITRE ATT&CK T1552.005 (Unsecured Credentials: Cloud Instance Metadata API) / CAPEC-664 / OWASP Top 10 A10:2021 Server-Side Request Forgery

## 1. Summary
Cloud instances expose a link-local metadata service (169.254.169.254) that hands out the instance role's temporary credentials. A server-side request forgery (SSRF) bug in an application running on that instance lets an attacker make the server query the metadata service and return those credentials, which then work against the cloud API from anywhere. The control that matters most is requiring IMDSv2 (session tokens obtained via PUT, hop limit 1) everywhere, combined with minimal instance-role permissions.

## 2. How the attack works
An SSRF reaches the instance metadata service to steal temporary cloud credentials.

The metadata endpoint hands out the instance's role credentials to anything that can query it; SSRF in a web app queries it and returns tokens the attacker uses against the cloud API. With AWS IMDSv1, a single unauthenticated GET suffices, so any SSRF that can choose a URL and reflect the response is enough. IMDSv2 requires first obtaining a session token with an HTTP PUT carrying a custom header, which typical SSRF primitives cannot issue, and the token response's IP TTL (hop limit) prevents it from leaving the host or traversing an extra network hop such as a container bridge. GCP and Azure require a specific request header (`Metadata-Flavor: Google`, `Metadata: true`), which raises the bar but is not a full defense if the SSRF allows header control. In containers, pods on a node can often reach the node's metadata and inherit the node role unless blocked.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker sends URL to vulnerable app feature"] --> A2["App server fetches internal URL"]
    A2 --> A3["Request reaches 169.254.169.254"]
    A3 --> A4["Metadata returns role credentials"]
    A4 --> A5["Credentials used against cloud API"]
    C1["SSRF-safe URL fetching - allowlist, block link-local"] -.blocks.-> A2
    C2["Host firewall / NetworkPolicy egress deny to metadata"] -.blocks.-> A3
    C3["IMDSv2 required, hop limit 1"] -.blocks.-> A4
    C4["Minimal instance role, IRSA / Pod Identity"] -.blocks.-> A5
    D1["MetadataNoToken metric"] -.detects.-> A3
    D2["GuardDuty InstanceCredentialExfiltration"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** an application feature fetches attacker-influenced URLs (webhooks, image fetchers, PDF renderers, URL previews, XML parsers) on a cloud host; metadata reachable from the app process; IMDSv1 enabled or header control possible; the instance role has useful permissions.
- **Assets at risk / impact:** instance-role permissions (often S3, DynamoDB, Secrets Manager, KMS), user data scripts containing secrets, lateral movement into the cloud account.
- **Affected environments:** AWS EC2/ECS/EKS nodes, GCP Compute Engine/GKE, Azure VMs/AKS, other providers with a link-local metadata service.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Instance | IMDSv2 required, PUT response hop limit 1 | Prevent | P1 |
| Organization | SCP requiring `ec2:MetadataHttpTokens=required` at launch; account default | Prevent | P1 |
| Host / cluster | Block metadata IP from app users and pods | Prevent | P1 |
| Identity | Minimal instance role; IRSA / EKS Pod Identity / GKE Workload Identity | Prevent | P1 |
| Application | SSRF-safe fetcher: allowlist, resolve-and-check IPs, no redirects | Prevent | P1 |
| Instance | Disable metadata endpoint where unused (`--http-endpoint disabled`) | Prevent | P3 |
| Monitoring | `MetadataNoToken` metric, GuardDuty credential exfiltration findings | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory instances still allowing IMDSv1:
```bash
aws ec2 describe-instances \
  --query "Reservations[].Instances[?MetadataOptions.HttpTokens=='optional'].[InstanceId,Tags[?Key=='Name']|[0].Value]" \
  --output text
```
- Check the CloudWatch `MetadataNoToken` metric per instance to see which software still uses IMDSv1 (old SDKs/agents).
- Review launch templates, Auto Scaling groups, and AMI defaults; list instance roles and their permissions.
- Identify application features that fetch URLs (SAST rules for HTTP clients fed by request data).

### Phase 2 — Implement
1. Require IMDSv2 on every instance and set the PUT response hop limit to 1 (2 only if containers on the host genuinely need it); set the account-wide default.
```bash
aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1
aws ec2 modify-instance-metadata-options --instance-id i-0123456789abcdef0 \
  --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled
```
2. Enforce at launch with an SCP denying `ec2:RunInstances` when `ec2:MetadataHttpTokens` is not `required`, and set `MetadataOptions` in all launch templates.
```json
{ "Effect": "Deny", "Action": "ec2:RunInstances",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": {"StringNotEquals": {"ec2:MetadataHttpTokens": "required"}} }
```
3. Terraform launch template:
```hcl
metadata_options {
  http_endpoint               = "enabled"
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}
```
4. Block the metadata address for application users/pods: host firewall owner match, or Kubernetes NetworkPolicy egress `except`; on EKS prefer IRSA / Pod Identity so pods do not use the node role.
```bash
# Host-level: deny metadata to the app user
iptables -A OUTPUT -m owner --uid-owner appuser -d 169.254.169.254 -j REJECT
```
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: deny-imds, namespace: app }
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - ipBlock: { cidr: 0.0.0.0/0, except: ["169.254.169.254/32"] }
```
5. GCP and Azure metadata services require the `Metadata-Flavor: Google` / `Metadata: true` header; still keep SSRF egress filtering and minimal instance-role permissions; on GKE enable Workload Identity (GKE metadata server) so pods do not see node credentials.
6. Fix the SSRF class in application code: allowlist destinations, resolve DNS and reject private/link-local/loopback addresses, disable redirects, and re-check after resolution.
```python
import ipaddress, socket
from urllib.parse import urlparse
ALLOWED = {"api.partner.example"}
def safe_target(url: str) -> str:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED:
        raise ValueError("destination not allowed")
    for info in socket.getaddrinfo(u.hostname, 443):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_link_local or ip.is_loopback:
            raise ValueError("internal address")
    return url  # fetch with redirects disabled, pin the resolved IP
```
7. Reduce instance-role permissions to the minimum (see Over-permissioned IAM) and do not put secrets in user data.

### Phase 3 — Roll out
- **Pilot:** switch a subset to `http-tokens required` after confirming `MetadataNoToken` is zero for them; update outdated AWS SDKs/agents first.
- **Broad:** set account defaults and launch templates; roll through ASGs via instance refresh.
- **Enforce:** attach the SCP; enable AWS Config `ec2-imdsv2-check` with auto-remediation.
- **Compatibility risks:** old SDKs and agents that only speak IMDSv1; containers needing hop limit 2. **Rollback:** `modify-instance-metadata-options --http-tokens optional` per instance as a time-boxed exception.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| IMDSv1 inventory and SDK upgrades | Platform / SRE | M |
| Account defaults, launch templates, SCP | Cloud platform team | S |
| Pod/host metadata blocking, IRSA | Kubernetes platform team | M |
| SSRF fixes in app code | Application developers / AppSec | M |
| Monitoring and alerts | Security operations | S |

## 7. Verification and testing
- `aws ec2 describe-instances --query "Reservations[].Instances[].MetadataOptions.HttpTokens"` returns only `required`; the AWS Config rule `ec2-imdsv2-check` is compliant.
- `aws ec2 get-instance-metadata-defaults` shows `HttpTokens: required`.
- From a test pod in each namespace, a connection to 169.254.169.254 times out or is refused (authorized, in scope).
- Unit tests for the URL validator cover link-local, private, loopback, IPv6-mapped and DNS-rebinding cases.
- DAST in staging (authorized, in scope) confirms URL-fetching features reject internal destinations.

## 8. Detection and monitoring
- **Log sources:** CloudWatch EC2 metrics, GuardDuty, CloudTrail, application/WAF logs, VPC Flow Logs.
- **Signals:** `MetadataNoToken` > 0; GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` / `.InsideAWS`; CloudTrail calls with an instance-role session from an IP that is not the instance; app logs with URL parameters pointing at link-local or internal hosts.

```kql
AWSCloudTrail
| where UserIdentityType == "AssumedRole" and UserIdentityPrincipalid has ":i-"
| extend InstanceId = extract(@":(i-[0-9a-f]+)", 1, UserIdentityPrincipalid)
| join kind=leftanti (AwsInstanceIps | project InstanceId, SourceIpAddress = PrivateOrPublicIp)
    on InstanceId, SourceIpAddress
| project TimeGenerated, InstanceId, SourceIpAddress, EventName
```
(`AwsInstanceIps` is an organization-maintained watchlist of instance IPs.)
- **Expected false positives:** AWS service calls made on the instance's behalf (source shows as an AWS service), NAT gateway egress IPs not in the watchlist.

## 9. Incident response playbook
1. **Triage:** confirm the GuardDuty finding or anomaly; identify instance, role, and the first external use of its credentials.
2. **Contain:** revoke the role's active sessions (IAM "Revoke active sessions" adds a deny on tokens issued before now); enforce IMDSv2 on the instance; block the vulnerable feature via WAF rule.
3. **Eradicate:** fix the SSRF bug; review all API calls made with stolen credentials and remove created resources/persistence.
4. **Recover:** rotate any secrets the role could read; redeploy instances from clean images with IMDSv2 enforced.
5. **Lessons learned:** add the SCP if missing, reduce role permissions, add SSRF test cases to CI.

## 10. Implementation checklist
- [ ] IMDSv1 usage inventoried via `MetadataNoToken`
- [ ] SDKs and agents upgraded to IMDSv2-capable versions
- [ ] Account default `http-tokens required`, hop limit 1
- [ ] All launch templates set `MetadataOptions`
- [ ] SCP denies `RunInstances` without IMDSv2
- [ ] Metadata IP blocked for app users and pods
- [ ] IRSA / Pod Identity / Workload Identity used instead of node roles
- [ ] SSRF-safe URL fetcher with unit tests
- [ ] Instance roles reduced to least privilege; no secrets in user data
- [ ] AWS Config `ec2-imdsv2-check` enabled
- [ ] GuardDuty credential-exfiltration findings alert the SOC
- [ ] IR runbook for stolen instance credentials documented

## 11. References
- AWS — "Use IMDSv2" and "Configure the instance metadata options" (Amazon EC2 User Guide)
- AWS Organizations SCP examples for EC2 metadata options
- OWASP Server Side Request Forgery Prevention Cheat Sheet
- Google Cloud — "About VM metadata" and GKE "Workload Identity Federation for GKE"
- Microsoft — "Azure Instance Metadata Service"
- MITRE ATT&CK T1552.005
