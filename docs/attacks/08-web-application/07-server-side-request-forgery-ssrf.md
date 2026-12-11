# Server-side request forgery (SSRF)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [Remote file inclusion (RFI)](../08-web-application/12-remote-file-inclusion-rfi.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
> **Standards:** CWE-918 / CAPEC-664 / MITRE ATT&CK T1552.005 (Cloud Instance Metadata API) / OWASP Top 10 2021 A10 Server-Side Request Forgery

## 1. Summary

SSRF happens when a server fetches a URL the user supplies, so an attacker can make it request internal services, admin panels or cloud metadata it should never reach. In cloud environments the classic impact is stealing temporary instance credentials from the metadata endpoint. The most important control is to send every server-side fetch through one hardened client or egress proxy. That client enforces a destination allowlist, blocks internal and link-local ranges after DNS resolution, and works alongside IMDSv2 and network egress policy.

## 2. How the attack works

The server fetches a URL supplied by the user, so the attacker makes it request internal services, admin panels, or cloud metadata it should not reach.

A classic impact is hitting the cloud metadata endpoint to steal temporary credentials. SSRF also maps internal networks and reaches services that trust the server's IP address. A harmless "fetch this image" feature becomes internal network access.

Common entry points: URL preview and unfurl features, webhooks, image or PDF import by URL, document converters, XML parsers that resolve external entities, and redirects followed by an HTTP client. Typical filter bypasses, described here at a conceptual level: alternate IP encodings, DNS names that resolve to internal addresses, DNS rebinding (the address changes between the check and the connection), redirects to internal hosts, and non-HTTP URL schemes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits URL to fetch feature"] --> B["App parses URL and resolves host"]
    B --> C["App connects to resolved address"]
    C --> D["Request reaches internal service or metadata IP"]
    D --> E["Credentials or internal data returned"]
    E --> F["Attacker uses stolen cloud credentials"]
    S1["Scheme and destination allowlist"] -.blocks.-> B
    S2["Block private and link-local ranges after DNS resolution and pin IP"] -.blocks.-> C
    S3["Egress proxy and NetworkPolicy deny internal CIDRs"] -.blocks.-> D
    S4["IMDSv2 with hop limit 1 and auth on internal services"] -.blocks.-> E
    S5["Least-privilege instance role"] -.blocks.-> F
    D --> L1["Egress proxy denials"]
    F --> L2["GuardDuty credential exfiltration findings"]
```

## 4. Threat model

- **Preconditions:** the app makes outbound requests to destinations influenced by user input (URL, host, port, path or redirect); the server has network reach to internal services or the metadata endpoint; validation is missing, only string-based, or skips redirects and re-resolution.
- **Assets at risk / impact:** cloud instance credentials and everything their IAM role can reach; internal admin panels and unauthenticated internal APIs (databases with HTTP interfaces, service meshes, Kubernetes components); internal network mapping; occasionally remote code execution through internal services.
- **Affected environments:** cloud VMs (AWS EC2, GCP Compute Engine, Azure VMs), containers and Kubernetes pods, serverless functions, on-prem apps with access to internal networks. Any language's HTTP client is affected.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Application | Single hardened fetch client: `http/https` only, destination allowlist | Prevent | P1 |
| Application | Resolve once, reject private/reserved ranges, connect to pinned IP | Prevent | P1 |
| Application | Disable redirects, or re-validate each hop | Prevent | P1 |
| Application | Users never control request headers | Prevent | P1 |
| Network | Egress proxy (Smokescreen, Squid ACLs) | Prevent | P1 |
| Network | Security group / `NetworkPolicy` egress deny for metadata IP and internal CIDRs | Prevent | P2 |
| Cloud | IMDSv2 required, hop limit 1, account-level defaults | Prevent | P1 |
| Internal services | Authentication on admin services instead of trusting source IP | Prevent | P2 |
| Cloud IAM | Least-privilege instance roles | Prevent | P2 |
| Monitoring | GuardDuty, `MetadataNoToken`, proxy denial alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every outbound HTTP call that takes user-influenced input: search for `requests.get`, `urllib`, `HttpClient`, `RestTemplate`, `WebClient`, `fetch`, `axios`, `http.Get`, and libraries such as headless browsers and PDF renderers.
- List features that accept URLs: webhooks, avatar/image import, link previews, integrations, importers.
- Audit instance metadata settings: `aws ec2 describe-instances --query "Reservations[].Instances[].MetadataOptions"`.
- Review egress: which subnets and pods can reach `169.254.169.254`, internal CIDRs and admin services.

### Phase 2 — Implement

1. Route all server-side fetches through one hardened client or egress proxy (for example Stripe Smokescreen, or Squid with ACLs). It enforces a destination allowlist and allows only `http/https` schemes.
2. Resolve the hostname once and reject private and reserved ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, ::1, fc00::/7, fe80::/10). Then connect to that pinned IP to defeat DNS rebinding. Disable redirects or re-validate each one.
3. Enforce IMDSv2 with hop limit 1 on AWS. On GCP and Azure the metadata service already requires the `Metadata-Flavor: Google` / `Metadata: true` headers, so never let users control request headers.
4. Restrict egress at the network layer: security groups or Kubernetes `NetworkPolicy` egress rules that deny the metadata IP and internal CIDRs to fetcher pods.
5. Require authentication on internal admin services rather than trusting the source IP.

AWS IMDSv2 enforcement:

```bash
aws ec2 modify-instance-metadata-options --instance-id i-0abc... \
  --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled
aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1
```

Destination validation (Python). The caller must then connect to the returned IP with the original `Host` header and SNI, and with redirects disabled:

```python
import ipaddress, socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}

def resolve_safe(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES or not parts.hostname:
        raise ValueError("scheme not allowed")
    infos = socket.getaddrinfo(parts.hostname, parts.port or 443)
    ips = {ipaddress.ip_address(i[4][0]) for i in infos}
    for ip in ips:
        if not ip.is_global or ip.is_multicast:
            raise ValueError("destination not allowed")
    return parts.hostname, str(sorted(ips, key=str)[0])
```

Kubernetes egress policy for fetcher pods:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: fetcher-egress
spec:
  podSelector:
    matchLabels: {app: fetcher}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [169.254.169.254/32, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
```

DNS egress is needed too (allow the cluster DNS service explicitly). Terraform for new instances:

```hcl
resource "aws_instance" "app" {
  # ...
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_endpoint               = "enabled"
  }
}
```

### Phase 3 — Roll out

- **Pilot:** run the egress proxy in log-only mode for the fetch services and collect the destinations they really use to build the allowlist.
- **Broad:** move all fetch code onto the shared client. Turn on IMDSv2 by default at the account level, and check SDK versions support IMDSv2 first.
- **Enforce:** set the proxy and `NetworkPolicy` to deny. Use an SCP or AWS Config rule to require `HttpTokens=required` on new instances.
- **Compatibility risks:** old AWS SDKs and agents that only speak IMDSv1. Containers that need IMDS through an extra network hop (hop limit 1 blocks them on purpose; give them pod-level identity such as IRSA instead). Legitimate webhooks to customer endpoints need an allowlist or an isolated egress path.
- **Rollback:** the per-instance `modify-instance-metadata-options --http-tokens optional`, and switching the proxy back to log-only. Keep the application-layer checks on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Outbound-call inventory | AppSec engineer | M |
| Shared hardened fetch client | Backend engineers | M |
| Egress proxy deployment | Platform/network engineering | M |
| IMDSv2 enforcement and defaults | Cloud platform team | S |
| NetworkPolicy / security group egress | Platform engineering | S |
| Auth on internal admin services | Service owners | L |
| Detection rules | Security operations | S |

## 7. Verification and testing

- `aws ec2 describe-instances --query "Reservations[].Instances[].MetadataOptions"` shows `HttpTokens: required`.
- Unit tests assert the fetch client rejects internal IPs, link-local and metadata addresses, IPv6 loopback/ULA, non-http schemes, and redirects to internal hosts.
- Integration test: from a fetcher pod, a connection to the metadata IP and internal CIDRs times out or is refused (run in staging with change approval).
- Authorized, in-scope DAST or pentest of URL-accepting features in staging, with an out-of-band interaction service owned by the security team.

```python
import pytest
@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://169.254.169.254/", "http://[::1]/",
    "http://10.1.2.3/", "file:///etc/hosts", "gopher://example.com/",
])
def test_fetch_client_rejects(url):
    with pytest.raises(ValueError):
        resolve_safe(url)
```

## 8. Detection and monitoring

- **Log sources:** AWS GuardDuty findings, the CloudWatch EC2 `MetadataNoToken` metric, egress proxy logs (Smokescreen/Squid denials), VPC Flow Logs, Kubernetes network policy logs (CNI-dependent), application fetch-client logs.
- **Key signals:** GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` / `.InsideAWS`; nonzero `MetadataNoToken`; proxy denials to internal ranges; fetch-client rejections clustering on one user or IP.

Example alert (Splunk SPL over egress proxy logs):

```spl
index=proxy sourcetype=smokescreen decision=deny
| where cidrmatch("10.0.0.0/8", dest_ip) OR cidrmatch("172.16.0.0/12", dest_ip)
    OR cidrmatch("192.168.0.0/16", dest_ip) OR cidrmatch("169.254.0.0/16", dest_ip)
| stats count values(dest_ip) AS targets BY src_service, user_id
| where count > 5
```

- **Expected false positives:** misconfigured customer webhooks pointing at private addresses, health checks, monitoring agents calling IMDS before upgrade, and developers testing against local hosts.

## 9. Incident response playbook

1. **Triage:** find the vulnerable feature and the destinations reached from proxy, flow and app logs. Check whether the metadata endpoint was reached and which role credentials were exposed.
2. **Contain:** disable the feature or set the proxy to deny-all for that service. Revoke role sessions (an IAM inline deny policy with an `aws:TokenIssueTime` condition) and enforce IMDSv2 on the affected instances.
3. **Eradicate:** fix validation in the shared client, close the network egress gaps, and add auth to any internal service that was reached.
4. **Recover:** rotate credentials and secrets the role could read, review CloudTrail for API calls made with the stolen credentials and undo unauthorized changes, then redeploy.
5. **Lessons learned:** add regression tests, require the shared fetch client (block direct HTTP clients with a lint rule), and reduce the instance role's permissions.

## 10. Implementation checklist

- [ ] Inventory every user-influenced outbound request
- [ ] All fetches go through one hardened client or egress proxy
- [ ] Only `http/https` allowed, with a destination allowlist where feasible
- [ ] Private, loopback, link-local and ULA ranges rejected after resolution, with the IP pinned
- [ ] Redirects disabled or re-validated each hop
- [ ] Users cannot set outbound request headers
- [ ] IMDSv2 required with hop limit 1, plus account-level defaults
- [ ] `NetworkPolicy`/security-group egress denies metadata and internal CIDRs for fetchers
- [ ] Internal admin services require authentication
- [ ] Unit tests for blocked destinations in CI
- [ ] GuardDuty, `MetadataNoToken` and proxy-denial alerts wired to SOC
- [ ] IR runbook covers role session revocation and CloudTrail review

## 11. References

- OWASP Server-Side Request Forgery Prevention Cheat Sheet
- OWASP Top 10 2021 A10: Server-Side Request Forgery
- AWS EC2 User Guide: Use IMDSv2 / Configure the instance metadata options
- Amazon GuardDuty finding types: `InstanceCredentialExfiltration`
- Google Cloud documentation: About VM metadata
- Microsoft Learn: Azure Instance Metadata Service
- Kubernetes documentation: Network Policies
- Stripe Smokescreen project documentation
- MITRE CWE-918, MITRE ATT&CK T1552.005
