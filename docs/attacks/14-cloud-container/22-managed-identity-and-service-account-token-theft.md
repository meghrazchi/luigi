# Managed identity and service account token theft

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Kubernetes workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md), [IAM privilege escalation paths](../14-cloud-container/17-iam-privilege-escalation-paths.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md), [Container escape](../14-cloud-container/05-container-escape.md)
> **Standards:** CWE-522 / MITRE ATT&CK T1552.005 (Unsecured Credentials: Cloud Instance Metadata API), T1528 (Steal Application Access Token), T1550.001 (Use Alternate Authentication Material: Application Access Token)

## 1. Summary

Compute resources in the cloud carry an identity: an EC2 instance profile, ECS task role or Lambda execution role in AWS, a managed identity on an Azure VM, App Service or Function, or an attached service account on a GCP VM, Cloud Run service or Cloud Function. The platform hands short-lived tokens for that identity to any code running on the resource. An attacker who achieves code execution there, or who can make the control plane run code there, can take those tokens and replay them from anywhere until they expire. [SSRF to cloud metadata](04-ssrf-to-cloud-metadata.md) covers the request-forgery route to the metadata service and IMDSv2; this plan covers the identity side: how much a stolen workload token is worth, where it can be used, and how to notice when it is used off-host. The control that matters most is giving every workload its own minimally scoped identity, and binding that identity's use to the workload's network so a stolen token is useless elsewhere.

## 2. How the attack works

Workload identities exist precisely to remove static keys, so tokens are always available on the host through a local endpoint or environment variables. Any process that can read them is, as far as the cloud is concerned, the workload.

In depth:
- **Where tokens are exposed.** The instance metadata service at the link-local address (AWS IMDS, Azure IMDS identity endpoint requiring a `Metadata: true` header, GCP metadata server requiring `Metadata-Flavor: Google`); the ECS container credentials endpoint referenced by `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`; Lambda's `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` environment variables; App Service and Functions `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`; and token caches of developer CLIs on jump hosts and Cloud Shell sessions.
- **Routes to code execution.** Application RCE, deserialization or injection; a compromised dependency; container escape onto a node; or control-plane features that run commands on a resource (AWS SSM Run Command, Azure VM Run Command and extensions, GCP startup scripts via metadata) used by someone with management rights but not data rights — which is also an [escalation path](17-iam-privilege-escalation-paths.md).
- **Replay off-host.** Tokens are bearer credentials. AWS role credentials from instance profiles last up to several hours; Azure managed identity access tokens are typically valid for about 24 hours and cannot be revoked individually; GCP access tokens last an hour by default. Within that window the attacker can call cloud APIs from their own infrastructure.
- **Over-privileged defaults.** The GCP Compute Engine default service account historically received the Editor role on its project; Azure workloads are often given Contributor at subscription scope "to make it work"; AWS instance profiles are reused across many workloads. A stolen token then carries far more than the workload needs.

It matters because the theft leaves no trace in IAM (no new keys, no sign-in prompts), and because the token's actions look like the workload's own unless the source network is checked.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Code execution on VM, container or function"] --> A2["Read token from metadata endpoint or env vars"]
    A2 --> A3["Replay token from attacker infrastructure"]
    A3 --> A4["Call cloud APIs with workload permissions"]
    A4 --> A5["Data theft, lateral movement or escalation"]
    C1["App hardening and least-capability runtime"] -.blocks.-> A1
    C2["IMDSv2 and hop limit, blocked metadata from containers"] -.blocks.-> A2
    C3["Network-bound use: EC2 source VPC keys, VPC Service Controls, private endpoints"] -.blocks.-> A3
    C4["Dedicated least-privilege identity per workload"] -.blocks.-> A4
    D1["GuardDuty instance credential exfiltration findings"] -.detects.-> A3
    D2["Workload identity used from non-cloud IP alert"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** a workload with an attached identity; the attacker executes code on it or can direct the control plane to; the identity's tokens are accepted from networks outside the workload's own.
- **Assets at risk / impact:** everything the workload identity can reach: storage, databases, secrets, queues, and possibly IAM if the identity is over-privileged; lateral movement to other projects or subscriptions where the identity holds roles.
- **Affected environments:** AWS EC2, ECS, EKS nodes, Lambda, SageMaker, Glue; Azure VMs, VM scale sets, App Service, Functions, Automation, Container Apps; GCP Compute Engine, GKE nodes, Cloud Run, Cloud Functions, Cloud Build, Vertex AI Workbench.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity design | One dedicated, least-privilege identity per workload; no default service accounts | Prevent | P1 |
| GCP org policy | `iam.automaticIamGrantsForDefaultServiceAccounts` enforced | Prevent | P1 |
| Host | IMDSv2 required, hop limit 1 for containers; block metadata from pods without workload identity | Prevent | P1 |
| Network binding | AWS data-perimeter conditions `aws:EC2InstanceSourceVPC` / `aws:EC2InstanceSourcePrivateIPv4` | Prevent | P2 |
| Network binding | GCP VPC Service Controls; Azure private endpoints and firewall on data services | Prevent | P1 |
| Control plane | Restrict Run Command, extensions and metadata-write permissions | Prevent | P2 |
| Runtime | EDR / runtime sensor alerts on unexpected processes calling metadata endpoints | Detect | P2 |
| Monitoring | GuardDuty credential exfiltration; off-network use of workload identities | Detect | P1 |
| Response | Runbook to revoke role sessions, rotate or detach identities, rebuild host | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: list instance profiles and which instances, tasks and functions share each role; list roles with admin-like or IAM-write permissions attached to compute; check `HttpTokens` and `HttpPutResponseHopLimit` per instance.
- Azure: list managed identities and their role assignments by scope (`az role assignment list --assignee <principalId> --all`); flag Contributor or Owner at subscription or management-group scope.
- GCP: find resources running as the Compute Engine default service account and service accounts holding Editor or Owner.
- Note which workloads already run behind VPC endpoints, private endpoints or VPC Service Controls, since network binding depends on them.

```bash
aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,
  IamInstanceProfile.Arn,MetadataOptions.HttpTokens,MetadataOptions.HttpPutResponseHopLimit]' \
  --output table
gcloud compute instances list --format="table(name,zone,serviceAccounts[].email)" \
  | grep -- "-compute@developer.gserviceaccount.com"
```

### Phase 2 — Implement

1. **One identity per workload, least privilege.** Split shared instance profiles; create a user-assigned managed identity or dedicated service account per application; generate policies from observed usage (IAM Access Analyzer policy generation, GCP role recommendations).
2. **Stop default over-privilege in GCP.** Enforce the org constraint and stop using the default compute service account.

```bash
gcloud resource-manager org-policies enable-enforce \
  iam.automaticIamGrantsForDefaultServiceAccounts --organization=123456789012
# instance must be stopped before changing its service account
gcloud compute instances set-service-account web-1 --zone=europe-west1-b \
  --service-account=web-app@prod-proj.iam.gserviceaccount.com --scopes=cloud-platform
```

3. **Harden the metadata path.** Require IMDSv2 and a hop limit of 1 where containers should not reach node credentials (see [SSRF to cloud metadata](04-ssrf-to-cloud-metadata.md)); on Kubernetes, use per-pod workload identity and block node metadata from pods (see [Kubernetes workload identity misconfiguration](32-kubernetes-workload-identity-misconfiguration.md)).
4. **Bind AWS role credentials to their VPC.** Following the AWS data-perimeter pattern, deny requests made with EC2 role credentials from outside the instance's VPC. This requires VPC endpoints for the services called, so pilot it carefully.

```json
{
  "Sid": "DenyEc2CredsOutsideOwnVpc",
  "Effect": "Deny",
  "Action": "*",
  "Resource": "*",
  "Condition": {
    "Null": { "ec2:SourceInstanceARN": "false" },
    "StringNotEquals": { "aws:EC2InstanceSourceVPC": "${aws:SourceVpc}" },
    "BoolIfExists": { "aws:ViaAWSService": "false" }
  }
}
```

5. **GCP: VPC Service Controls.** Put projects holding sensitive data in a service perimeter so tokens used from outside the perimeter's networks are refused for protected services.
6. **Azure: network-restrict data services.** Use private endpoints and disable public network access on Key Vault, Storage and databases reached by managed identities, so a token replayed from the internet cannot reach the data plane; scope role assignments to the individual resource, not the subscription.

```bash
az keyvault update -n kv-prod-app -g rg-prod --public-network-access Disabled
az role assignment create --assignee-object-id <mi-principal-id> \
  --assignee-principal-type ServicePrincipal --role "Key Vault Secrets User" \
  --scope $(az keyvault show -n kv-prod-app -g rg-prod --query id -o tsv)
```

7. **Restrict control-plane code execution.** Limit `ssm:SendCommand` / `ssm:StartSession`, `Microsoft.Compute/virtualMachines/runCommand/action` and extension writes, and `compute.instances.setMetadata` to operations roles, scoped by tags.
8. **Keep secrets out of reach of the token.** Workloads that only need one secret should get only that secret, not broad secrets-manager read.

### Phase 3 — Roll out

- **Pilot:** split identities and apply network binding for one internet-facing application; run GuardDuty and Azure/GCP logs for two weeks to confirm no legitimate off-network use.
- **Broad:** migrate all workloads off default and shared identities; enable GCP and Azure network restrictions on data services.
- **Enforce:** policy-as-code rejects compute without a dedicated identity, IMDSv1, or identities with Owner/Editor/Contributor; attach the AWS VPC-binding policy to OUs with VPC endpoints.
- **Compatibility risks:** workloads calling services without VPC endpoints, AWS services acting on behalf of the role, GCP services not supported by VPC Service Controls, scaling groups using IMDSv1 AMIs. **Rollback:** detach the network-binding policy or move the project to a dry-run perimeter; restore previous role assignment from IaC.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Workload identity inventory and splitting | Cloud platform team with app owners | L |
| Least-privilege policy generation | Cloud IAM engineer | M |
| Network binding (data perimeter, VPC SC, private endpoints) | Network / cloud platform | L |
| Control-plane execution restrictions | Cloud platform team | S |
| Runtime and off-network detections | Detection engineering | M |

## 7. Verification and testing

- Inventory shows no compute using the GCP default service account, no shared AWS instance profiles across unrelated apps, and no managed identity with subscription-wide Contributor or Owner.
- `aws ec2 describe-instances` shows `HttpTokens: required` everywhere.
- Authorized test in a sandbox: copy a test instance's role credentials to a host outside the VPC and confirm `AccessDenied` from the perimeter policy and a GuardDuty `InstanceCredentialExfiltration.OutsideAWS` finding.
- GCP: a request with a test service account token from outside the perimeter to a protected service returns a VPC Service Controls violation.
- Azure: Key Vault and Storage reject requests from public IPs even with a valid managed identity token.

## 8. Detection and monitoring

- **Log sources:** CloudTrail and GuardDuty; Azure Activity log (`CallerIpAddress`), Microsoft Graph activity logs, `AADManagedIdentitySignInLogs`, Key Vault and Storage diagnostic logs; GCP Cloud Audit Logs (`requestMetadata.callerIp`) and VPC Service Controls violation logs; EDR or runtime sensors on hosts.
- **Signals:** GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`; managed identity or service account activity from IPs outside your cloud ranges; enumeration calls (`GetCallerIdentity`, listing roles or subscriptions) by a workload identity that never makes them; unexpected processes such as shells or `curl` contacting metadata endpoints.

```kql
// Sentinel: Azure Resource Manager calls by managed identities from non-Azure IPs
// Placeholder watchlist ManagedIdentityIds holds object IDs of managed identities
// Placeholder function IsAzureOrCorpIp() returns true for Azure service tags and corp ranges
AzureActivity
| where Caller in (_GetWatchlist('ManagedIdentityIds') | project SearchKey)
| where isnotempty(CallerIpAddress) and not(IsAzureOrCorpIp(CallerIpAddress))
| summarize Ops = make_set(OperationNameValue, 20), Count = count()
    by Caller, CallerIpAddress, bin(TimeGenerated, 1h)
```

- **Expected false positives:** NAT or egress changes, workloads legitimately calling from another cloud, cross-region traffic; maintain the IP allowlist from provider service tags.

## 9. Incident response playbook

1. **Triage:** identify the workload and identity, how code ran on it, when tokens could have been taken, and every API call by that identity from unexpected sources.
2. **Contain:** AWS: revoke role sessions (deny on `aws:TokenIssueTime` before now) and isolate the instance; Azure: remove or narrow the managed identity's role assignments (issued tokens cannot be revoked and stay valid until expiry, so removing permissions is the effective containment); GCP: remove role bindings or disable the service account, and use VPC Service Controls to block external use.
3. **Eradicate:** rebuild the compromised host or container from a clean image; remove resources and access the attacker created with the identity; fix the code-execution root cause.
4. **Recover:** reattach a fresh, least-privilege identity; rotate secrets the identity could read.
5. **Lessons learned:** add network binding if missing, reduce identity scope, and add the host-side signal that would have caught the theft earlier.

## 10. Implementation checklist

- [ ] Every compute workload has a dedicated identity; no shared instance profiles
- [ ] No use of GCP default compute service account; automatic grants constraint enforced
- [ ] No managed identity with Owner or Contributor at subscription scope
- [ ] IMDSv2 required; hop limit 1 where containers must not reach node credentials
- [ ] AWS EC2 credential VPC-binding policy deployed where VPC endpoints exist
- [ ] VPC Service Controls around sensitive GCP projects
- [ ] Azure data services on private endpoints with public access disabled
- [ ] Run Command, extensions and metadata writes restricted to operations roles
- [ ] GuardDuty enabled with credential exfiltration findings routed to SOC
- [ ] Off-network workload identity use alerts for Azure and GCP
- [ ] Runtime alerting on unexpected metadata endpoint access
- [ ] Runbook covers non-revocable token windows per provider

## 11. References

- AWS — Data perimeters on AWS (Prescriptive Guidance) and example policies for EC2 role credentials
- AWS EC2 User Guide — Use IMDSv2; IAM roles for Amazon EC2
- Amazon GuardDuty finding types — InstanceCredentialExfiltration
- Microsoft Learn — Managed identities for Azure resources: best practice recommendations; How managed identities work with Azure VMs
- Google Cloud — Best practices for using service accounts; VPC Service Controls overview
- CIS AWS, Azure and GCP Foundations Benchmarks — compute identity recommendations
- MITRE ATT&CK T1552.005, T1528, T1550.001
