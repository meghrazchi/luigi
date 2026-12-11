# Cloud resource hijacking

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Cryptojacking](../11-malware-endpoint/11-cryptojacking.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md)
> **Standards:** MITRE ATT&CK T1496 / T1078.004 / T1535

## 1. Summary

Cloud resource hijacking is the use of a victim's cloud account to run the attacker's workloads: cryptocurrency mining on large or GPU instances, proxyware and bandwidth resale, spam and phishing infrastructure, or invoking paid AI model APIs ("LLMjacking"). The victim pays the bill, which can reach tens of thousands of dollars per day, and the same access often enables data theft. The control that matters most is preventing credential exposure and limiting what any credential can launch — no long-lived keys, least privilege, and organization guardrails on regions, instance types and quotas — backed by fast cost and threat-detection alerting.

## 2. How the attack works

Attackers obtain a foothold through leaked access keys (public repositories, container images, client apps), exploitation of an internet-facing workload, an exposed Kubernetes API or dashboard, or a compromised CI pipeline. Automated tooling scans for exposed keys and misconfigured services continuously, so abuse often starts minutes after exposure.

In depth:
- **Compute hijacking.** The attacker launches many instances, often the largest or GPU types, in regions the victim never uses, or creates auto-scaling groups, batch jobs, serverless functions or container tasks that run miners. They may raise service quotas first.
- **Kubernetes and container abuse.** Unauthenticated kubelets, exposed Docker APIs or permissive RBAC let attackers schedule mining pods or DaemonSets on existing nodes.
- **AI service abuse.** Stolen keys are used to call hosted foundation models (for example Amazon Bedrock, Azure OpenAI, Vertex AI) and resell access; the attacker may enable model access that was never used before.
- **Bandwidth, email and storage abuse.** Proxyware, outbound spam through cloud email services, or file hosting for malware.
- **Stealth and persistence.** New IAM users or access keys, use of unused regions (T1535), tags that mimic legitimate workloads, and disabling of logging.

It matters because the financial impact is immediate, and the same compromised identity that mines today can exfiltrate or destroy data tomorrow.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Leaked key or exposed workload"] --> B["Attacker authenticates to cloud API"]
    B --> C["Enumerate quotas, regions and permissions"]
    C --> D["Launch compute, pods or AI API calls"]
    D --> E["Mining, proxying or resale runs at victim cost"]
    E --> F["Large bill, degraded service, possible data theft"]
    K["Secret scanning and no long-lived keys"] -.blocks.-> A
    L["Least privilege for workloads"] -.blocks.-> C
    S["SCP deny unused regions and instance types"] -.blocks.-> D
    Q["Service quotas kept low"] -.blocks.-> D
    C --> D1["GuardDuty or Defender discovery findings"]
    D --> D2["RunInstances in unused region alert"]
    E --> D3["Budget and cost anomaly alerts"]
```

## 4. Threat model

- **Preconditions:** a credential or workload identity with permission to create compute, containers or AI invocations; no region or instance-type restrictions; quotas high enough to allow large launches; slow cost monitoring.
- **Assets at risk / impact:** cloud spend, service quotas needed by production, reputation and IP reputation (blocklisting from spam or attacks), availability of shared clusters, and any data reachable by the compromised identity.
- **Affected environments:** AWS, Azure, Google Cloud and smaller IaaS providers; managed Kubernetes and self-managed clusters; serverless platforms; hosted AI model services; CI runners with cloud credentials.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | No long-lived access keys; SSO and workload identity | Prevent | P1 |
| Identity | Least-privilege policies without `ec2:*`, `iam:*` or wildcard actions | Prevent | P1 |
| Organization | SCP or org policy denying unused regions | Prevent | P1 |
| Organization | Deny GPU and very large instance types except in approved accounts | Prevent | P2 |
| Organization | Restrict AI model access to approved accounts and models | Prevent | P2 |
| Quotas | Keep service quotas near actual need | Prevent | P2 |
| SDLC | Secret scanning with push protection | Prevent | P1 |
| Kubernetes | No anonymous API or kubelet access; admission policy blocks unknown images | Prevent | P1 |
| Monitoring | Budgets, cost anomaly detection, threat detection services | Detect | P1 |
| Response | Key revocation and resource clean-up runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List all access keys with age and last use (`aws iam generate-credential-report`); find keys in code with secret scanners across all repositories and images.
- Find regions with any resources or API activity; identify regions you never use.
- Review service quotas for vCPU, GPU instance families and AI model throughput.
- Check whether GuardDuty, Defender for Cloud or Security Command Center is enabled in every account and region.
- Audit Kubernetes clusters for anonymous auth, exposed dashboards and broad `create pods` permissions.

### Phase 2 — Implement

1. **Region guardrail.** Deny actions outside approved regions, exempting global services.

```json
{
  "Sid": "DenyUnapprovedRegions",
  "Effect": "Deny",
  "NotAction": ["iam:*", "organizations:*", "sts:*", "support:*", "cloudfront:*", "route53:*", "budgets:*"],
  "Resource": "*",
  "Condition": {
    "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1", "eu-central-1"] },
    "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/break-glass" }
  }
}
```

2. **Instance-type guardrail** for accounts that do not need GPUs or very large instances.

```json
{
  "Sid": "DenyExpensiveInstanceTypes",
  "Effect": "Deny",
  "Action": "ec2:RunInstances",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": { "StringLike": { "ec2:InstanceType": ["p*", "g*", "*.metal", "*.24xlarge", "*.48xlarge"] } }
}
```

3. **Azure and GCP equivalents.** Use Azure Policy "Allowed locations" and "Allowed virtual machine size SKUs"; in Google Cloud use the `constraints/gcp.resourceLocations` organization policy and keep GPU quotas at zero where unused.

```bash
gcloud resource-manager org-policies allow gcp.resourceLocations \
  in:eu-locations --organization=123456789012
```

4. **Budgets and anomaly alerts.** Create a budget per account with alerts at 50/80/100 percent and enable AWS Cost Anomaly Detection, Azure cost alerts or GCP budget alerts routed to the on-call channel, not only to finance.

```bash
aws ce create-anomaly-monitor --anomaly-monitor \
  '{"MonitorName":"all-services","MonitorType":"DIMENSIONAL","MonitorDimension":"SERVICE"}'
```

5. **Remove long-lived keys.** Move humans to SSO and workloads to instance profiles, IRSA/EKS Pod Identity, Azure managed identities or GCP workload identity; enable secret scanning with push protection.
6. **Kubernetes hardening.** Disable anonymous auth on the API server and kubelet (`--anonymous-auth=false`), restrict `create` on pods and workloads, and enforce an image allowlist with an admission controller such as Kyverno or Gatekeeper.
7. **AI services.** Enable model access only in accounts that need it, restrict `bedrock:InvokeModel` (or equivalent) to named roles, and enable model invocation logging.
8. **Threat detection** enabled organization-wide in all regions, including unused ones, so activity there is still seen.

### Phase 3 — Roll out

- **Pilot:** apply SCPs to a sandbox OU and watch CloudTrail for denied calls for one to two weeks.
- **Broad:** attach to all workload OUs; reduce quotas; enable budgets in every account.
- **Enforce:** add guardrails to the account vending process so new accounts start restricted.
- **Compatibility risks:** region SCPs can break global services or disaster-recovery regions; instance-type denies can block ML teams. **Rollback:** maintain exemption roles and separate OUs for ML and DR rather than detaching SCPs.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Region and instance-type SCPs | Cloud security | S |
| Budgets and anomaly detection | FinOps / cloud platform | S |
| Long-lived key removal | Identity / platform | M |
| Kubernetes hardening | Platform / SRE | M |
| Threat detection rollout | Security operations | S |
| AI service access controls | Cloud security / ML platform | S |

## 7. Verification and testing

- **Guardrails:** in a sandbox account, attempt to launch an instance in an unapproved region and a denied instance type; confirm `UnauthorizedOperation` or explicit-deny errors.
- **Credential hygiene:** credential report shows no active access keys for human users and none older than the rotation limit for workloads.
- **Alerting:** trigger a budget test notification and confirm it reaches on-call; confirm GuardDuty sample findings arrive in the SIEM (`aws guardduty create-sample-findings`).
- **Kubernetes:** confirm anonymous requests to the API server return 401/403 from an authorized test host.

```bash
aws ec2 run-instances --region ap-southeast-2 --image-id ami-PLACEHOLDER \
  --instance-type t3.micro --dry-run   # expect explicit deny from SCP
```

## 8. Detection and monitoring

**Log sources:** CloudTrail, Azure Activity Log, GCP Admin Activity audit logs, billing and cost exports, GuardDuty (for example the `CryptoCurrency:EC2/BitcoinTool.B!DNS` and `Impact:EC2/BitcoinDomainRequest.Reputation` finding types), Defender for Cloud, Kubernetes audit logs, AI service invocation logs.

**Key signals:**
- `RunInstances`, `CreateAutoScalingGroup`, `RequestServiceQuotaIncrease` in unused regions or for GPU types.
- New access keys or IAM users followed by compute launches.
- DNS queries to mining pools from instances or pods; sustained high CPU on new workloads.
- Spikes in AI model invocations or first-time model access.

```spl
index=cloudtrail eventName IN ("RunInstances","RequestServiceQuotaIncrease","CreateAutoScalingGroup")
  NOT awsRegion IN ("eu-west-1","eu-central-1")
| stats count values(awsRegion) AS regions values(requestParameters.instanceType) AS types
  BY userIdentity.arn sourceIPAddress
```

**Expected false positives:** load tests, ML training jobs, disaster-recovery exercises in secondary regions, and new projects not yet registered.

## 9. Incident response playbook

1. **Triage:** identify the principal, how it was obtained, the resources launched and their regions.
2. **Contain:** deactivate the access key or revoke sessions; apply a deny-all SCP to the affected account if needed; stop (do not yet delete) attacker resources to preserve evidence.
3. **Scope:** search all regions for resources created by the principal; check for new identities, keys, trust changes and data access.
4. **Eradicate:** terminate attacker resources, delete persistence, rotate exposed secrets, fix the exposure source (repository, image, workload vulnerability).
5. **Recover:** restore quotas, open a billing case with the provider for fraudulent usage, and validate production workloads.
6. **Lessons learned:** add guardrails to account vending, shorten alerting paths, and add the leak source to secret-scanning coverage.

## 10. Implementation checklist

- [ ] No active long-lived access keys for human users
- [ ] Secret scanning with push protection on all repositories
- [ ] SCP or org policy restricts approved regions
- [ ] GPU and very large instance types denied where not needed
- [ ] Service quotas sized to real need
- [ ] Budgets and cost anomaly alerts route to on-call
- [ ] Threat detection enabled in every account and region
- [ ] Kubernetes anonymous auth disabled and image admission policy enforced
- [ ] AI model access restricted and invocation logging enabled
- [ ] SIEM alert on compute launches in unused regions
- [ ] Incident runbook for key revocation and multi-region clean-up

## 11. References

- AWS Security Incident Response Guide; AWS documentation on remediating compromised AWS credentials
- Amazon GuardDuty finding types documentation
- Microsoft Learn — Azure Policy built-in definitions for allowed locations and VM SKUs
- Google Cloud — Organization policy constraints for resource locations
- CIS Benchmarks for AWS, Azure, Google Cloud and Kubernetes
- MITRE ATT&CK T1496 Resource Hijacking
- NIST SP 800-190 — Application Container Security Guide
