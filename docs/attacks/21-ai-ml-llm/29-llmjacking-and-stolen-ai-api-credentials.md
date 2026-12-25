# LLMjacking and stolen AI API credentials

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [API key and token abuse](../17-other/04-api-key-token-abuse.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Model routing, substitution and downgrade attacks](../21-ai-ml-llm/50-model-routing-substitution-and-downgrade-attacks.md), [AI service misuse by threat actors](../21-ai-ml-llm/53-ai-service-misuse-by-threat-actors.md)
> **Standards:** CWE-798 / MITRE ATT&CK T1496.004 Cloud Service Hijacking, T1078.004 Valid Accounts: Cloud Accounts, T1552 Unsecured Credentials / OWASP Top 10 for LLM Applications 2025 LLM10 Unbounded Consumption

## 1. Summary

LLMjacking is the theft and abuse of credentials that grant access to hosted AI models: cloud accounts with Amazon Bedrock, Azure OpenAI or Google Vertex AI enabled, and direct API keys for model providers. Attackers use the access to run models at the victim's expense, resell it through proxy services, or generate content the provider's own accounts would refuse, leaving the victim with large bills, quota exhaustion and possible association with abusive content. The term was coined by Sysdig's threat research team in 2024, which estimated costs could exceed tens of thousands of dollars per day for a fully abused account. The control that matters most is eliminating long-lived AI keys in favour of workload identity, combined with hard spending and quota limits and alerting on model access from unexpected principals or regions.

## 2. How the attack works

AI model access is a monetisable resource, like compute for cryptomining, but typically requires no software to be deployed: a valid credential and an API call are enough.

In depth:
- **Credential acquisition.** Keys leak in public repositories, client-side code and mobile apps, CI logs, container images, `.env` files on exposed web servers and infostealer logs. Cloud credentials are also stolen via vulnerable internet-facing applications; the first documented LLMjacking campaign started from an exploited web framework vulnerability that exposed cloud keys.
- **Reconnaissance with low noise.** Attackers check which models are enabled and whether invocation logging is configured, using read-only or deliberately invalid requests that reveal access without generating content. On AWS, reported activity included calls such as `GetModelInvocationLoggingConfiguration` and model-availability queries.
- **Enabling access.** With enough IAM permissions, attackers request access to additional foundation models or raise quotas in regions the victim never uses.
- **Monetisation.** Access is resold through reverse-proxy services that front many stolen keys, or used directly for role-play chat, content generation that violates provider policies, spam and phishing generation. Microsoft's 2025 legal action against the group it tracks as Storm-2139 described stolen Azure OpenAI credentials used to bypass safety controls and resell access.
- **Evasion.** Activity is spread across regions and keys; logging may be disabled if permissions allow; usage is timed to look like normal workloads.

Why it matters: model invocation is expensive, bills arrive late, and many organisations have AI services enabled in accounts without budgets or monitoring. Beyond cost, the victim's tenant becomes the source of policy-violating content, which can trigger provider suspension of the account that production features depend on.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Credential leaks via repo, client app, logs or exploited server"] --> B["Attacker validates key or cloud credential"]
    B --> C["Enumerates enabled models and logging status"]
    C --> D["Enables extra models or regions"]
    D --> E["High-volume invocation or resale via proxy"]
    E --> F["Large bill, quota exhaustion, abusive content in tenant"]
    WI["Workload identity, no long-lived AI keys"] -.blocks.-> A
    SS["Secret scanning with push protection"] -.blocks.-> A
    SCP["Org policy: deny AI services outside approved accounts and regions"] -.blocks.-> D
    LP["Least-privilege invoke-only roles, no model-access admin"] -.blocks.-> D
    BUD["Hard spend limits and quotas per project"] -.blocks.-> F
    C --> DET1["Alert on logging-config reads and model enumeration"]
    E --> DET2["Cost and token anomaly alerts"]
```

## 4. Threat model

- **Preconditions:** a usable credential with model invoke permission is exposed; AI services are enabled in accounts or regions without monitoring; no spend caps; invocation logging is off; IAM permits enabling new models.
- **Assets at risk / impact:** direct financial loss, exhausted quotas causing production outages, account suspension by the provider, reputational and legal exposure from generated content, and a foothold for broader cloud compromise if the stolen credential has wider rights.
- **Affected environments:** AWS Bedrock, Azure OpenAI and Azure AI Foundry, Google Vertex AI, direct model provider APIs (OpenAI, Anthropic, Mistral and others), internal AI gateways holding upstream keys, and applications that ship keys to clients.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Workload identity (IAM roles, managed identity, service account federation) instead of static keys | Prevent | P1 |
| Identity | Disable key-based auth on cloud AI resources where supported | Prevent | P1 |
| Secrets | Secret scanning with push protection; no keys in client apps; vault-issued keys with rotation | Prevent | P1 |
| Architecture | Central AI gateway holds upstream keys; apps authenticate to gateway with their own identity | Prevent | P1 |
| Policy | Organisation policy denying AI services outside approved accounts and regions | Prevent | P1 |
| IAM | Invoke-only roles scoped to specific model ARNs; model-access and quota changes restricted to admins | Prevent | P1 |
| Cost | Provider spend limits, project budgets, quota caps and cost anomaly detection | Detect/Prevent | P1 |
| Logging | Model invocation logging and cloud audit logs to protected central storage | Detect | P1 |
| Detection | Alerts on enumeration, logging-config reads, model-access changes and unusual regions | Detect | P1 |
| Response | Key revocation and rotation runbook; provider abuse contact | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every place AI model access exists: cloud accounts and regions with Bedrock, Azure OpenAI or Vertex AI enabled; direct provider organisations, projects and keys; gateways.
- For each key, record owner, age, scope, last use and where it is stored.
- Search code, CI variables, container images and mobile and web bundles for provider key formats with a secret scanner.
- Check whether invocation logging is enabled, whether budgets and spend limits exist, and which principals can enable model access or change quotas.

### Phase 2 — Implement

1. **Replace static keys with workload identity.** Use IAM roles for Bedrock, managed identities with Microsoft Entra ID for Azure OpenAI, and service-account federation for Vertex AI. Then disable key auth on Azure AI resources.

```bicep
resource aoai 'Microsoft.CognitiveServices/accounts@2023-05-01' = {
  name: 'aoai-prod-weu'
  location: 'westeurope'
  kind: 'OpenAI'
  sku: { name: 'S0' }
  properties: {
    customSubDomainName: 'aoai-prod-weu'
    disableLocalAuth: true          // Entra ID only, no API keys
    publicNetworkAccess: 'Disabled' // reach via private endpoint
  }
}
```

2. **Fence AI services with organisation policy.** Deny Bedrock outside approved accounts and regions, and reserve model-access changes for a platform role (AWS SCP example; adapt actions to your provider's current IAM reference).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "DenyBedrockOutsideApprovedRegions", "Effect": "Deny",
      "Action": "bedrock:*", "Resource": "*",
      "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1"] } } },
    { "Sid": "OnlyPlatformRoleManagesModelAccess", "Effect": "Deny",
      "Action": ["bedrock:PutFoundationModelEntitlement", "bedrock:PutUseCaseForModelAccess"],
      "Resource": "*",
      "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/ai-platform-admin" } } }
  ]
}
```

Attach a blanket deny for `bedrock:*` to organisational units that do not use AI at all.

3. **Scope invoke permissions.** Application roles get `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` (and Converse equivalents) only on the specific model resources they need.
4. **Centralise provider keys in a gateway.** Where a provider only supports API keys, store them in a vault, inject them into an internal AI gateway only, and give applications per-app gateway credentials with per-app rate and spend limits. Never ship provider keys in browser or mobile clients.
5. **Use provider project controls.** Create separate projects or workspaces per application with restricted key permissions, model allowlists and monthly spend limits where the provider supports them; rotate keys on a schedule and delete unused keys.
6. **Enable logging and cost guardrails.** Turn on model invocation logging (for example Bedrock model invocation logging to a protected bucket), send cloud audit logs to a central account, configure budgets with alerts and anomaly detection, and lower service quotas in unused regions.
7. **Turn on secret scanning with push protection** in source control and scan CI logs and images for provider key formats.

### Phase 3 — Roll out

- **Pilot:** move one application to workload identity and the gateway; apply the SCP to a sandbox OU; tune cost anomaly thresholds.
- **Broad:** migrate remaining applications; disable key auth on all Azure AI resources; enforce region and model-access policies org-wide.
- **Enforce:** block creation of new long-lived AI keys outside the platform team; require budgets on every AI-enabled account or project.
- **Compatibility risks:** SDKs or third-party tools that only support API keys; region restrictions breaking models only available elsewhere or cross-region inference profiles that route requests to other regions (include those regions or test before enforcing); logging cost and sensitivity of stored prompts. **Rollback:** temporary scoped exceptions with expiry; keep detections active during exceptions.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| AI access and key inventory | Cloud security / AI platform | S |
| Workload identity migration | Application teams / platform engineering | M |
| Organisation policies and IAM scoping | Cloud platform team | M |
| AI gateway with per-app limits | AI platform team | M |
| Budgets, quotas and anomaly detection | FinOps / cloud platform | S |
| Detections and response runbook | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy tests:** from a test account under the restricted OU, confirm Bedrock calls in a non-approved region and model-access changes by non-platform roles are denied (use IAM policy simulator or a controlled call).
- **Key auth check:** confirm `disableLocalAuth` is true on all Azure AI accounts (Azure Policy compliance or `az cognitiveservices account show --query properties.disableLocalAuth`).
- **Inventory check:** list provider keys and IAM access keys older than the rotation period; expect none.
- **Secret scanning test:** push a provider-format test string to a scratch repository and confirm push protection blocks it.
- **Detection test:** in a sandbox account, call the logging-configuration read API with a test principal and confirm the alert fires.
- **Budget test:** confirm budget alerts and spend limits exist for each AI-enabled account and project.

## 8. Detection and monitoring

**Log sources:** AWS CloudTrail (Bedrock events), Bedrock model invocation logs, Azure Activity Log and diagnostic logs for Azure AI resources, Google Cloud Audit Logs for Vertex AI, provider usage dashboards and admin APIs, cost and billing anomaly alerts, AI gateway logs, secret-scanning alerts.

**Key signals:**
- Reads of invocation logging configuration, or model enumeration, by principals that do not normally use AI.
- Model-access or quota changes outside change windows.
- Invocations from new regions, new source IPs, or by IAM users with long-lived keys.
- Token usage or cost far above baseline, especially at night or on weekends.
- Use of a provider key from IPs outside your egress ranges.

```yaml
title: Bedrock reconnaissance or model access change
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 'bedrock.amazonaws.com'
    eventName:
      - 'GetModelInvocationLoggingConfiguration'
      - 'DeleteModelInvocationLoggingConfiguration'
      - 'PutUseCaseForModelAccess'
      - 'PutFoundationModelEntitlement'
  filter_platform:
    userIdentity.arn|contains: ':role/ai-platform-admin'
  condition: selection and not filter_platform
level: high
```

**Expected false positives:** platform engineers configuring new accounts, infrastructure-as-code pipelines, security posture tools that read logging configuration, legitimate load tests.

## 9. Incident response playbook

1. **Triage:** confirm unauthorised usage from billing, invocation logs and audit logs; identify the credential, principal and regions involved.
2. **Contain:** revoke or deactivate the key or access key immediately; apply a deny policy on AI services for the affected account; lower quotas to zero in abused regions.
3. **Scope:** trace how the credential leaked (repository, image, server, infostealer); check what else the credential could access and whether attackers created users, roles or keys.
4. **Eradicate:** remove attacker-created identities and resources; restore logging configuration; fix the leak source and purge the secret from history and artifacts.
5. **Recover:** issue new credentials via workload identity; contact the provider's support or abuse team about fraudulent charges and content generated from the tenant; confirm production quotas.
6. **Lessons learned:** extend secret scanning to the leak source, add the observed indicators to detections, and enforce budgets where they were missing.

## 10. Implementation checklist

- [ ] Inventory of AI-enabled accounts, regions, projects and keys
- [ ] Workload identity used for cloud AI services
- [ ] Key-based auth disabled on Azure AI resources
- [ ] Provider keys only in vault and AI gateway, never in clients
- [ ] Organisation policy denies AI services outside approved accounts and regions
- [ ] Model-access and quota changes restricted to a platform role
- [ ] Invoke permissions scoped to specific models
- [ ] Secret scanning with push protection for provider key formats
- [ ] Invocation logging and audit logs centralised and protected
- [ ] Budgets, spend limits and cost anomaly detection on every AI project
- [ ] Alerts for reconnaissance, logging changes and unusual regions
- [ ] Revocation and provider-contact runbook tested

## 11. References

- Sysdig Threat Research Team, "LLMjacking: Stolen Cloud Credentials Used in New AI Attack" (2024) and follow-up reports
- Microsoft Digital Crimes Unit, public statements on legal action against Storm-2139 (2025)
- OWASP Top 10 for LLM Applications 2025 — LLM10 Unbounded Consumption
- MITRE ATT&CK T1496.004 Resource Hijacking: Cloud Service Hijacking; T1078.004 Valid Accounts: Cloud Accounts; T1552 Unsecured Credentials
- AWS documentation: Amazon Bedrock security, IAM for Bedrock, model invocation logging, Service Control Policies, AWS Budgets and Cost Anomaly Detection
- Microsoft Learn: Azure OpenAI managed identity and disabling local authentication for Azure AI services
- Google Cloud: Vertex AI access control and Cloud Audit Logs
- OWASP Secrets Management Cheat Sheet
