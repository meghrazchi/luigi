# Long-lived access key compromise

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Infostealer](../11-malware-endpoint/13-infostealer.md), [Cloud application and service principal credential abuse](../14-cloud-container/35-cloud-application-and-service-principal-credential-abuse.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md)
> **Standards:** CWE-522 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1552.001 (Unsecured Credentials: Credentials In Files) / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Long-lived cloud credentials (AWS IAM user access keys, GCP user-managed service account keys and HMAC keys, Azure storage account keys and service principal client secrets) remain valid until someone revokes them, carry no MFA, and work from anywhere on the internet. Whatever the leak vector — a developer laptop hit by an infostealer, an old backup, a shared config file, a contractor's machine — the attacker gets durable, silent access. [Exposed secrets / keys](03-exposed-secrets-keys.md) covers stopping keys from leaking through code, images and CI; this plan covers the key lifecycle itself: reducing how many exist, how long they live, where they can be used from, and how quickly misuse is noticed. The control that matters most is eliminating long-lived keys in favour of short-lived federated credentials, and binding any that must remain to a network or identity perimeter.

## 2. How the attack works

A long-lived key is a bearer credential: possession alone authenticates. Unlike a console password it cannot be protected by MFA at sign-in, and unlike a federated session it does not expire on its own.

In depth:
- **Where keys are stolen from.** Developer workstations (`~/.aws/credentials`, `gcloud` credential stores, service account JSON files in download folders), infostealer logs sold on markets, configuration of third-party tools, laptops of departed staff, backups and disk images, and internal wikis or tickets. The leak itself is often never seen by the victim.
- **How they are used.** The attacker validates the key with a harmless identity call, enumerates permissions, then pursues a goal: cryptomining, bulk data download, using AI model endpoints, spam via email services, or creating further keys and users for persistence. Activity is often launched in regions the victim never uses.
- **Why age matters.** Old keys tend to belong to forgotten automation or departed users, are excluded from monitoring baselines, and have accumulated permissions. A key unused for months that suddenly becomes active is one of the strongest compromise signals.
- **Provider specifics.** AWS long-term keys have the `AKIA` prefix (temporary keys use `ASIA`), and the owning account of any key can be derived from the key ID. GCP service account keys are valid until deleted unless an expiry constraint is set. Azure storage account keys grant full data-plane access to the account and bypass Entra ID authorization entirely; client secrets on app registrations can be valid for up to two years from the portal.

It matters because key compromise remains one of the most common initial-access vectors in cloud incident reports, and because a valid key generates normal-looking API traffic.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Key stolen from laptop, backup or tool config"] --> A2["Attacker validates key from own infrastructure"]
    A2 --> A3["Permission enumeration"]
    A3 --> A4["Abuse: mining, data theft, new keys"]
    A4 --> A5["Persistence via additional users or keys"]
    C1["Replace keys with federation and SSO"] -.blocks.-> A1
    C2["Network and VPC perimeter conditions on key holders"] -.blocks.-> A2
    C3["Short maximum key age and auto-expiry"] -.blocks.-> A2
    C4["Least privilege and region deny SCP"] -.blocks.-> A4
    C5["Deny key creation outside break-glass"] -.blocks.-> A5
    D1["Dormant key reactivated or new ASN alert"] -.detects.-> A2
    D2["GuardDuty and Defender anomalous API findings"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** a long-lived key exists and is valid; it is usable from outside the organization's network; the attacker obtains a copy by any means.
- **Assets at risk / impact:** everything the key's principal can reach; financial loss from resource abuse; data breach; persistence if the key can create other credentials.
- **Affected environments:** AWS IAM users, AWS root access keys, GCP service account keys and Cloud Storage HMAC keys, GCP API keys, Azure storage account keys, Azure service principal client secrets and certificates, Azure DevOps and other platform PATs that reach cloud resources.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Humans via SSO (IAM Identity Center, Entra ID, Cloud Identity); workloads via roles and federation | Prevent | P1 |
| Organization | Deny key creation (`iam.disableServiceAccountKeyCreation`, SCP on `iam:CreateAccessKey`) | Prevent | P1 |
| Lifetime | Max key age (`iam.serviceAccountKeyExpiryHours`, storage key expiry policy, app credential lifetime policy) | Prevent | P1 |
| Perimeter | `aws:SourceIp` / `aws:SourceVpce` conditions on remaining IAM users; VPC Service Controls | Prevent | P2 |
| Azure storage | Disable Shared Key authorization (`allowSharedKeyAccess=false`) | Prevent | P1 |
| Hygiene | Disable unused keys after 45–90 days; quarterly owner attestation | Prevent | P2 |
| Monitoring | Dormant-key reactivation, new ASN/geo, region anomalies; GuardDuty / Defender / SCC findings | Detect | P1 |
| Response | One-step key deactivation runbook and provider abuse notifications routed to SOC | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: generate the credential report and list every active key with `access_key_N_last_rotated`, `access_key_N_last_used_date` and the owning user; separately confirm no root access keys (`AccountAccessKeysPresent` in `aws iam get-account-summary`).
- GCP: list user-managed keys per service account (`gcloud iam service-accounts keys list --managed-by=user`) and HMAC keys; use the service account key insights in Recommender / Active Assist to find unused keys.
- Azure: list app registrations with client secrets and their end dates; list storage accounts where `allowSharedKeyAccess` is not `false`.
- For each key record: owner, purpose, age, last use, permissions, and whether a federated alternative exists.

```bash
aws iam generate-credential-report >/dev/null
aws iam get-credential-report --query Content --output text | base64 -d \
  | awk -F, 'NR==1 || $9=="true" || $14=="true" {print $1","$9","$10","$11","$14","$15","$16}'
# columns: user, key1 active, key1 last rotated, key1 last used, key2 active, ...
```

### Phase 2 — Implement

1. **Retire human keys.** Move engineers to IAM Identity Center with `aws configure sso` / `aws sso login`, `gcloud auth login` with user credentials, and `az login`; delete IAM user keys for humans.
2. **Retire workload keys.** Use instance/task roles, Lambda execution roles, GCP attached service accounts and Workload Identity Federation, and Azure managed identities or federated credentials. For on-premises servers, use AWS IAM Roles Anywhere or Azure Arc-enabled server managed identity instead of static keys.
3. **Stop new keys at the organization level.** GCP: enforce `iam.disableServiceAccountKeyCreation` and `iam.disableServiceAccountKeyUpload`. AWS: SCP denying `iam:CreateAccessKey` except for a break-glass role.
4. **Cap lifetime of the exceptions.** GCP `iam.serviceAccountKeyExpiryHours`; Azure storage `keyPolicy.keyExpirationPeriodInDays` plus Azure Policy to audit it; Entra app management policy restricting password credential lifetime.

```bash
gcloud resource-manager org-policies enable-enforce \
  iam.disableServiceAccountKeyCreation --organization=123456789012
az storage account update -n stprodlogs -g rg-prod --allow-shared-key-access false
az storage account update -n stlegacy -g rg-prod --key-exp-days 90
```

5. **Bind remaining AWS IAM user keys to a perimeter.** Attach a deny for requests that do not come from the expected network or VPC endpoint, so a stolen copy is useless elsewhere.

```json
{
  "Sid": "DenyOutsideCorpNetwork",
  "Effect": "Deny",
  "Action": "*",
  "Resource": "*",
  "Condition": {
    "NotIpAddress": { "aws:SourceIp": ["203.0.113.0/24"] },
    "StringNotEqualsIfExists": { "aws:SourceVpce": "vpce-0a1b2c3d4e5f67890" },
    "BoolIfExists": { "aws:ViaAWSService": "false" }
  }
}
```

6. **Automate rotation and dormancy.** Enable AWS Config managed rules `access-keys-rotated` and `iam-user-unused-credentials-check`; a scheduled function deactivates keys unused for 90 days (status `Inactive`, not deletion) and notifies the owner.
7. **Deny unused regions** with an SCP on `aws:RequestedRegion` so a stolen key cannot launch resources where nobody looks.
8. **Route provider notices.** Make sure the security alternate contact on AWS accounts, Azure security contacts and GCP Essential Contacts deliver to the SOC; providers notify when they detect exposed keys and AWS may attach a quarantine managed policy to the affected user.

### Phase 3 — Roll out

- **Pilot:** one team migrates from IAM user keys to SSO and roles; measure friction and tooling gaps (third-party tools lacking SSO support).
- **Broad:** org-wide key-creation deny with an exception process; deactivate dormant keys in waves with two-week notice.
- **Enforce:** keys older than the policy age are automatically deactivated; new exceptions require a ticket with owner, expiry and perimeter condition.
- **Compatibility risks:** legacy on-premises tools, SaaS integrations requiring a static key, Shared Key–dependent storage clients (older SDKs, some Azure services). **Rollback:** reactivate a deactivated key (`aws iam update-access-key --status Active`) — this is why deactivation precedes deletion.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key inventory and owner attestation | Cloud IAM engineer | M |
| SSO migration for humans | Identity team | M |
| Workload migration to roles/federation | Application teams with platform | L |
| Org constraints and SCPs | Cloud platform team | S |
| Dormancy automation | DevOps | S |
| Anomalous key-usage detections | Detection engineering | S |

## 7. Verification and testing

- Credential report: no human users with active keys; no keys older than the policy limit outside the exception register; root has no keys.
- `gcloud resource-manager org-policies describe iam.disableServiceAccountKeyCreation --organization=<id>` shows enforcement; attempting key creation in a test project fails.
- `az storage account show --query allowSharedKeyAccess` returns `false` for in-scope accounts; Azure Policy compliance is 100%.
- Authorized test: use an exception key from outside the allowed network in a sandbox account and confirm `AccessDenied` from the perimeter policy.
- Config rules `access-keys-rotated` and `iam-user-unused-credentials-check` report compliant.

## 8. Detection and monitoring

- **Log sources:** CloudTrail, GuardDuty, IAM credential report; Azure storage logs (authentication type `AccountKey`), Entra service principal sign-in logs, Defender for Cloud; GCP Cloud Audit Logs and Security Command Center.
- **Signals:** a key inactive for 30+ days becomes active; first use from a new ASN or country; `GetCallerIdentity` followed by enumeration bursts; API calls in disabled regions; GuardDuty findings such as `UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom`, `Recon:IAMUser/MaliciousIPCaller` and `Discovery:IAMUser/AnomalousBehavior`; Azure storage requests using Shared Key from unknown IPs.

```spl
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId=AKIA*
| stats min(_time) as first_today values(sourceIPAddress) as ips dc(awsRegion) as regions
    by userIdentity.accessKeyId, userIdentity.userName
| lookup key_last_seen_baseline accessKeyId as userIdentity.accessKeyId OUTPUT last_seen
| where isnull(last_seen) OR first_today - last_seen > 30*86400 OR regions > 2
| table userIdentity.userName userIdentity.accessKeyId ips regions last_seen
```

`key_last_seen_baseline` is a placeholder lookup maintained by a scheduled search.

- **Expected false positives:** quarterly batch jobs, disaster-recovery tests, engineers on new networks; suppress per key with a documented schedule.

## 9. Incident response playbook

1. **Triage:** identify the principal owning the key (`aws sts get-access-key-info` gives the account), first and last use, source IPs, and actions since the suspected leak.
2. **Contain:** deactivate the key immediately; revoke sessions created from it (temporary credentials obtained with `GetSessionToken` or `AssumeRole` survive key deactivation until expiry, so add a deny on `aws:TokenIssueTime`); for Azure storage, rotate both account keys; for GCP, disable the key.
3. **Eradicate:** remove users, keys, roles, instances, functions and other resources created by the attacker in all regions; check billing for unexpected services.
4. **Recover:** replace the key with a federated credential where possible; otherwise issue a new key with perimeter conditions and the shortest viable lifetime.
5. **Lessons learned:** determine the leak source (endpoint, backup, tool), add it to [Exposed secrets / keys](03-exposed-secrets-keys.md) scanning or endpoint hardening, and shorten the dormancy threshold if the key was old.

## 10. Implementation checklist

- [ ] Inventory of every long-lived key with owner, age, last use and purpose
- [ ] No human IAM user access keys; SSO for all engineers
- [ ] No root access keys in any account
- [ ] Workloads use roles, managed identities or workload identity federation
- [ ] Key creation denied org-wide with break-glass exception
- [ ] GCP key expiry constraint and Azure storage key expiry set
- [ ] Azure Shared Key authorization disabled where supported
- [ ] Remaining IAM user keys bound to IP or VPC endpoint conditions
- [ ] Unused-region SCP in place
- [ ] Dormant keys auto-deactivated after 90 days
- [ ] Alerts on dormant-key reactivation and new-ASN usage
- [ ] Security contacts receive provider exposed-key notifications

## 11. References

- AWS IAM User Guide — Managing access keys for IAM users; Security best practices in IAM
- AWS Config managed rules — access-keys-rotated, iam-user-unused-credentials-check
- AWS IAM Roles Anywhere User Guide
- Google Cloud — Best practices for managing service account keys; Organization policy constraints for service accounts
- Microsoft Learn — Prevent Shared Key authorization for an Azure Storage account; Configure a key expiration policy
- Microsoft Learn — Microsoft Entra application authentication methods policy (app management policies)
- CIS AWS, Azure and GCP Foundations Benchmarks — credential rotation and unused credential recommendations
- MITRE ATT&CK T1078.004, T1552.001
