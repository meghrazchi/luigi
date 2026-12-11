# Cloud logging tampering

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md), [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md), [Exposed secrets keys](../14-cloud-container/03-exposed-secrets-keys.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** CWE-778 / MITRE ATT&CK T1562.008 / OWASP Top 10 2021 A09 Security Logging and Monitoring Failures

## 1. Summary

Cloud logging tampering is an attacker with cloud credentials disabling, redirecting, filtering or deleting audit logs (CloudTrail, Azure Activity and diagnostic logs, Google Cloud Audit Logs) to hide what they do next. It is usually an early step after gaining privileged access, and it blinds the SOC exactly when visibility matters most. The control that matters most is making the audit trail tamper-resistant from inside workload accounts: an organization-level trail delivered to a separate, locked log-archive account with object lock, protected by SCPs that deny logging changes.

## 2. How the attack works

Cloud audit logs are configured by API like any other resource. An identity with sufficient rights can switch them off or quietly reduce what they capture, and most attackers who reach admin level try this before doing anything noisy.

In depth:
- **Stopping or deleting trails.** AWS `StopLogging`, `DeleteTrail` or `UpdateTrail`; deleting Azure diagnostic settings; deleting or disabling Google Cloud log sinks.
- **Selective blinding.** Changing event selectors to drop data events or management write events, adding exclusion filters to Google Cloud sinks, or removing categories from Azure diagnostic settings. The trail still "exists", so a simple health check passes.
- **Redirecting delivery.** Pointing a trail or sink at an attacker-controlled bucket, or changing the KMS key so logs become unreadable.
- **Destroying stored logs.** Deleting objects or applying short lifecycle rules on the log bucket, or deleting a Log Analytics workspace or log bucket.
- **Disabling detection services.** Suspending GuardDuty detectors, Security Hub, Defender for Cloud plans or Security Command Center.
- **Region gaps.** Operating in regions where logging or detection was never enabled.

Real incidents in the cloud ransomware and data-theft space routinely include these steps. Root causes are admin roles that include logging permissions in every account, logs stored in the same account they describe, and no alerting on logging configuration changes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains privileged cloud credentials"] --> B["Disables or filters audit trail"]
    B --> C["Deletes or redirects stored logs"]
    C --> D["Disables threat detection services"]
    D --> E["Performs hidden actions"]
    O["Organization trail owned by management account"] -.blocks.-> B
    S["SCP denying logging changes"] -.blocks.-> B
    K["Separate log-archive account with Object Lock"] -.blocks.-> C
    G["SCP protecting GuardDuty and Security Hub"] -.blocks.-> D
    B --> D1["Alert on StopLogging DeleteTrail UpdateTrail"]
    C --> D2["Alert on log delivery gap"]
```

## 4. Threat model

- **Preconditions:** attacker holds an identity with permissions on logging resources (`cloudtrail:*`, `logging.sinks.*`, `Microsoft.Insights/diagnosticSettings/*`) or on the bucket/workspace storing logs; logs reside where that identity can reach.
- **Assets at risk / impact:** forensic visibility and detection coverage; compliance evidence (PCI DSS, SOC 2, ISO 27001 logging requirements); ability to scope breaches and meet notification duties.
- **Affected environments:** AWS CloudTrail, CloudWatch Logs, GuardDuty, Security Hub, Config; Azure Activity Log, diagnostic settings, Log Analytics, Defender for Cloud; Google Cloud Audit Logs, Log Router sinks, log buckets, Security Command Center; Kubernetes audit logs in managed clusters.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Organization-wide trail / tenant-level export to a dedicated log-archive account | Prevent | P1 |
| Storage | S3 Object Lock (compliance mode) or immutable storage on log buckets | Prevent | P1 |
| Guardrail | SCP denying CloudTrail, Config, GuardDuty changes outside security role | Prevent | P1 |
| Integrity | CloudTrail log file validation enabled | Detect | P1 |
| IAM | Remove logging permissions from workload admin roles | Prevent | P2 |
| Coverage | Logging and detection enabled in all regions, including unused ones | Prevent | P2 |
| Monitoring | Real-time alerts on logging configuration changes and delivery gaps | Detect | P1 |
| SIEM | Logs streamed off-platform to SIEM with independent retention | Detect | P2 |
| Response | Playbook to restore logging and assume compromise | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: `aws cloudtrail describe-trails` and `get-trail-status` in every account and region; confirm an organization trail exists, is multi-region, includes management events (read and write), and has log file validation.
- Identify where log buckets live and who can write, delete or change lifecycle on them.
- Azure: confirm the Activity Log and Entra ID logs export via diagnostic settings at subscription and tenant level to a workspace in a dedicated security subscription.
- Google Cloud: list aggregated sinks at the organization level (`gcloud logging sinks list --organization=ORG_ID`), log bucket retention and lock status, and exclusion filters.
- List which roles hold logging-modification permissions and detection-service permissions.
- Confirm GuardDuty / Defender / SCC is enabled in every region and account, with delegated administration.

### Phase 2 — Implement

1. **Organization trail to a log-archive account.** Create a multi-region organization trail from the management account (or delegated admin) delivering to a bucket in a dedicated log-archive account, with SSE-KMS and log file validation.

```bash
aws cloudtrail create-trail --name org-trail \
  --s3-bucket-name org-log-archive-trail \
  --is-organization-trail --is-multi-region-trail \
  --enable-log-file-validation \
  --kms-key-id arn:aws:kms:us-east-1:999988887777:key/EXAMPLE-KEY-ID
aws cloudtrail start-logging --name org-trail
```

2. **Immutable storage.** Enable S3 Object Lock in compliance mode with retention matching policy (for example 365 days), versioning on, and a bucket policy denying deletes except by the lifecycle process.

```hcl
resource "aws_s3_bucket_object_lock_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
}
```

3. **SCP guardrail.** Deny logging and detection changes in all member accounts except a break-glass security role.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ProtectSecurityTelemetry",
    "Effect": "Deny",
    "Action": [
      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
      "cloudtrail:PutEventSelectors", "config:StopConfigurationRecorder",
      "config:DeleteConfigurationRecorder", "guardduty:DeleteDetector",
      "guardduty:UpdateDetector", "guardduty:DisassociateFromMasterAccount",
      "securityhub:DisableSecurityHub"
    ],
    "Resource": "*",
    "Condition": { "ArnNotLike": {
      "aws:PrincipalArn": "arn:aws:iam::*:role/SecurityBreakGlass" } }
  }]
}
```

4. **Azure.** Export the Activity Log of every subscription with a policy (built-in "Configure Azure Activity logs to stream to specified Log Analytics workspace" or equivalent `DeployIfNotExists` policy); place the workspace in a security subscription; apply resource locks (`CanNotDelete`) and restrict `Microsoft.Insights/diagnosticSettings/delete` via custom role design; use immutable storage for blob archives.
5. **Google Cloud.** Create an aggregated organization sink to a log bucket in a dedicated project, set retention and lock the bucket (`gcloud logging buckets update BUCKET --location=global --locked --retention-days=365`); enable Data Access audit logs for sensitive services; restrict `logging.sinks.*` and `logging.buckets.*` to the security team.
6. **Remove logging rights from workload admins.** Ensure custom admin roles and permission sets exclude `cloudtrail:*`, `logging.*` and diagnostic settings write permissions.
7. **Stream to SIEM.** Forward logs to an external SIEM so a cloud-side deletion does not erase the copy.

### Phase 3 — Roll out

- **Pilot:** apply the SCP to a sandbox OU and confirm deployments and pipelines still work.
- **Broad:** attach to all workload OUs; enable organization trail and aggregated sinks; migrate legacy per-account trails after the org trail is verified.
- **Enforce:** AWS Config / Azure Policy / Organization Policy continuously verifies logging state; deviations raise high-severity alerts.
- **Compatibility risks:** Object Lock compliance mode cannot be shortened, so size retention carefully; SCPs can block legitimate tooling that manages trails. **Rollback:** detach the SCP from the OU; Object Lock settings cannot be rolled back, so test in a sandbox first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Log-archive account and org trail / sinks | Cloud platform team | M |
| Immutable storage and retention design | Cloud security / compliance | S |
| SCP and policy guardrails | Cloud security | S |
| Role permission cleanup | IAM team | M |
| SIEM streaming | Security operations | M |
| Detection rules for tampering and gaps | Detection engineering | S |

## 7. Verification and testing

- **Trail status:** `aws cloudtrail get-trail-status --name org-trail` shows `IsLogging: true` and a recent `LatestDeliveryTime`.
- **Integrity:** run `aws cloudtrail validate-logs --trail-arn ARN --start-time 2026-01-01T00:00:00Z` and confirm no invalid or missing digest files.
- **Guardrail test:** from a member-account admin role in a sandbox, attempt `StopLogging` on a test trail and confirm `AccessDenied` with an explicit deny from the SCP.
- **Immutability:** attempt to delete a log object version in a test bucket and confirm Object Lock refuses it.
- **Coverage:** AWS Config rules `cloudtrail-enabled`, `multi-region-cloudtrail-enabled`, `cloud-trail-log-file-validation-enabled` all compliant; Azure Policy compliance for activity log export; Google Cloud log bucket shows `locked: true`.
- **Gap detection drill:** pause delivery in a test environment and confirm the gap alert fires.

## 8. Detection and monitoring

**Log sources:** CloudTrail management events (they are still captured by the org trail when a member trail is altered), Azure Activity Log, Google Cloud Admin Activity audit logs, SIEM ingestion health metrics.

**Key signals:**
- AWS `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `DisableSecurityHub`, `StopConfigurationRecorder`, `PutBucketLifecycleConfiguration` on log buckets.
- Azure `Microsoft.Insights/diagnosticSettings/delete`; Google Cloud `google.logging.v2.ConfigServiceV2.DeleteSink`, `UpdateSink`, `CreateExclusion`.
- Ingestion volume dropping to zero for an account, region or source.

```yaml
title: Cloud Audit Logging Disabled or Modified
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource:
      - cloudtrail.amazonaws.com
      - guardduty.amazonaws.com
      - config.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
      - UpdateTrail
      - PutEventSelectors
      - DeleteDetector
      - StopConfigurationRecorder
  condition: selection
level: high
```

**Expected false positives:** planned changes by the security team through IaC, account decommissioning, and initial onboarding of new accounts.

## 9. Incident response playbook

1. **Triage:** identify the principal, source IP and session that changed logging; treat it as confirmed compromise unless a change ticket matches.
2. **Contain:** restore logging immediately (`start-logging`, recreate sinks or diagnostic settings), disable the principal's credentials, and revoke active sessions.
3. **Scope:** use the organization trail, SIEM copy and other sources (VPC Flow Logs, S3 server access logs, provider-side logs) to reconstruct activity during the gap.
4. **Eradicate:** remove persistence the attacker created (new users, keys, roles, trust policies), and close the access path.
5. **Recover:** apply the SCP and immutable storage if missing; verify log validation digests for the period.
6. **Lessons learned:** document the visibility gap for regulators if required, and add the missing guardrail or alert.

## 10. Implementation checklist

- [ ] Multi-region organization trail with log file validation enabled
- [ ] Logs delivered to a dedicated log-archive account / project / subscription
- [ ] Object Lock or immutable storage with defined retention
- [ ] SCP denies logging and detection-service changes outside a break-glass role
- [ ] Azure activity and Entra logs exported by policy to a security workspace
- [ ] Google Cloud aggregated sink to a locked log bucket
- [ ] Workload admin roles have no logging-modification permissions
- [ ] Detection services enabled in all regions and accounts
- [ ] Logs streamed to SIEM with independent retention
- [ ] Alerts on logging configuration changes and ingestion gaps
- [ ] Periodic `validate-logs` and guardrail tests
- [ ] IR playbook for restoring logging and reconstructing gaps

## 11. References

- AWS CloudTrail User Guide — Creating a trail for an organization and validating log file integrity
- AWS Security Reference Architecture — Log Archive account
- Amazon S3 User Guide — Object Lock
- Microsoft Learn — Azure Monitor diagnostic settings and Activity Log
- Google Cloud Logging — Aggregated sinks and log bucket locking
- MITRE ATT&CK T1562.008 Impair Defenses: Disable or Modify Cloud Logs
- CIS Amazon Web Services Foundations Benchmark — Logging section
- NIST SP 800-92 Guide to Computer Security Log Management
