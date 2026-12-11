# Cloud ransomware

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Ransomware](../11-malware-endpoint/01-ransomware.md), [Wiper](../11-malware-endpoint/15-wiper.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md)
> **Standards:** MITRE ATT&CK T1486 / T1485 / T1490 / T1530

## 1. Summary

Cloud ransomware abuses the cloud provider's own APIs, rather than malware on hosts, to make data unavailable: objects are re-encrypted with keys the victim does not hold, keys are scheduled for deletion, backups and snapshots are deleted, and the data is often copied out first for extortion. Because the attacker uses legitimate credentials and native features, nothing "malicious" runs on a server. The control that matters most is immutable, logically separated backups (object lock, vault lock, soft delete in a separate account) that compromised production credentials cannot delete or alter, backed by strong control of credentials that can write or delete data.

## 2. How the attack works

The attacker first obtains cloud credentials — leaked access keys, a compromised CI pipeline, a phished administrator or an over-permissioned workload identity. They enumerate storage, databases and backups, then remove the ability to recover before destroying or locking the data.

In depth:
- **Re-encryption with attacker-held keys.** Object stores accept server-side encryption with customer-provided keys (for example Amazon S3 SSE-C). Rewriting objects with a key only the attacker knows makes them unreadable to the owner; the provider never stores the key. A 2025 campaign publicly reported as "Codefinger" used exactly this method against S3.
- **Key destruction.** Scheduling deletion of a customer-managed KMS key, disabling it, or replacing imported key material makes all data encrypted under that key unrecoverable once the waiting period ends.
- **Delete and extort.** Copy data out, then delete objects, buckets, database instances and snapshots, leaving a ransom note object. Lifecycle rules can be set to expire data automatically, spreading deletion over time.
- **Inhibit recovery.** Suspend bucket versioning, delete prior versions, delete backup vaults and recovery points, shorten retention, and disable or delete audit trails.
- **Hybrid.** Encrypt VM disks or file shares with traditional ransomware after gaining cloud console access, or delete the cloud-hosted backups of an on-premises environment.

It matters because cloud data stores are often the system of record, and many organizations keep backups in the same account and under the same administrators as production, so one credential compromise destroys both.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Credential compromise"] --> B["Enumerate storage, keys and backups"]
    B --> C["Exfiltrate data for extortion"]
    C --> D["Disable recovery: versioning, backups, logs"]
    D --> E["Re-encrypt, delete or schedule key deletion"]
    E --> F["Ransom demand and outage"]
    M["Phishing-resistant MFA and no long-lived keys"] -.blocks.-> A
    P["Least privilege and SCP deny on destructive APIs"] -.blocks.-> D
    S["SCP deny SSE-C and KMS deletion outside break-glass"] -.blocks.-> E
    I["Object Lock, vault lock and cross-account backups"] -.blocks.-> F
    B --> D1["Unusual List and Get volume alerts"]
    D --> D2["Versioning suspend or backup delete alerts"]
    E --> D3["Mass DeleteObject or ScheduleKeyDeletion alerts"]
```

## 4. Threat model

- **Preconditions:** attacker holds credentials with write, delete or key-administration permissions; backups are reachable or deletable by the same identities; destructive API calls are not restricted or alerted on.
- **Assets at risk / impact:** object storage, managed databases, block snapshots, file shares, backup vaults, KMS keys; availability of business services; confidentiality through prior exfiltration; regulatory and ransom costs.
- **Affected environments:** AWS (S3, EBS, RDS, AWS Backup, KMS), Azure (Blob Storage, Managed Disks, Recovery Services vaults, Key Vault), Google Cloud (Cloud Storage, Persistent Disk, Cloud KMS, Backup and DR), SaaS storage and backup services.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Backup | Immutable backups: S3 Object Lock compliance mode, AWS Backup Vault Lock, Azure immutable vaults, GCS retention policy lock | Prevent | P1 |
| Backup | Backups in a separate account or subscription with separate admins | Prevent | P1 |
| Identity | Phishing-resistant MFA for humans, no long-lived access keys | Prevent | P1 |
| Identity | Least privilege; no broad `s3:*`, `kms:*` or delete rights for workloads | Prevent | P1 |
| Organization | SCP or org policy denying SSE-C, key deletion and backup deletion outside break-glass | Prevent | P1 |
| Storage | Versioning and soft delete on buckets, blobs and file shares | Prevent | P2 |
| Keys | KMS deletion waiting period at maximum, key admin separated from key users | Prevent | P2 |
| Monitoring | Alerts on destructive and recovery-inhibiting API calls | Detect | P1 |
| Monitoring | Threat detection services (GuardDuty, Defender for Cloud, Security Command Center) | Detect | P2 |
| Response | Tested restore runbooks with recovery-time targets | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory critical data stores and where their backups live; flag any backup in the same account, under the same admin roles or without immutability.
- Check each bucket for versioning, Object Lock, MFA delete and lifecycle rules (`aws s3api get-bucket-versioning`, `get-object-lock-configuration`).
- List principals that can call `s3:DeleteObject`, `s3:PutBucketVersioning`, `s3:PutLifecycleConfiguration`, `kms:ScheduleKeyDeletion`, `backup:DeleteRecoveryPoint`, `rds:DeleteDBSnapshot` (IAM Access Analyzer, policy simulator).
- Find long-lived access keys and their age; confirm MFA on all human administrators.
- Confirm a restore has been tested in the last quarter for each critical system.

### Phase 2 — Implement

1. **Immutable backups in a separate account.** Use AWS Backup with cross-account copy into a vault protected by Vault Lock in compliance mode.

```bash
aws backup put-backup-vault-lock-configuration \
  --backup-vault-name central-immutable \
  --min-retention-days 35 --max-retention-days 365 \
  --changeable-for-days 3
```

2. **Object Lock on critical buckets.** Enable at bucket creation (or on existing versioned buckets) with a default retention.

```bash
aws s3api put-object-lock-configuration --bucket finance-records \
  --object-lock-configuration '{"ObjectLockEnabled":"Enabled",
  "Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":30}}}'
```

3. **Deny SSE-C and destructive key operations at the organization level**, with an exception for a break-glass role.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "DenySSEC", "Effect": "Deny", "Action": "s3:PutObject", "Resource": "*",
      "Condition": { "Null": { "s3:x-amz-server-side-encryption-customer-algorithm": "false" } } },
    { "Sid": "DenyKeyDeletion", "Effect": "Deny",
      "Action": ["kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:ImportKeyMaterial"],
      "Resource": "*",
      "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/break-glass-kms" } } }
  ]
}
```

4. **Azure equivalents.** Enable blob soft delete, versioning and container immutability policies; use Recovery Services vault immutability and soft delete; enable Key Vault purge protection.

```bash
az storage account blob-service-properties update -g rg-data -n stdata01 \
  --enable-delete-retention true --delete-retention-days 30 \
  --enable-versioning true --enable-container-delete-retention true \
  --container-delete-retention-days 30
az keyvault update -g rg-sec -n kv-prod --enable-purge-protection true
```

5. **Google Cloud equivalents.** Set and lock a bucket retention policy for backup buckets; keep soft delete enabled; use separate projects for backups.

```bash
gcloud storage buckets update gs://backup-prod --retention-period=30d
gcloud storage buckets update gs://backup-prod --lock-retention-period
```

6. **Remove long-lived keys** in favour of SSO and workload identity; enforce MFA for console and privileged role assumption.
7. **Separate key administration from key usage** and keep the KMS deletion waiting period at 30 days.
8. **Restore runbooks** per critical system, tested quarterly, with documented RTO/RPO.

### Phase 3 — Roll out

- **Pilot:** apply immutability and cross-account copies to the top tier of data first; run the SCP in a test OU.
- **Broad:** attach SCPs to all workload OUs, enable versioning and soft delete everywhere, roll out alerts.
- **Enforce:** compliance-mode locks after a validation window (`changeable-for-days`), quarterly restore drills.
- **Compatibility risks:** compliance-mode locks cannot be shortened, so retention errors cost storage; applications that legitimately use SSE-C will break under the SCP; versioning raises storage cost. **Rollback:** use governance mode or the vault lock grace period during the pilot; scope SCP exceptions by role ARN rather than removing the SCP.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Backup architecture and vault locks | Cloud platform / backup team | M |
| SCPs and org policies | Cloud security | S |
| Credential hygiene and MFA | Identity team | M |
| Versioning, soft delete, Object Lock | Data owners / platform | M |
| Destructive-API detections | SOC / detection engineering | S |
| Restore drills | Service owners | M |

## 7. Verification and testing

- **Config checks:** AWS Config rules `s3-bucket-versioning-enabled` and `s3-bucket-default-lock-enabled`, Azure Policy for blob soft delete, Security Hub/Defender recommendations show compliance.
- **Guardrail tests (authorized, non-production):** attempt an SSE-C upload and `ScheduleKeyDeletion` from a normal admin role in a sandbox account and confirm `AccessDenied` from the SCP.
- **Immutability tests:** attempt to delete a locked recovery point or object version in a test vault and confirm it is refused.
- **Restore drills:** restore a full system from the isolated backup account and measure against RTO/RPO.

```bash
aws backup describe-backup-vault --backup-vault-name central-immutable \
  --query '{Locked:Locked,Min:MinRetentionDays,LockDate:LockDate}'
```

## 8. Detection and monitoring

**Log sources:** AWS CloudTrail management and S3 data events, Azure Activity Log and storage diagnostic logs, GCP Cloud Audit Logs (Admin Activity and Data Access), GuardDuty S3 Protection, Defender for Storage.

**Key signals:**
- `PutBucketVersioning` with `Suspended`, `PutBucketLifecycleConfiguration` adding short expirations, `DeleteBucketPolicy`.
- Bursts of `DeleteObject` / `DeleteObjects` or `PutObject` with SSE-C headers from one principal.
- `ScheduleKeyDeletion`, `DisableKey`, `DeleteBackupVault`, `DeleteRecoveryPoint`, `DeleteDBSnapshot`, `StopLogging`.

```spl
index=cloudtrail eventName IN ("PutBucketVersioning","PutBucketLifecycleConfiguration",
  "ScheduleKeyDeletion","DisableKey","DeleteBackupVault","DeleteRecoveryPoint",
  "DeleteDBSnapshot","StopLogging","DeleteTrail")
| stats count values(eventName) AS actions dc(eventName) AS distinct
  BY userIdentity.arn sourceIPAddress
| where distinct >= 2
```

**Expected false positives:** planned decommissioning, lifecycle changes by storage engineers, key rotation work, and backup clean-up jobs; suppress by change ticket or known automation role.

## 9. Incident response playbook

1. **Triage:** confirm destructive activity, identify the principal, source and affected resources; check whether data was read in bulk beforehand.
2. **Contain:** disable or deny the compromised principal (SCP deny, revoke sessions, deactivate keys); cancel pending key deletions with `CancelKeyDeletion`; re-enable versioning and logging.
3. **Scope:** use CloudTrail data events and access logs to list deleted, re-encrypted and exfiltrated objects; check for persistence (new users, roles, keys, trust changes).
4. **Eradicate:** remove attacker-created principals and policies; rotate all credentials in the blast radius.
5. **Recover:** restore from immutable backups or prior object versions in priority order; validate integrity before reconnecting applications. Involve legal before any decision on ransom and notify regulators as required.
6. **Lessons learned:** close the initial access path, extend immutability and SCP coverage, and shorten detection-to-containment time.

## 10. Implementation checklist

- [ ] Critical data has backups in a separate account or subscription
- [ ] Backup vaults locked (AWS Backup Vault Lock, Azure immutable vault, GCS locked retention)
- [ ] Object Lock or immutability policy on critical buckets
- [ ] Versioning and soft delete enabled on all storage accounts and buckets
- [ ] SCP denies SSE-C uploads where not required
- [ ] SCP denies key deletion, disable and import outside break-glass
- [ ] Key Vault purge protection and KMS 30-day deletion window
- [ ] No long-lived access keys for humans; MFA on all admins
- [ ] Alerts on versioning suspension, backup deletion, key deletion and mass deletes
- [ ] Threat detection service enabled for storage
- [ ] Quarterly restore drill passes RTO/RPO
- [ ] Playbook includes CancelKeyDeletion and session revocation steps

## 11. References

- AWS Prescriptive Guidance — Ransomware mitigation and AWS Backup Vault Lock documentation
- Amazon S3 User Guide — Object Lock and Protecting data with server-side encryption with customer-provided keys
- Microsoft Learn — Ransomware protection in Azure; Immutable storage for Azure Blob Storage
- Google Cloud — Bucket Lock and soft delete documentation
- CISA #StopRansomware Guide
- NIST IR 8374 — Ransomware Risk Management: A Cybersecurity Framework Profile
- CIS Benchmarks for AWS, Azure and Google Cloud — storage and logging sections
