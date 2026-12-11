# Exposed storage bucket

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** CWE-732 / MITRE ATT&CK T1530 (Data from Cloud Storage) / OWASP Top 10 A05:2021 Security Misconfiguration

## 1. Summary
Object storage (Amazon S3, Azure Blob Storage, Google Cloud Storage) that is publicly readable or writable leaks entire datasets or lets outsiders tamper with content served to users. A single "public" toggle, a permissive ACL, or a loose bucket policy is enough. The control that matters most is an organization-wide, non-overridable "block public access" guardrail (S3 Block Public Access + SCP, Azure `allowBlobPublicAccess=false` via Policy, GCP `storage.publicAccessPrevention` org constraint), backed by continuous CSPM scanning.

## 2. How the attack works
Misconfigured object storage is publicly readable or writable, leaking or allowing tampering of data.

A single "public" toggle or loose policy exposes entire datasets. Common causes are object ACLs granting `AllUsers`/`AuthenticatedUsers`, bucket policies with `"Principal": "*"` and no restricting condition, anonymous container access levels in Azure, `allUsers`/`allAuthenticatedUsers` IAM bindings in GCP, and long-lived SAS tokens or signed URLs shared too widely. Automated scanners continuously enumerate predictable bucket names, so exposure is usually found quickly. Writable buckets let attackers plant malware, alter software downloads, deface static sites or JavaScript assets served to users, or encrypt/delete data for extortion.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker enumerates bucket names"] --> A2["Finds bucket with public ACL or policy"]
    A2 --> A3["Lists and reads objects"]
    A2 --> A4["Writes or overwrites objects"]
    A3 --> A5["Data leak"]
    A4 --> A6["Malware or defacement served to users"]
    C1["Account-level Block Public Access + org policy"] -.blocks.-> A2
    C2["ACLs disabled - BucketOwnerEnforced / uniform access"] -.blocks.-> A2
    C3["Least-privilege bucket policy + SSE-KMS"] -.blocks.-> A3
    C4["Object versioning + Object Lock"] -.blocks.-> A6
    D1["CSPM: Config rules / Defender / SCC"] -.detects.-> A2
    D2["CloudTrail policy-change alerts + GuardDuty"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** a bucket/container is reachable from the internet with an ACL, policy, IAM binding, or token granting anonymous or overly broad access; no org-level guardrail overrides it.
- **Assets at risk / impact:** customer PII, backups, logs, database dumps, source code and secrets stored in buckets; integrity of static websites, software artifacts and CDN origins; regulatory fines and breach notification.
- **Affected environments:** AWS S3, Azure Blob/Data Lake Storage, GCP Cloud Storage, S3-compatible stores (MinIO, Wasabi, DigitalOcean Spaces), CDN origins backed by buckets.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | S3 Block Public Access (account) + SCP protecting it; Azure Policy deny public blob access; GCP `storage.publicAccessPrevention` | Prevent | P1 |
| Bucket | Object Ownership `BucketOwnerEnforced` / uniform bucket-level access (no ACLs) | Prevent | P1 |
| Bucket | Least-privilege bucket policy; `aws:SecureTransport` deny; VPC endpoint conditions | Prevent | P1 |
| Data | Default SSE-KMS / CMK encryption with restricted key policy | Prevent | P2 |
| Data | Versioning, Object Lock / immutable storage for critical data | Respond | P2 |
| Public content | Serve via CDN with origin access control (CloudFront OAC) rather than public bucket | Prevent | P2 |
| Monitoring | CSPM rules, IAM Access Analyzer for S3, Macie for sensitive data | Detect | P1 |
| Monitoring | CloudTrail/Activity log alerts on policy/ACL changes; GuardDuty S3 findings | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory all buckets/containers across every account, subscription and project (AWS Config aggregator, Azure Resource Graph, GCP Cloud Asset Inventory).
- Identify any bucket with public ACLs, `Principal: "*"` policies, `allUsers` bindings, or Azure containers with anonymous access; IAM Access Analyzer for S3 lists externally shared buckets.
- Classify contents (Amazon Macie, Purview, Sensitive Data Protection) to prioritize remediation.
- List legitimate public use cases (static websites, public downloads) and plan to move them behind a CDN.

### Phase 2 — Implement
1. AWS: turn on account-level S3 Block Public Access (all four settings).
```bash
aws s3control put-public-access-block --account-id 111122223333 \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```
2. Set Object Ownership to `BucketOwnerEnforced` so ACLs are disabled, and enforce default SSE-KMS encryption.
```bash
aws s3api put-bucket-ownership-controls --bucket my-bucket \
  --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
aws s3api put-bucket-encryption --bucket my-bucket --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"alias/data"},"BucketKeyEnabled":true}]}'
```
3. Lock it in with an SCP that denies `s3:PutAccountPublicAccessBlock` / `s3:PutBucketPublicAccessBlock` for all but a break-glass role.
```json
{ "Version": "2012-10-17",
  "Statement": [{ "Sid": "ProtectS3BPA", "Effect": "Deny",
    "Action": ["s3:PutAccountPublicAccessBlock","s3:PutBucketPublicAccessBlock"],
    "Resource": "*",
    "Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/BreakGlass"}} }] }
```
4. Deny non-TLS access in every bucket policy (`"Condition": {"Bool": {"aws:SecureTransport": "false"}}` with `Effect: Deny`).
5. Azure: set `allowBlobPublicAccess=false` on every storage account and enforce with the built-in Azure Policy "Storage account public access should be disallowed".
```bash
az storage account update --name mystorage --resource-group rg \
  --allow-blob-public-access false --min-tls-version TLS1_2
```
6. GCP: enforce org policy constraints `storage.publicAccessPrevention` and `storage.uniformBucketLevelAccess`.
```bash
gcloud resource-manager org-policies enable-enforce \
  constraints/storage.publicAccessPrevention --organization=ORG_ID
gcloud resource-manager org-policies enable-enforce \
  constraints/storage.uniformBucketLevelAccess --organization=ORG_ID
```
7. Codify in IaC so new buckets are secure by default (Terraform example):
```hcl
resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
```
8. Enable versioning (and Object Lock where retention matters) so tampering can be rolled back.
9. Run CSPM continuously (AWS Config rules `s3-bucket-public-read-prohibited` / `s3-bucket-public-write-prohibited`, Defender for Cloud, Security Command Center) and add Checkov/tfsec checks in CI.

### Phase 3 — Roll out
- **Pilot:** apply bucket-level settings to a non-production account; confirm apps relying on ACLs (e.g. cross-account log delivery using ACLs) still work.
- **Broad:** enable account-level BPA and org policies per OU/folder; migrate public websites to CloudFront with Origin Access Control or equivalent.
- **Enforce:** attach the SCP / Azure Policy `Deny` effect / org constraints at the root.
- **Compatibility risks:** legacy ACL-based integrations, public download links, third-party tools writing with their own ownership. **Rollback:** the break-glass role can relax a specific bucket temporarily; document and time-box exceptions.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Inventory and classify buckets | Cloud security engineer | M |
| Org guardrails (SCP, Azure Policy, org constraints) | Cloud platform team | S |
| Migrate public content to CDN | Application owners | M |
| IaC defaults and CI checks | DevOps / platform | S |
| CSPM and alerting | Security operations | S |

## 7. Verification and testing
- `aws s3control get-public-access-block --account-id <id>` and `aws s3api get-public-access-block --bucket <name>` show all four flags `true`.
- IAM Access Analyzer for S3 lists no buckets shared publicly; `aws s3api get-bucket-ownership-controls` returns `BucketOwnerEnforced`.
- Azure: `az storage account list --query "[].{n:name,p:allowBlobPublicAccess}"` shows `false` everywhere; Azure Policy compliance is 100%.
- GCP: `gcloud storage buckets describe gs://BUCKET` shows `public_access_prevention: enforced` and uniform access enabled.
- CI test: a Checkov/tfsec run fails a deliberately non-compliant test module.
- Authorized, in-scope check: from an unauthenticated client, confirm that a known bucket URL returns access denied.

## 8. Detection and monitoring
- **Log sources:** CloudTrail management events (and S3 data events for sensitive buckets), S3 server access logs, Azure Activity log and Storage diagnostic logs, GCP Cloud Audit Logs, GuardDuty, Macie.
- **Signals:** CloudTrail `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPublicAccessBlock`, `DeleteAccountPublicAccessBlock`; GuardDuty `Policy:S3/BucketBlockPublicAccessDisabled` and `Policy:S3/BucketAnonymousAccessGranted`; anonymous GET spikes in access logs.

```yaml
title: S3 public access guardrail weakened
logsource: { product: aws, service: cloudtrail }
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName:
      - PutBucketPolicy
      - PutBucketAcl
      - DeleteBucketPublicAccessBlock
      - DeleteAccountPublicAccessBlock
  condition: selection
falsepositives:
  - Approved IaC pipeline changes (filter on the deployment role)
level: high
```
- **Expected false positives:** IaC pipelines legitimately updating policies; correlate with change tickets and the deploying principal.

## 9. Incident response playbook
1. **Triage:** confirm the bucket, what is exposed (read/write), since when (CloudTrail policy history), and data classification.
2. **Contain:** re-enable Block Public Access / set `allowBlobPublicAccess=false` / enforce public access prevention; revoke shared SAS tokens or signed URLs.
3. **Eradicate:** review access logs for anonymous reads/writes; remove or restore tampered objects from previous versions; scan uploaded objects for malware.
4. **Recover:** rotate any secrets found in exposed objects; re-validate CDN/website content integrity; restore from backup if needed.
5. **Lessons learned:** determine why guardrails did not prevent it, add the missing SCP/policy, assess breach-notification obligations.

## 10. Implementation checklist
- [ ] Bucket inventory across all accounts/subscriptions/projects completed
- [ ] Account-level S3 Block Public Access enabled (all four flags)
- [ ] SCP protects BPA settings except for break-glass role
- [ ] Object Ownership `BucketOwnerEnforced` / uniform bucket-level access everywhere
- [ ] Default SSE-KMS (or CMK) encryption on all buckets
- [ ] Azure `allowBlobPublicAccess=false` enforced by Azure Policy
- [ ] GCP `storage.publicAccessPrevention` and `storage.uniformBucketLevelAccess` enforced
- [ ] Public content served via CDN with origin access control
- [ ] Versioning / Object Lock on critical buckets
- [ ] Checkov/tfsec bucket checks gate IaC merges
- [ ] CSPM rules and IAM Access Analyzer findings routed to SOC
- [ ] CloudTrail alerts for policy/ACL/BPA changes live and tested
- [ ] Incident runbook for exposed bucket documented

## 11. References
- AWS: "Blocking public access to your Amazon S3 storage" and "Controlling ownership of objects and disabling ACLs" (Amazon S3 User Guide)
- AWS Security Hub / CIS AWS Foundations Benchmark — S3 controls
- Microsoft: "Prevent anonymous read access to containers and blobs" (Azure Storage docs)
- Google Cloud: "Public access prevention" and "Uniform bucket-level access" (Cloud Storage docs)
- OWASP Top 10 2021 — A05 Security Misconfiguration
- MITRE ATT&CK T1530 Data from Cloud Storage
