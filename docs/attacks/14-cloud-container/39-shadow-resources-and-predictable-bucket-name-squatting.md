# Shadow resources and predictable bucket name squatting

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [Dangling DNS records](../25-dns-domain/04-dangling-dns-records.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [Exposed infrastructure-as-code state](../14-cloud-container/16-exposed-infrastructure-as-code-state.md), [Cloud organization guardrail gaps (SCP and org policy)](../14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md)
> **Standards:** CWE-668 / MITRE ATT&CK T1530 (Data from Cloud Storage) / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Object storage bucket names are global, so anyone can create a bucket with any free name. Cloud services, deployment tools and application code that write to or read from a bucket whose name is predictable (derived from an account ID, region or project name) or that was deleted but is still referenced can end up using a bucket an attacker created first in their own account. The result is data written to the attacker, or templates and code read from the attacker and executed by the victim's service. The control that matters most is verifying bucket ownership on every request (`ExpectedBucketOwner`, `aws:ResourceAccount` conditions) and using random, non-guessable bucket names.

## 2. How the attack works

Many services create a helper bucket on first use, with a name built from fixed strings plus values that are easy to learn, such as an account ID and region. If the bucket for a region does not exist yet, someone else can create it, and the service later trusts it.

In depth:
- **Predictable service buckets ("shadow resources").** Research published in 2024 (Aqua Security, "Bucket Monopoly") showed several AWS services and open-source tools that created staging buckets with names derived from the account ID and region. An attacker who knew a target's account ID could pre-create those buckets in unused regions; when the victim first used the service there, it wrote files to, or loaded templates from, the attacker's bucket. AWS fixed the affected services, but the pattern recurs in third-party tools and internal code.
- **Dangling references.** Applications, CDNs, IaC modules, CI scripts and documentation keep pointing at a bucket after it is deleted. Once the name is free, anyone can recreate it and serve content or receive uploads.
- **Account IDs are not secrets.** AWS account IDs appear in ARNs, error messages, public AMIs and screenshots, so name derivation from them gives no protection.
- **Writes and reads both matter.** Writes to a squatted bucket leak data (logs, backups, uploads). Reads from it are worse: deployment templates, scripts or packages fetched from it can run with the victim's privileges.
- **Other providers.** Google Cloud Storage and Azure Storage account names are also globally unique; dangling CNAMEs to storage endpoints overlap with [subdomain takeover](../25-dns-domain/01-subdomain-takeover.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker learns account ID and naming pattern"] --> B["Creates predictable or deleted bucket name in own account"]
    B --> C["Victim service or code writes or reads by name only"]
    C --> D["Data written to attacker bucket"]
    C --> E["Templates or code read from attacker bucket and executed"]
    P1["ExpectedBucketOwner on every S3 call"] -.blocks.-> C
    P2["Random bucket names with no account ID"] -.blocks.-> A
    P3["Pre-create or reserve buckets in all enabled regions"] -.blocks.-> B
    P4["IAM and SCP condition aws:ResourceAccount"] -.blocks.-> C
    D1["CloudTrail AccessDenied from owner checks"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** code, a service or a tool addresses a bucket by name without checking the owning account; the name is predictable or no longer exists; IAM allows the principal to use buckets in any account.
- **Assets at risk / impact:** data confidentiality (uploads, logs, backups, build outputs), integrity of deployment artifacts and templates, and compute running code fetched from storage.
- **Affected environments:** AWS S3 (helper buckets of managed services, CDK and SAM bootstrap, CloudFormation template staging, analytics and ML tooling), GCS and Azure Storage, IaC modules, CI/CD caches, static site hosting behind CDNs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Pass `ExpectedBucketOwner` (or `x-amz-expected-bucket-owner`) on every S3 request | Prevent | P1 |
| IAM | Identity and endpoint policies restrict S3 to `aws:ResourceAccount` or `aws:ResourceOrgID` of your org | Prevent | P1 |
| Naming | Random suffixes for bucket names; never only account ID plus region | Prevent | P1 |
| Lifecycle | Remove all references before deleting a bucket; prefer emptying over deleting names that are referenced | Prevent | P2 |
| Org | SCP denying S3 data access to buckets outside the organization | Prevent | P2 |
| Inventory | Scan code, IaC, CDN origins and DNS for bucket names and verify ownership | Detect | P2 |
| Monitoring | Alert on writes to buckets outside the organization | Detect | P2 |
| Response | Runbook to repoint references and rotate exposed data | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Extract every bucket name from code, IaC, CI configuration, CDN origins, DNS CNAMEs and documentation.
- For each name, confirm it exists and is owned by one of your accounts (call `HeadBucket` with `ExpectedBucketOwner` from an inventory role).
- Identify names derived from account IDs or regions, including helper buckets created by tools.
- Review CloudTrail data events for S3 calls where the bucket's account differs from yours.

### Phase 2 — Implement

1. **Owner check in code.**

```python
import boto3

s3 = boto3.client("s3")
OWNER = "111122223333"  # placeholder: your account ID

def upload_report(bucket: str, key: str, body: bytes) -> None:
    s3.put_object(Bucket=bucket, Key=key, Body=body, ExpectedBucketOwner=OWNER)

def fetch_template(bucket: str, key: str) -> bytes:
    response = s3.get_object(Bucket=bucket, Key=key, ExpectedBucketOwner=OWNER)
    return response["Body"].read()
```

2. **Organization-wide guardrail.** Deny S3 object access to buckets outside your organization, with documented exceptions for required public datasets:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "DenyS3OutsideOrg",
    "Effect": "Deny",
    "Action": ["s3:GetObject", "s3:PutObject"],
    "Resource": "*",
    "Condition": {
      "StringNotEquals": { "aws:ResourceOrgID": "o-exampleorgid" }
    }
  }]
}
```

3. **Random names.** Generate bucket names with a random component in IaC (for example a `random_id` resource in Terraform) and expose them through configuration, not through naming conventions.
4. **Reserve helper buckets.** For tools that insist on derived names, bootstrap them deliberately in every enabled region, and disable unused regions through account settings or SCPs.
5. **Safe deletion.** Make bucket deletion a change that first searches for references; for names embedded in shipped software, keep the bucket (empty and locked) rather than freeing the name.
6. **VPC endpoint policies.** Restrict gateway endpoints to your organization's buckets with the same `aws:ResourceOrgID` condition.

### Phase 3 — Roll out

- **Pilot:** add `ExpectedBucketOwner` in one service and apply the SCP to a sandbox OU in audit mode by checking CloudTrail for would-be denials.
- **Broad:** apply the SCP to all OUs with exceptions for named external buckets.
- **Enforce:** CI check that S3 calls include an expected owner; IaC lint rule rejecting derived bucket names.
- **Compatibility risks:** legitimate cross-account or third-party buckets (vendors, public datasets, AWS-owned buckets used by some services) need explicit exceptions. **Rollback:** narrow the SCP to `PutObject` only while exceptions are gathered.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Bucket reference inventory and ownership check | Cloud security | M |
| Owner checks in application code | Application developers | M |
| SCP and endpoint policies | Cloud platform team | S |
| Random naming in IaC modules | Platform engineering | S |
| Monitoring rules | Detection engineering | S |

## 7. Verification and testing

- **Unit tests:** S3 client wrappers always set `ExpectedBucketOwner`; calls fail closed when it is missing.
- **Ownership scan:** a scheduled job resolves every referenced bucket and fails if any is missing or owned by a foreign account.
- **Guardrail test:** from a test account in the org, attempt a `PutObject` to a bucket you control in a separate account outside the org and confirm `AccessDenied` with an explicit SCP deny.
- **IaC lint:** policy-as-code rule (for example in Checkov or a custom OPA policy) rejects bucket names built only from account ID and region.

## 8. Detection and monitoring

**Log sources:** CloudTrail management and S3 data events, VPC endpoint logs, ownership scan results.

**Key signals:** `PutObject` or `GetObject` calls where `resources.accountId` is not one of your accounts; `AccessDenied` caused by expected-owner mismatch; bucket deletion events for names still referenced.

```sql
-- Athena over CloudTrail: S3 data calls to buckets owned outside the organization
SELECT eventtime, useridentity.arn, eventname,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
       r.accountid AS bucket_account
FROM cloudtrail_logs CROSS JOIN UNNEST(resources) AS t(r)
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('PutObject', 'GetObject')
  AND r.type = 'AWS::S3::Bucket'
  AND r.accountid NOT IN ('111122223333', '444455556666')  -- placeholder account list
```

**Expected false positives:** approved vendor and public dataset buckets, and AWS-owned buckets used by managed services.

## 9. Incident response playbook

1. **Triage:** identify which bucket was squatted, which services used it, and whether they wrote data or read code or templates.
2. **Contain:** apply the SCP deny, repoint configuration to an owned bucket, and stop deployments that read from the squatted name.
3. **Eradicate:** review resources created from templates or code read from the foreign bucket; remove backdoors; rotate credentials those workloads held.
4. **Recover:** assess and notify for data written to the foreign bucket; request takedown through the provider's abuse process.
5. **Lessons learned:** add owner checks and random naming to the platform baseline.

## 10. Implementation checklist

- [ ] All bucket references inventoried and ownership verified
- [ ] `ExpectedBucketOwner` set on every S3 call
- [ ] SCP and endpoint policies restrict S3 to organization buckets
- [ ] Bucket names include random components
- [ ] Tool helper buckets bootstrapped in every enabled region; unused regions disabled
- [ ] Bucket deletion requires a reference search
- [ ] Scheduled ownership scan with alerting
- [ ] CloudTrail alert on S3 access to foreign buckets

## 11. References

- AWS documentation — Verifying bucket ownership with bucket owner condition
- AWS documentation — `aws:ResourceAccount` and `aws:ResourceOrgID` global condition keys
- AWS Prescriptive Guidance — data perimeters on AWS
- Aqua Security research — "Bucket Monopoly" shadow resource findings (2024)
- MITRE ATT&CK T1530 Data from Cloud Storage
- MITRE CWE-668: Exposure of Resource to Wrong Sphere
