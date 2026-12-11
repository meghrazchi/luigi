# Public snapshots and machine images

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Exposed secrets keys](../14-cloud-container/03-exposed-secrets-keys.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Exposed infrastructure-as-code state](../14-cloud-container/16-exposed-infrastructure-as-code-state.md)
> **Standards:** CWE-200 / MITRE ATT&CK T1530 / MITRE ATT&CK T1537 / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Disk snapshots, database snapshots and machine images (AMIs, managed images, custom images) are full copies of a server's storage. When they are shared publicly or with the wrong account, anyone can restore them and read everything on the disk: databases, source code, SSH keys, cloud credentials and customer data. Researchers regularly find thousands of public snapshots containing secrets. The control that matters most is the account-level block on public sharing (EBS snapshot and AMI block public access in AWS, equivalents elsewhere), backed by organization policy and continuous scanning.

## 2. How the attack works

Cloud providers let you share snapshots and images with specific accounts or with everyone, to support golden-image distribution, marketplace listings and migrations. A single attribute change (for example setting an EBS snapshot's `createVolumePermission` to group `all`, an RDS snapshot's `restore` attribute to `all`, or granting `allAuthenticatedUsers` on a Google Cloud image) makes the copy restorable by any account on the platform.

In depth:
- **Accidental public sharing.** Engineers share an image to "make it work" for a partner, or a script copies a public-sharing setting from a template. Public resources can be listed by anyone through the provider's describe/list APIs, so discovery is automated.
- **Over-broad account sharing.** Sharing with a decommissioned, external or mistyped account ID has the same effect for that account.
- **Secrets baked into images.** Golden images built with credentials, private keys, `.env` files or shell history turn any exposure into account compromise.
- **Exfiltration via sharing.** An attacker with access can deliberately share a snapshot to their own account (ATT&CK T1537), moving data out without any network transfer the victim can observe.
- **Export URLs.** Azure managed disks and snapshots can generate SAS download URLs; leaked or long-lived URLs expose the full disk.

Root causes are missing account-level guardrails, images built with secrets, and no inventory of what is shared and with whom.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Snapshot or image created with sensitive data"] --> B["Sharing set to public or wrong account"]
    B --> C["Outsider discovers shared resource"]
    C --> D["Restores copy in own account"]
    D --> E["Reads data and secrets from disk"]
    E --> F["Uses secrets to access victim environment"]
    BP["Snapshot and AMI block public access"] -.blocks.-> B
    OP["SCP and org policy restricting sharing"] -.blocks.-> B
    SC["Secret-free image build pipeline"] -.blocks.-> E
    EN["Encryption with customer-managed KMS key"] -.blocks.-> D
    RT["Credential rotation"] -.blocks.-> F
    B --> D1["Alert on ModifySnapshotAttribute and ModifyImageAttribute"]
    B --> D2["Config rule public snapshot finding"]
```

## 4. Threat model

- **Preconditions:** a snapshot or image exists with sensitive contents; it is unencrypted or encrypted with a key the outsider can use (AWS default-key encrypted snapshots cannot be shared, which is protective); sharing is set to public or to an untrusted account.
- **Assets at risk / impact:** entire disk and database contents, embedded credentials leading to further compromise, intellectual property, regulated data with breach-notification consequences.
- **Affected environments:** AWS EBS snapshots, AMIs, RDS/Aurora snapshots; Azure managed disks, snapshots, Compute Gallery images; Google Cloud persistent disk snapshots and images; VM image exports in object storage.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Account | EBS snapshot block public access set to block all sharing | Prevent | P1 |
| Account | AMI block public access enabled in every region | Prevent | P1 |
| Organization | SCP / Azure Policy / Org Policy restricting sharing to approved accounts | Prevent | P1 |
| Data | Encrypt snapshots with customer-managed KMS keys and restrictive key policies | Prevent | P1 |
| Build | Image pipeline that never bakes in secrets; secret scanning of images | Prevent | P1 |
| Azure | Disk `networkAccessPolicy` DenyAll / AllowPrivate and `publicNetworkAccess` Disabled | Prevent | P2 |
| Posture | AWS Config / Defender / SCC checks for public snapshots and images | Detect | P1 |
| Monitoring | Alerts on sharing attribute changes | Detect | P2 |
| Lifecycle | Retention and deletion of old snapshots and images | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: in every region, list snapshots you own that are public (`aws ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all`) and images with `Public: true` (`aws ec2 describe-images --owners self`).
- Check RDS snapshot attributes (`describe-db-snapshot-attributes`) for `restore` containing `all` or unknown account IDs.
- Check `get-snapshot-block-public-access-state` and `get-image-block-public-access-state` in each region.
- Azure: list disks and snapshots with `networkAccessPolicy` set to `AllowAll` and any active SAS export; review Compute Gallery sharing.
- Google Cloud: list IAM policies on images and snapshots for `allUsers` or `allAuthenticatedUsers`.
- Sample golden images for secrets using a secret scanner against a mounted copy in an isolated account.

### Phase 2 — Implement

1. **Enable block public access in every region.** Use `block-all-sharing` for snapshots and block new public AMI sharing.

```bash
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 enable-snapshot-block-public-access --state block-all-sharing --region "$r"
  aws ec2 enable-image-block-public-access \
    --image-block-public-access-state block-new-sharing --region "$r"
done
```

2. **Remove existing public permissions.**

```bash
aws ec2 modify-snapshot-attribute --snapshot-id snap-EXAMPLE \
  --attribute createVolumePermission --operation-type remove --group-names all
aws ec2 modify-image-attribute --image-id ami-EXAMPLE \
  --launch-permission "Remove=[{Group=all}]"
aws rds modify-db-snapshot-attribute --db-snapshot-identifier example-snap \
  --attribute-name restore --values-to-remove all
```

3. **Organization guardrail.** Use declarative policies for EC2 (where available) to enforce block public access org-wide, and an SCP that denies disabling it.

```json
{
  "Effect": "Deny",
  "Action": [
    "ec2:DisableSnapshotBlockPublicAccess",
    "ec2:DisableImageBlockPublicAccess"
  ],
  "Resource": "*"
}
```

4. **Encrypt with customer-managed keys.** Enable EBS encryption by default (`aws ec2 enable-ebs-encryption-by-default`) with a CMK whose key policy only allows approved accounts; an outsider cannot restore a copy without key access.
5. **Azure.** Set disks and snapshots to `networkAccessPolicy: DenyAll` (or `AllowPrivate` with a disk access resource) and `publicNetworkAccess: Disabled`; assign Azure Policy to audit or deny disks allowing public network access; keep SAS export durations short.
6. **Google Cloud.** Apply organization policy `iam.allowedPolicyMemberDomains` to block `allUsers` / `allAuthenticatedUsers` bindings, and restrict image sharing to approved projects.
7. **Secret-free images.** Build images with Packer or EC2 Image Builder from clean pipelines; pull secrets at boot from a secrets manager; run a secret scan step on the built image and fail the build on findings; clear shell history and temporary files.

### Phase 3 — Roll out

- **Pilot:** enable block public access in one account across all regions; confirm no legitimate public AMI distribution breaks.
- **Broad:** roll out to all accounts via StackSets or declarative policies; remediate public findings with owners.
- **Enforce:** SCP denying disabling; Config rules and Security Hub controls alarm on any public snapshot or image.
- **Compatibility risks:** teams that publish public AMIs (marketplace, open-source distributions) need a dedicated publishing account excluded from the policy. **Rollback:** disable block public access in that one account and region; keep the exception documented.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory and remediation of shared snapshots/images | Cloud platform team | M |
| Block public access and org guardrails | Cloud security | S |
| CMK encryption by default | Cloud platform team | S |
| Secret-free image pipeline with scanning | DevOps / image engineering | M |
| Detection rules on sharing changes | Detection engineering | S |
| Snapshot lifecycle policies | Platform / FinOps | S |

## 7. Verification and testing

- **State check:** `aws ec2 get-snapshot-block-public-access-state` returns `block-all-sharing` and `aws ec2 get-image-block-public-access-state` returns `block-new-sharing` in every region.
- **Config rules:** `ebs-snapshot-public-restorable-check` and `rds-snapshots-public-prohibited` compliant across accounts.
- **Negative test:** in a sandbox, attempt to set a test snapshot public and confirm the API refuses it.
- **Encryption:** AWS Config rule `ec2-ebs-encryption-by-default` compliant.
- **Image scanning:** pipeline fails a test image that contains a planted dummy secret file.
- **Azure / Google Cloud:** policy compliance shows no disks with public network access and no images bound to `allUsers`.

## 8. Detection and monitoring

**Log sources:** CloudTrail (EC2 and RDS management events), Azure Activity Log, Google Cloud Admin Activity logs, CSPM findings.

**Key signals:**
- `ModifySnapshotAttribute` or `ModifyImageAttribute` adding group `all` or an account ID outside the organization.
- `ModifyDBSnapshotAttribute` / `ModifyDBClusterSnapshotAttribute` with `restore` values.
- `DisableSnapshotBlockPublicAccess`, `DisableImageBlockPublicAccess`.
- Azure `Microsoft.Compute/snapshots/beginGetAccess/action` (SAS export) outside change windows.

```spl
index=cloudtrail eventSource=ec2.amazonaws.com
  (eventName=ModifySnapshotAttribute OR eventName=ModifyImageAttribute
   OR eventName=DisableSnapshotBlockPublicAccess OR eventName=DisableImageBlockPublicAccess)
| spath input=requestParameters
| table _time userIdentity.arn sourceIPAddress eventName requestParameters
```

**Expected false positives:** approved sharing to organization accounts for image distribution, migrations, and DR copies; marketplace publishing accounts.

## 9. Incident response playbook

1. **Triage:** identify the resource, when it became shared, with whom, and what it contains.
2. **Contain:** remove the sharing permission immediately and enable block public access; revoke any active SAS export.
3. **Scope:** determine exposure window; providers do not tell you who restored a public snapshot, so assume all contents are exposed.
4. **Eradicate:** rotate every credential, key and certificate found on the disk; check for use of those credentials in logs.
5. **Recover:** rebuild images without secrets; delete unneeded snapshots; meet notification duties for personal data.
6. **Lessons learned:** add the guardrail that was missing and the image secret scan to the pipeline.

## 10. Implementation checklist

- [ ] Snapshot block public access set to `block-all-sharing` in every region and account
- [ ] AMI block public access enabled in every region and account
- [ ] SCP denies disabling block public access
- [ ] No RDS/Aurora snapshots with public `restore` attribute
- [ ] EBS encryption by default with customer-managed keys
- [ ] Azure disks have public network access disabled and short SAS exports
- [ ] Google Cloud org policy blocks `allUsers` bindings on images
- [ ] Image pipeline has a secret scan gate
- [ ] Config / CSPM checks for public snapshots and images
- [ ] Alerts on sharing attribute changes
- [ ] Snapshot and image retention policies enforced
- [ ] IR playbook includes credential rotation for exposed images

## 11. References

- Amazon EC2 User Guide — Block public access for EBS snapshots
- Amazon EC2 User Guide — Block public access to your AMIs
- Amazon RDS User Guide — Sharing a DB snapshot
- AWS Config managed rules (`ebs-snapshot-public-restorable-check`, `rds-snapshots-public-prohibited`)
- Microsoft Learn — Restrict import/export access for managed disks
- Google Cloud — Organization policy constraints and image sharing
- MITRE ATT&CK T1530 Data from Cloud Storage and T1537 Transfer Data to Cloud Account
- CIS Amazon Web Services Foundations Benchmark
