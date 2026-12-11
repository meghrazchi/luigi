# KMS key policy and encryption misconfiguration

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md), [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md)
> **Standards:** CWE-732 / CWE-311 / OWASP Top 10 2021 A02 Cryptographic Failures

## 1. Summary

Cloud key management services (AWS KMS, Azure Key Vault and Managed HSM, Google Cloud KMS) are only as strong as the policy on each key. Keys that any principal in the account (or another account) can use to decrypt, missing separation between key administrators and key users, unencrypted resources, and vaults without purge protection mean that encryption at rest stops protecting data from the identities most likely to be compromised. The control that matters most is a least-privilege key policy model: customer-managed keys per data domain, key administrators who cannot decrypt, key users scoped to specific services and principals, and organization policies that make encryption with those keys mandatory.

## 2. How the attack works

Encryption at rest in the cloud is transparent: the storage service calls the KMS on the caller's behalf. So the real access control for encrypted data is the combination of the data resource's policy and the key's policy. When the key policy is loose, anyone who can read the ciphertext can also decrypt it.

In depth:
- **Over-broad key policies and IAM.** AWS key policies with `"Principal": {"AWS": "*"}` or `kms:*` to whole accounts, combined with IAM policies granting `kms:Decrypt` on `Resource: "*"`; Azure Key Vault access policies or RBAC role assignments (Key Vault Crypto User, Key Vault Administrator) at subscription scope; GCP `roles/cloudkms.cryptoKeyEncrypterDecrypter` granted at project or folder level, or to `allAuthenticatedUsers`.
- **Grants and delegation.** AWS KMS grants created and never retired, and `kms:CreateGrant` held by workloads, let principals hand decrypt rights to others outside normal policy review.
- **No separation of duties.** The same role can change the key policy and decrypt data, so one compromised admin can both widen access and read everything.
- **Cross-account exposure.** Key policies that trust other accounts so snapshots or buckets can be shared, without restricting which principals or services; a shared snapshot plus a usable key equals readable data.
- **Missing or weak encryption.** EBS volumes, snapshots, queues, logs or databases created unencrypted because default encryption is off; provider-managed keys used where you need independent control, audit and revocation.
- **Destructive key operations.** Disabling or deleting keys, removing purge protection, or importing attacker key material is the availability side, covered in [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md).

It matters because regulators and customers treat "encrypted with KMS" as a strong control, while in practice a single `kms:Decrypt *` statement makes it decorative. General key lifecycle failures (hard-coded keys, no rotation, weak algorithms) are covered in [Key management failures](../15-cryptography-data/10-key-management-failures.md); this file focuses on cloud KMS configuration.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker compromises workload or admin identity"] --> B["Reads ciphertext from storage, snapshot or DB"]
    B --> C["Key policy or IAM allows decrypt"]
    C --> D["Plaintext data obtained"]
    A --> E["Changes key policy or creates grant"]
    E --> C
    A --> F["Disables key or removes purge protection"]
    G1["Key users scoped by principal and kms:ViaService"] -.blocks.-> C
    G2["Admins without decrypt - separation of duties"] -.blocks.-> E
    G3["SCP deny PutKeyPolicy and CreateGrant outside pipeline"] -.blocks.-> E
    G4["Purge protection and deletion waiting periods"] -.blocks.-> F
    G5["CMK per data domain, org-enforced CMEK"] -.blocks.-> D
    E --> D1["Alert on PutKeyPolicy, CreateGrant, SetIamPolicy on keys"]
    C --> D2["Anomalous Decrypt volume per principal"]
```

## 4. Threat model

- **Preconditions:** an attacker controls an identity that can read encrypted data and has, or can obtain, decrypt rights through a key policy, IAM policy, grant or role assignment; or key administration rights that allow widening access.
- **Assets at risk / impact:** confidentiality of all data under the key (storage, databases, backups, secrets); availability if keys are disabled or destroyed; compliance claims relying on key control (PCI DSS, HIPAA, data residency).
- **Affected environments:** AWS KMS (key policies, grants, multi-Region keys, imported key material), Azure Key Vault and Managed HSM (access policies, Azure RBAC, purge protection), Google Cloud KMS and Cloud HSM / EKM (IAM on key rings and keys, CMEK organization policies).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Key policy | Separate key administrators from key users; admins cannot `Decrypt` | Prevent | P1 |
| Key policy | Key users scoped by principal ARN and `kms:ViaService` / `kms:CallerAccount` | Prevent | P1 |
| IAM | No `kms:Decrypt` or `kms:CreateGrant` on `Resource: "*"`; role assignments scoped to the key, not subscription/project | Prevent | P1 |
| Organization | SCP denying `kms:PutKeyPolicy`, `kms:CreateGrant`, `kms:ScheduleKeyDeletion` outside pipeline/break-glass | Prevent | P1 |
| Organization | GCP `gcp.restrictNonCmekServices` and `gcp.restrictCmekCryptoKeyProjects`; Azure Policy requiring CMK | Prevent | P2 |
| Defaults | EBS encryption by default; default bucket and database encryption with CMK | Prevent | P1 |
| Vault | Azure Key Vault RBAC mode, purge protection, soft delete, private endpoint | Prevent | P1 |
| Lifecycle | Automatic rotation; maximum deletion waiting period | Prevent | P2 |
| Monitoring | Alerts on key policy, grant, IAM and state changes; decrypt anomalies | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every customer-managed key and its policy (`aws kms list-keys`, `get-key-policy`, `list-grants`); flag `Principal: *`, external accounts, `kms:*` to non-admins and stale grants.
- Use IAM Access Analyzer (KMS keys are a supported resource type) to find keys shared outside the organization.
- Azure: list vaults with access-policy mode, missing purge protection, public network access, and role assignments above vault scope (Resource Graph and `az role assignment list`).
- GCP: `gcloud kms keys get-iam-policy` per key and Policy Analyzer for who can decrypt; find project-level `cloudkms` role bindings.
- Find unencrypted or provider-key-encrypted resources holding sensitive data (Config rules `ec2-ebs-encryption-by-default`, `rds-storage-encrypted`, `encrypted-volumes`; Defender and SCC recommendations).

### Phase 2 — Implement

1. **AWS key policy with separation of duties and service scoping.** Admins manage, application role uses the key only through a named service.

```json
{ "Version": "2012-10-17",
  "Statement": [
    { "Sid": "AccountRootForIAMDelegation", "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
      "Action": "kms:*", "Resource": "*" },
    { "Sid": "KeyAdminsNoCrypto", "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:role/KeyAdmin"},
      "Action": ["kms:Describe*","kms:Get*","kms:List*","kms:Put*","kms:Update*",
                 "kms:Enable*","kms:Disable*","kms:TagResource","kms:CancelKeyDeletion"],
      "Resource": "*" },
    { "Sid": "AppUseViaS3Only", "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:role/orders-app"},
      "Action": ["kms:Encrypt","kms:Decrypt","kms:GenerateDataKey*"],
      "Resource": "*",
      "Condition": {"StringEquals": {"kms:ViaService": "s3.eu-west-1.amazonaws.com"}} } ] }
```

The root statement delegates to IAM; pair it with IAM policies and SCPs that do not grant `kms:Decrypt` broadly, or remove it and list principals explicitly if your model requires key-policy-only control.

2. **Guardrail key-policy changes** with an SCP denying `kms:PutKeyPolicy`, `kms:CreateGrant` (unless `kms:GrantIsForAWSResource` is true), `kms:ScheduleKeyDeletion` and `kms:DisableKey` except for the pipeline and break-glass roles.
3. **Default encryption and rotation (AWS).**

```bash
aws ec2 enable-ebs-encryption-by-default --region eu-west-1
aws ec2 modify-ebs-default-kms-key-id --kms-key-id alias/ebs-data --region eu-west-1
aws kms enable-key-rotation --key-id alias/orders-data --rotation-period-in-days 365
```

4. **Azure Key Vault hardening.** Switch to RBAC authorization, assign Key Vault Crypto Service Encryption User to specific managed identities at key or vault scope, enable purge protection, and remove public network access.

```bash
az keyvault update -n kv-orders -g rg-sec \
  --enable-rbac-authorization true \
  --enable-purge-protection true \
  --public-network-access Disabled
az role assignment create --assignee-object-id "$MI_OBJECT_ID" \
  --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto Service Encryption User" \
  --scope "$KV_ID/keys/orders-cmk"
```

5. **GCP Cloud KMS.** Grant encrypter/decrypter on the individual key to the service agent that needs it, keep `roles/cloudkms.admin` separate, set rotation, and enforce CMEK via org policy.

```bash
gcloud kms keys add-iam-policy-binding orders-cmk --keyring=data --location=europe-west1 \
  --member="serviceAccount:service-PROJECT_NUMBER@gs-project-accounts.iam.gserviceaccount.com" \
  --role=roles/cloudkms.cryptoKeyEncrypterDecrypter
gcloud kms keys update orders-cmk --keyring=data --location=europe-west1 \
  --rotation-period=90d --next-rotation-time=2027-01-15T00:00:00Z
# Org policy: list services that must use CMEK (deny list of non-CMEK services)
gcloud org-policies set-policy restrict-non-cmek.yaml
```

6. **Cross-account sharing by exception.** Where a key must be shared, name the external principal ARN (never the external root alone without conditions), use `kms:ViaService`, and track the exception in IaC; see [Cross-account role trust misconfiguration](../14-cloud-container/18-cross-account-role-trust-misconfiguration.md).
7. **Retire stale grants** (`aws kms list-grants` then `retire-grant`/`revoke-grant`) and review grants monthly.
8. **Maximum deletion safeguards:** KMS waiting period 30 days, GCP `constraints/cloudkms.minimumDestroyScheduledDuration`, Key Vault soft-delete retention 90 days.

### Phase 3 — Roll out

- **Pilot:** apply tightened policies to keys for one data domain in non-production; watch CloudTrail `AccessDenied` on `kms.amazonaws.com` and Key Vault diagnostic logs for broken callers.
- **Broad:** migrate data stores from provider-managed keys to CMKs per domain; enable default encryption in every region.
- **Enforce:** SCPs and org policies at the root; CI policy checks (Checkov rules for KMS policies with wildcard principals, unencrypted volumes and Key Vault purge protection).
- **Compatibility risks:** services that use grants internally (EBS, RDS) break if `CreateGrant` is denied without the `kms:GrantIsForAWSResource` exception; re-encrypting large data stores needs a migration window; enabling purge protection is irreversible. **Rollback:** key policies are versioned in IaC and can be re-applied; keep the break-glass role able to restore the previous policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key and vault inventory and policy review | Cloud security engineer | M |
| Key policy model and IaC modules | Cloud platform team | M |
| CMK migration of data stores | Application and data owners | L |
| SCP / org policy / Azure Policy guardrails | Cloud platform team | S |
| KMS detections and decrypt baselines | Detection engineering | S |

## 7. Verification and testing

- IAM Access Analyzer reports no KMS keys shared outside the organization except documented exceptions.
- Policy simulation (`aws iam simulate-principal-policy` with the key ARN) shows the key admin role is denied `kms:Decrypt` and an unrelated workload role is denied all crypto operations.
- A direct `kms:Decrypt` call from the application role outside the allowed service fails due to `kms:ViaService`.
- `aws ec2 get-ebs-encryption-by-default` returns `true` in every enabled region; `aws kms get-key-rotation-status` shows rotation on.
- `az keyvault show --query "properties.{rbac:enableRbacAuthorization,purge:enablePurgeProtection,net:publicNetworkAccess}"` returns `true`, `true`, `Disabled`.
- GCP: creating a bucket or disk without CMEK in a constrained project fails.

## 8. Detection and monitoring

- **Log sources:** CloudTrail (KMS management and data events), Azure Key Vault diagnostic logs (AuditEvent) and Activity log, GCP Admin Activity and Data Access audit logs for `cloudkms.googleapis.com`.
- **Key signals:** `PutKeyPolicy`, `CreateGrant` by non-service principals, `DisableKeyRotation`, `DisableKey`, `ScheduleKeyDeletion`, `ImportKeyMaterial`; Key Vault `VaultPatch` and `VaultPut` changing access or purge settings, role assignments on vaults; GCP `SetIamPolicy` on key rings or keys, `DestroyCryptoKeyVersion`; spikes in `Decrypt` per principal relative to baseline.

```spl
index=aws_cloudtrail eventSource="kms.amazonaws.com"
  eventName IN ("PutKeyPolicy","CreateGrant","DisableKey","DisableKeyRotation",
                "ScheduleKeyDeletion","ImportKeyMaterial")
| search NOT userIdentity.arn="*role/OrgDeploymentRole*"
| stats count values(eventName) AS actions values(requestParameters.keyId) AS keys
    BY userIdentity.arn sourceIPAddress
| sort - count
```

`index=aws_cloudtrail` is a placeholder index name. **Expected false positives:** AWS services creating grants on your behalf (filter where `userIdentity.invokedBy` is an AWS service), IaC deployments, scheduled rotation.

## 9. Incident response playbook

1. **Triage:** identify the key, the change (policy, grant, IAM binding, state) and the actor; list data stores encrypted with the key.
2. **Contain:** restore the last known-good key policy from IaC, revoke unexpected grants and role assignments, and block the actor's sessions; if decrypt abuse is ongoing, consider disabling the key briefly, accepting the outage.
3. **Scope:** query `Decrypt` and `GenerateDataKey` events by the actor and by any principals added during the window to determine which data was read.
4. **Eradicate:** remove persistence that granted key access (see [Cloud persistence mechanisms](../14-cloud-container/23-cloud-persistence-mechanisms.md)); cancel any scheduled deletion.
5. **Recover:** if confidentiality of the key's data is lost, re-encrypt with a new key under a corrected policy and rotate secrets protected by it; meet notification duties.
6. **Lessons learned:** add the missing guardrail (SCP, org policy, purge protection) and a policy test to CI.

## 10. Implementation checklist

- [ ] Inventory of keys, vaults, policies, grants and role assignments
- [ ] Key administrators cannot decrypt; key users scoped by principal and service
- [ ] No `kms:Decrypt` or `CreateGrant` on `*` in IAM policies
- [ ] SCP protects key policy, grant, disable and deletion actions
- [ ] Stale KMS grants retired; monthly grant review
- [ ] EBS and other default encryption enabled in all regions with CMKs
- [ ] Automatic key rotation enabled
- [ ] Key Vault in RBAC mode with purge protection and private access
- [ ] GCP CMEK org policies and minimum destroy duration enforced
- [ ] Cross-account key sharing only via documented, conditioned exceptions
- [ ] Alerts on key policy, IAM and state changes tested; decrypt baselines in place

## 11. References

- AWS KMS Developer Guide — Key policies, Grants, "Default key policy", `kms:ViaService` condition key
- AWS Prescriptive Guidance — AWS KMS best practices
- Microsoft Learn — Azure Key Vault security features, RBAC guide, soft delete and purge protection
- Google Cloud KMS — Separation of duties, CMEK organization policies, key rotation
- CIS AWS, Azure and Google Cloud Foundations Benchmarks — KMS and Key Vault sections
- NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management
- OWASP Key Management Cheat Sheet
