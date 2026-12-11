# Key management failures

> **Category:** Cryptography & data · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Weak random number generation](../15-cryptography-data/08-weak-random-number-generation.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md)
> **Standards:** CWE-320 / CWE-321 / CWE-322 / CWE-324 / CWE-522 / MITRE ATT&CK T1552.004 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

Key management failures are weaknesses in how cryptographic keys are generated, stored, distributed, used, rotated and destroyed. Strong algorithms are worthless if the key sits next to the data it protects, never rotates, is shared across environments, or can be used by anyone with broad access. The control that matters most is keeping keys inside a managed key service or HSM, using envelope encryption, and granting key use through narrowly scoped identities with full audit logging.

## 2. How the attack works

Attackers rarely break modern ciphers; they go after the keys. Any lapse in the key lifecycle gives them a shortcut around encryption, signing or authentication.

In depth:
- **Keys stored beside data.** Encryption keys in the same database, bucket, config file or container image as the ciphertext mean one breach yields both.
- **Keys in source code and CI.** Private keys and symmetric keys committed to repositories or printed in build logs spread to every clone and fork.
- **No rotation or revocation.** Long-lived keys accumulate exposure; without a rotation process a compromised key cannot be replaced quickly, and without versioning old data cannot be re-encrypted.
- **Shared and reused keys.** The same key across tenants, environments or purposes (encryption and signing) widens the blast radius and can enable cross-protocol attacks.
- **Overbroad key permissions.** In cloud KMS, policies granting `kms:Decrypt` or equivalent to `*` principals or whole accounts let any compromised workload decrypt everything. Attackers with key-policy write access can also lock owners out, a pattern used in cloud ransomware.
- **Weak generation or derivation.** Keys derived from passwords without a proper KDF, or generated from weak randomness.
- **Poor destruction.** Keys left in backups, memory dumps, or decommissioned disks.

High-profile incidents have involved stolen signing keys allowing token forgery across tenants, and leaked code-signing keys used to sign malware. In each case, the cryptography itself was sound; key custody failed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains foothold or read access"] --> B["Locates key in code, config, disk or memory"]
    B --> C["Uses key directly or calls KMS with stolen identity"]
    C --> D["Decrypts data or forges signatures and tokens"]
    D --> E["Persists using long-lived unrotated key"]
    K1["Keys held in KMS or HSM, non-exportable"] -.blocks.-> B
    K2["Secret scanning in repos and CI"] -.blocks.-> B
    K3["Least-privilege key policies and separation of duties"] -.blocks.-> C
    K4["Envelope encryption with per-dataset keys"] -.blocks.-> D
    K5["Automatic rotation and rapid revocation"] -.blocks.-> E
    C --> D1["KMS audit log anomaly alerts"]
    B --> D2["Secret scanner findings"]
```

## 4. Threat model

- **Preconditions:** keys exist outside a hardened boundary, or key-use permissions are broader than needed; no rotation or monitoring makes misuse persistent and invisible.
- **Assets at risk / impact:** confidentiality of all data protected by the key, integrity of signed software, tokens and documents, availability if keys are deleted or held hostage, and regulatory compliance (PCI DSS key management requirements).
- **Affected environments:** cloud KMS (AWS KMS, Azure Key Vault, Google Cloud KMS), on-prem HSMs, Java keystores and PKCS#12 files, TLS private keys on web servers, JWT signing keys, database TDE keys, mobile app embedded keys, code-signing infrastructure.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Storage | Keys in KMS/HSM, non-exportable where possible | Prevent | P1 |
| Architecture | Envelope encryption: data keys wrapped by KMS key | Prevent | P1 |
| Access | Least-privilege key policies; separate admin and usage roles | Prevent | P1 |
| SDLC | Secret scanning in repos, images and CI logs | Prevent/Detect | P1 |
| Lifecycle | Automatic rotation and versioned keys | Prevent | P2 |
| Lifecycle | Deletion protection / waiting periods on key deletion | Prevent | P2 |
| Separation | Distinct keys per environment, tenant and purpose | Prevent | P2 |
| Monitoring | KMS audit logs with anomaly alerts | Detect | P1 |
| Response | Key compromise and rotation playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a key inventory: purpose, algorithm and size, location, owner, who can use and administer it, creation date, rotation schedule, and what data or systems depend on it.
- Scan repositories, container images and CI logs for key material (PEM headers, `.p12`/`.jks`/`.pfx` files, high-entropy strings) with gitleaks, trufflehog or platform secret scanning.
- Review cloud key policies: AWS key policies and grants (`aws kms get-key-policy`, `list-grants`), Azure Key Vault access policies or RBAC assignments, Google Cloud KMS IAM bindings.
- Identify keys shared across environments or tenants and keys used for multiple purposes.
- Check whether TLS and JWT signing keys sit unencrypted on disk with broad file permissions.

### Phase 2 — Implement

1. **Move keys into a managed boundary.** Create customer-managed keys in KMS or an HSM; keep them non-exportable; enable automatic rotation where supported.

```hcl
resource "aws_kms_key" "orders" {
  description             = "Envelope key for orders data"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.orders_key.json
}
resource "aws_kms_alias" "orders" {
  name          = "alias/prod/orders"
  target_key_id = aws_kms_key.orders.key_id
}
```

2. **Separate administration from usage** in key policies: admins can manage but not decrypt; workloads can only `Encrypt`/`Decrypt`/`GenerateDataKey` on their own keys; use condition keys such as `kms:ViaService` and `kms:EncryptionContext:*` to bind usage.

```json
{
  "Sid": "AllowOrdersServiceUse",
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::111122223333:role/orders-svc"},
  "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
  "Resource": "*",
  "Condition": {
    "StringEquals": {"kms:EncryptionContext:app": "orders"}
  }
}
```

3. **Use envelope encryption** so applications hold only short-lived data keys in memory.

```python
import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

kms = boto3.client("kms")
ctx = {"app": "orders"}
dk = kms.generate_data_key(KeyId="alias/prod/orders", KeySpec="AES_256",
                           EncryptionContext=ctx)
nonce = os.urandom(12)
ct = AESGCM(dk["Plaintext"]).encrypt(nonce, plaintext, b"orders")
record = {"wrapped_key": dk["CiphertextBlob"], "nonce": nonce, "ct": ct}
del dk  # do not persist plaintext data key
```

4. **Derive keys properly.** Use HKDF for deriving sub-keys from key material and Argon2id/scrypt/PBKDF2 for password-based keys; never use a raw password or hash as a key.
5. **Separate keys** per environment (dev/stage/prod), per tenant where feasible, and per purpose (encryption vs signing vs MAC).
6. **Protect signing keys.** Hold JWT and code-signing keys in KMS/HSM and sign via API (for example AWS KMS `Sign`, Azure Key Vault `sign`); publish public keys through JWKS with `kid` to allow rotation.
7. **Rotation and revocation runbooks.** Define rotation periods (for example annual for KMS-managed symmetric keys, shorter for exposed or high-volume keys), versioning, and re-encryption jobs.
8. **Guard against destructive key actions.** Require MFA and change approval for `ScheduleKeyDeletion`, `DisableKey` and key policy changes; use SCPs or Azure Policy to restrict who may perform them; enable Key Vault soft-delete and purge protection.
9. **Secret scanning gate.** Enable push protection on repos and scanning of images and CI logs.

### Phase 3 — Roll out

- **Pilot:** migrate the highest-value keys first (JWT signing, payment data, backups) to KMS with envelope encryption.
- **Broad:** move application configs to secrets managers; enforce key separation per environment; enable rotation.
- **Enforce:** policy-as-code (OPA/Conftest, AWS Config rules, Azure Policy) blocks keys without rotation, wildcard principals, or missing deletion protection.
- **Compatibility risks:** rotation can break consumers that cache public keys or decrypt with a hard-coded key version; KMS throttling under high volume. **Rollback:** keep previous key versions enabled for decrypt only until re-encryption completes; use data key caching within limits.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key inventory and ownership | Security architecture | M |
| KMS/HSM migration and envelope encryption | Platform / application developers | L |
| Key policy hardening and SCPs | Cloud security | M |
| Secret scanning and push protection | AppSec / DevOps | S |
| Rotation runbooks and automation | Platform team | M |
| KMS audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy checks:** automated review that no key policy grants usage to `*` without restrictive conditions and that admin roles lack `kms:Decrypt`.

```bash
aws kms get-key-rotation-status --key-id alias/prod/orders   # expect true
aws kms get-key-policy --key-id alias/prod/orders --policy-name default \
  --query Policy --output text | jq '.Statement[] | {Sid, Principal, Action}'
az keyvault show --name prod-kv --query "properties.{softDelete:enableSoftDelete,purge:enablePurgeProtection}"
```

- **Integration tests:** an identity from another service is denied `Decrypt`; decrypt with the wrong encryption context fails.
- **Rotation drill:** rotate a signing key in staging and confirm clients pick up the new `kid` without outage.
- **Secret scanning:** seeded test key in a branch is blocked by push protection.

## 8. Detection and monitoring

**Log sources:** AWS CloudTrail (KMS events), Azure Key Vault diagnostic logs (`AuditEvent`), Google Cloud Audit Logs for Cloud KMS, HSM audit logs, secret-scanning alerts.

**Key signals:**
- `ScheduleKeyDeletion`, `DisableKey`, `PutKeyPolicy`, `CreateGrant` by unexpected principals.
- Spikes in `Decrypt` calls or calls from new identities, IPs or regions.
- Key Vault secret or key reads outside the owning workload.

```yaml
title: KMS key scheduled for deletion or disabled
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: kms.amazonaws.com
    eventName:
      - ScheduleKeyDeletion
      - DisableKey
      - PutKeyPolicy
  condition: selection
level: high
```

**Expected false positives:** planned key retirement, infrastructure-as-code redeployments, legitimate batch decrypt jobs.

## 9. Incident response playbook

1. **Triage:** identify the key, its consumers and what it protects; determine whether material was exfiltrated or only used via KMS.
2. **Contain:** revoke the compromised identity's access, remove grants, and for exported keys disable or revoke the key (certificate revocation for TLS/code-signing keys).
3. **Eradicate:** generate a new key in KMS/HSM, update consumers, and remove the old material from all locations.
4. **Recover:** re-encrypt data under the new key, re-sign artifacts, reissue tokens; cancel any malicious pending deletion within the waiting period.
5. **Scope:** review KMS audit logs for every use of the key in the exposure window; assess data accessed and notification duties.
6. **Lessons learned:** close the custody gap, tighten key policy, and shorten rotation intervals.

## 10. Implementation checklist

- [ ] Complete key inventory with owners and dependencies
- [ ] Keys held in KMS/HSM, non-exportable where possible
- [ ] Envelope encryption with per-dataset data keys
- [ ] Key admin and key usage roles separated
- [ ] No wildcard principals in key policies; encryption context enforced
- [ ] Separate keys per environment, tenant and purpose
- [ ] Automatic rotation enabled and rotation drills performed
- [ ] Deletion window, soft-delete and purge protection enabled
- [ ] Destructive key actions require approval and are restricted by org policy
- [ ] Secret scanning with push protection on all repos and images
- [ ] Alerts on key deletion, disable and policy change events
- [ ] Key compromise playbook tested

## 11. References

- NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management
- NIST SP 800-130 — A Framework for Designing Cryptographic Key Management Systems
- OWASP Key Management Cheat Sheet
- OWASP Cryptographic Storage Cheat Sheet
- AWS KMS Developer Guide — key policies and best practices
- Azure Key Vault security features documentation (soft-delete and purge protection)
- Google Cloud KMS documentation — key rotation and IAM
- PCI DSS v4.0 Requirement 3 (protection of stored account data, key management)
- MITRE CWE-320: Key Management Errors
