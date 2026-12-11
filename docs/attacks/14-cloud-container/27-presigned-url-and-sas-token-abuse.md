# Presigned URL and SAS token abuse

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Public sharing link exposure](../28-saas-collaboration/03-public-sharing-link-exposure.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md)
> **Standards:** CWE-613 / CWE-598 / MITRE ATT&CK T1530 (Data from Cloud Storage) / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Presigned URLs (Amazon S3, Google Cloud Storage signed URLs) and shared access signatures (Azure Storage SAS) are bearer credentials embedded in a link: anyone holding the URL gets the access it encodes until it expires. Over-scoped, long-lived or leaked links bypass bucket-level privacy controls entirely, and account-key SAS tokens cannot be individually revoked. The control that matters most is issuing short-lived, single-object, least-permission links from identity-backed signers (IAM role sessions, Azure user delegation SAS), with account-key signing disabled and maximum lifetime enforced by policy.

## 2. How the attack works

Signed links exist so applications can grant temporary access to private objects without proxying the bytes. The signature covers the resource, the permissions and the expiry; the storage service checks only the signature, not who presents it.

In depth:
- **Over-scoped tokens.** Azure account SAS or container SAS with read, write, delete and list on a whole account or container, created to "make an integration work"; S3 presigned URLs are per object, but upload flows that let clients choose the key can overwrite other objects.
- **Long lifetimes.** Account-key SAS tokens can carry expiry dates years in the future; GCS signed URLs with V2 signing and HMAC-signed links can outlive the reason they were created. V4 signing caps S3 and GCS presigned URLs at seven days, and Azure user delegation SAS at seven days.
- **Leakage paths.** Tokens in query strings end up in web server and proxy logs, browser history, `Referer` headers sent to third-party scripts, analytics tools, support tickets, chat messages, mobile app bundles and public code repositories (see [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md)).
- **Non-revocable signers.** An account-key SAS stays valid until expiry or until the storage account key is rotated, which breaks every other client using that key. A presigned URL signed with an IAM user's long-term key lives for its full expiry even after the user is disabled, unless the key is deactivated.
- **Weak issuance logic.** An application endpoint that generates links for any object ID the caller supplies, without an authorization check, is an [IDOR](../08-web-application/13-insecure-direct-object-reference-idor.md) that mints valid credentials; upload links without content type or size limits allow hosting malware or very large files at the owner's cost.

It matters because one leaked SAS can expose a whole storage account, and incidents involving shared links with full-account permissions and far-future expiry have exposed very large internal datasets. Root causes are convenience-driven token creation, no lifetime policy, and logging of full URLs.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Application or user creates signed link"] --> B["Link is over-scoped or long-lived"]
    B --> C["Link leaks via logs, Referer, repo or chat"]
    C --> D["Third party presents link to storage service"]
    D --> E["Read, overwrite or delete without identity check"]
    G1["Short expiry and single-object, read-only scope"] -.blocks.-> B
    G2["User delegation SAS and role-session signing only"] -.blocks.-> B
    G3["Disable shared key and HMAC signing by policy"] -.blocks.-> B
    G4["Strip query strings from logs, Referrer-Policy no-referrer"] -.blocks.-> C
    G5["Bucket policy max signature age and SAS expiration policy"] -.blocks.-> D
    G6["Authorization check before issuing every link"] -.blocks.-> A
    D --> D1["Storage logs: SAS use from unexpected IPs"]
    C --> D2["Secret scanning for SAS and signed URLs"]
```

## 4. Threat model

- **Preconditions:** a signed link or SAS token with meaningful scope and remaining lifetime exists and reaches an unintended party, or an issuing endpoint lacks authorization checks.
- **Assets at risk / impact:** objects and containers covered by the token (documents, backups, exports, media), integrity of content served from storage, cost of attacker-driven uploads and egress.
- **Affected environments:** Amazon S3 presigned GET/PUT URLs and presigned POST; Azure Blob, Files, Queue and Table SAS (account, service, user delegation) and stored access policies; Google Cloud Storage V2/V4 signed URLs and signed policy documents, HMAC keys; S3-compatible stores and CDN signed URLs follow the same model.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Signer | Azure `allowSharedKeyAccess=false`, user delegation SAS only | Prevent | P1 |
| Signer | Sign with short-lived role sessions, not IAM user keys; GCP restrict HMAC via `storage.restrictAuthTypes` | Prevent | P1 |
| Scope | One object, minimum permissions, HTTPS only, IP range where feasible | Prevent | P1 |
| Lifetime | Expiry in minutes for downloads; S3 `s3:signatureAge` bucket condition; Azure SAS expiration policy | Prevent | P1 |
| Application | Authorize the caller for the specific object before minting a link | Prevent | P1 |
| Upload | Presigned POST with content-length-range and fixed key prefix | Prevent | P2 |
| Leakage | Redact query strings in logs; `Referrer-Policy: no-referrer`; secret scanning | Prevent | P2 |
| Revocation | Stored access policies for service SAS; key rotation plan | Respond | P2 |
| Monitoring | Storage logs analysed for SAS / query-string auth from unexpected sources | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find code that creates links: `generate_presigned_url`, `generate_presigned_post`, `getSignedUrl`, `generate_blob_sas`, `generate_account_sas`, `generateSasUrl`, `blob.generate_signed_url`.
- Record for each: signer identity type, permissions, scope, expiry, and whether the caller is authorized per object.
- Azure: list storage accounts with `allowSharedKeyAccess` not set to false and without a SAS expiration policy; check Storage logs for `AuthenticationType` of SAS and AccountKey to see real usage.
- AWS: query CloudTrail data events or S3 server access logs for query-string authentication and signature ages; identify any IAM users signing URLs.
- GCP: list HMAC keys (`gcloud storage hmac list`) and code using V2 signing.
- Search repositories, wikis, tickets and logs for SAS signatures (`sig=`) and `X-Amz-Signature` / `X-Goog-Signature` parameters.

### Phase 2 — Implement

1. **Short, scoped S3 links from role sessions** with an authorization check first.

```python
import boto3
s3 = boto3.client("s3")  # running under an IAM role, not user keys

def download_link(user, doc):
    if not user.can_read(doc):          # per-object authorization
        raise PermissionError("forbidden")
    return s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": "docs-prod", "Key": doc.key,
                "ResponseContentDisposition": "attachment"},
        ExpiresIn=300,                  # 5 minutes
    )
```

2. **Constrained uploads** with presigned POST: fixed key prefix, size cap and content type.

```python
post = s3.generate_presigned_post(
    Bucket="uploads-prod",
    Key=f"incoming/{user.id}/{uuid4()}",
    Conditions=[["content-length-range", 1, 10_485_760],
                ["starts-with", "$Content-Type", "image/"]],
    ExpiresIn=300,
)
```

3. **Enforce maximum signature age in the bucket policy** (milliseconds) so long links fail even if code regresses.

```json
{ "Sid": "DenyOldPresignedRequests", "Effect": "Deny", "Principal": "*",
  "Action": "s3:*", "Resource": ["arn:aws:s3:::docs-prod/*"],
  "Condition": {
    "StringEquals": {"s3:authType": "REST-QUERY-STRING"},
    "NumericGreaterThan": {"s3:signatureAge": "600000"} } }
```

4. **Azure: user delegation SAS only.** Disable shared key, set a SAS expiration policy, and generate links with an Entra-issued delegation key.

```bash
az storage account update -n stdocsprod -g rg-data \
  --allow-shared-key-access false \
  --sas-expiration-period 0.01:00:00
```

```python
from datetime import datetime, timedelta, timezone
from azure.storage.blob import BlobServiceClient, BlobSasPermissions, generate_blob_sas
now = datetime.now(timezone.utc)
svc = BlobServiceClient(account_url, credential=managed_identity_credential)
udk = svc.get_user_delegation_key(now, now + timedelta(minutes=15))
sas = generate_blob_sas(account_name="stdocsprod", container_name="docs",
    blob_name=blob_name, user_delegation_key=udk,
    permission=BlobSasPermissions(read=True),
    expiry=now + timedelta(minutes=10), protocol="https")
```

5. **Where service SAS must remain,** bind it to a stored access policy so it can be revoked by editing or deleting the policy, without rotating account keys.
6. **GCP:** use V4 signing via the service account `signBlob` (IAM Credentials API) rather than downloaded keys; restrict HMAC usage with the `storage.restrictAuthTypes` constraint; keep expiry to minutes.
7. **Stop leakage.** Redact query strings in access logs, APM and analytics; send `Referrer-Policy: no-referrer` on pages that embed links; enable secret scanning (GitHub push protection detects Azure SAS and storage keys).
8. **Prefer a proxy or CDN** with its own short-lived signed cookies for high-value content, so storage credentials never reach clients.

### Phase 3 — Roll out

- **Pilot:** move one application to role-session signing and user delegation SAS; run the S3 signature-age deny in a staging bucket.
- **Broad:** migrate integrations that rely on account keys; replace long-lived partner SAS with scheduled, short-lived link delivery or identity federation.
- **Enforce:** set `allowSharedKeyAccess=false` via Azure Policy (`Deny`), apply signature-age conditions on all sensitive buckets, and enforce GCP auth-type restrictions.
- **Compatibility risks:** tools (older Storage Explorer modes, AzCopy with keys, backup agents) that depend on shared key; links in emails that recipients open days later. **Rollback:** re-enable shared key per account temporarily with a ticket; lengthen expiry for a specific flow rather than removing the policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Code inventory of link issuance | Application developers / AppSec | M |
| Signer migration and authorization checks | Application developers | M |
| Storage account and bucket policies | Cloud platform team | S |
| Log redaction and secret scanning | DevOps / observability | S |
| SAS usage monitoring | Security operations | S |

## 7. Verification and testing

- Unit tests assert link expiry ≤ the agreed maximum and that the issuing endpoint returns 403 for objects the caller cannot access.
- Integration test: a presigned URL older than the bucket's `s3:signatureAge` limit returns `AccessDenied`.
- Azure: `az storage account show --query "{sk:allowSharedKeyAccess,sas:sasPolicy}"` shows `false` and the expected period; a request signed with an account key is rejected.
- GCP: `gcloud storage hmac list` returns no active keys outside exceptions; org policy constraint is enforced.
- Log review confirms that URLs in access logs and APM traces have query strings removed.
- Secret-scanning test commit containing a dummy SAS-like string is blocked by push protection.

## 8. Detection and monitoring

- **Log sources:** Azure Storage resource logs (`StorageBlobLogs`), S3 server access logs and CloudTrail data events (`additionalEventData.AuthenticationMethod` = `QueryString`), GCS Data Access audit logs, secret-scanning alerts.
- **Key signals:** SAS or account-key authentication on accounts that should use Entra ID only; SAS use from IP ranges or countries never seen before; bursts of list or read operations via SAS; presigned requests with old signature ages; downloads of many distinct objects via signed URLs from one source.

```kql
StorageBlobLogs
| where TimeGenerated > ago(1d)
| where AuthenticationType in ("SAS", "AccountKey")
| summarize ops=count(), objects=dcount(Uri), ips=make_set(CallerIpAddress, 20)
    by AccountName, AuthenticationType, OperationName, bin(TimeGenerated, 1h)
| where ops > 500 or AuthenticationType == "AccountKey"
| order by ops desc
```

- **Expected false positives:** legitimate partner integrations and CDN origin fetches; maintain an allowlist of known caller ranges per account.

## 9. Incident response playbook

1. **Triage:** identify the leaked link or token, its scope, permissions and expiry, and where it was exposed; use storage logs to list every request made with it.
2. **Contain:** for a service SAS tied to a stored access policy, delete or change the policy; for account SAS, rotate the signing account key (coordinate with dependent clients); for user delegation SAS, revoke user delegation keys; for S3, deactivate the signing IAM user key or revoke the role sessions; tighten the bucket policy.
3. **Eradicate:** remove the token from repos, tickets, logs and chat history; fix the issuance code (scope, expiry, authorization).
4. **Recover:** restore overwritten or deleted objects from versions; scan uploaded objects; notify affected data owners and assess breach-notification duties.
5. **Lessons learned:** add the missing lifetime policy or shared-key block; add the leaked pattern to secret-scanning custom patterns.

## 10. Implementation checklist

- [ ] Inventory of every code path that issues signed links or SAS
- [ ] Per-object authorization check before issuing any link
- [ ] Download links expire in minutes; scope is a single object and read-only
- [ ] Uploads use presigned POST with size, type and key-prefix conditions
- [ ] Signing uses role sessions or user delegation keys, never long-term user or account keys
- [ ] Azure `allowSharedKeyAccess=false` and SAS expiration policy enforced by Azure Policy
- [ ] S3 bucket policies cap `s3:signatureAge` on sensitive buckets
- [ ] GCP HMAC usage restricted; V4 signing via IAM Credentials API
- [ ] Remaining service SAS bound to stored access policies
- [ ] Query strings redacted in logs; `Referrer-Policy: no-referrer` set
- [ ] Secret scanning detects SAS tokens and signed URLs
- [ ] Alerts on SAS/account-key use from unexpected sources tested

## 11. References

- Amazon S3 User Guide — "Sharing objects with presigned URLs" and "Limiting presigned URL capabilities" (`s3:signatureAge`, `s3:authType`)
- Microsoft Learn — "Grant limited access to Azure Storage resources using shared access signatures", "Prevent Shared Key authorization", "Configure a SAS expiration policy"
- Microsoft Learn — "Create a user delegation SAS"
- Google Cloud Storage — Signed URLs (V4 signing) and HMAC keys
- OWASP Cheat Sheet — "Information exposure through query strings in URL" (OWASP community page)
- CWE-598: Use of GET Request Method With Sensitive Query Strings
- NIST SP 800-53 Rev. 5 — AC-3 Access Enforcement, IA-5 Authenticator Management
