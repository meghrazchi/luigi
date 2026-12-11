# Backup and data store exposure

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md), [VM snapshot and disk image theft](../26-virtualization/04-vm-snapshot-and-disk-image-theft.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [Exposed infrastructure-as-code state](../14-cloud-container/16-exposed-infrastructure-as-code-state.md)
> **Standards:** CWE-200 / CWE-306 / CWE-1188 / MITRE ATT&CK T1530 / MITRE ATT&CK T1213

## 1. Summary

Backup and data store exposure is the leak of personal data from databases, search clusters, caches, file shares and backup copies that are reachable without proper authentication, or from backups that are unencrypted and stored outside normal controls. Internet-wide scanners find open Elasticsearch, MongoDB, Redis and similar services within hours, and many of the largest personal data breaches were simply unauthenticated databases or forgotten backup files. The control that matters most is keeping data stores off public networks with authentication always on, combined with encrypted, access-controlled and inventoried backups. Continuous external exposure scanning catches the drift that configuration alone misses.

## 2. How the attack works

Data stores are often deployed for speed: a cluster spun up for analytics or migration, a database restored for testing, a dump copied to a share or bucket "temporarily". When those copies are reachable from the internet or from a broad internal network without authentication, anyone who finds them can read the data.

In depth:
- **Unauthenticated services.** Older default configurations of some NoSQL and search engines bound to all interfaces with authentication disabled. Exposed clusters are indexed by internet search engines for devices and attacked by automated scripts that copy and delete the data and leave ransom notes.
- **Backup and dump files.** SQL dumps, `.bak` files, database exports and archive files left in web roots, open buckets, public file-sharing links or unsecured FTP and NAS shares.
- **Test and staging copies.** Production data restored into lower environments with weaker controls, public IPs and shared credentials.
- **Snapshots and images.** Cloud disk or database snapshots shared publicly or across accounts.
- **Weak or default credentials** on administration consoles and database ports.
- **Backup software and repositories.** Backup servers hold credentials and complete copies of all data, so they are prime targets for theft and for ransomware operators who delete backups before encrypting.
- **Third parties.** Vendors and contractors hold copies of datasets with weaker controls.

Why it matters: an exposed data store usually means bulk disclosure of every record, triggering breach notification under GDPR Articles 33–34 and similar laws, and often regulatory fines for failing Article 32 security of processing.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Data store or backup deployed or copied"] --> B["Reachable from internet or broad network"]
    B --> C["Authentication disabled or default credentials"]
    C --> D["Discovered by internet scanning"]
    D --> E["Bulk copy, deletion or ransom of records"]
    N["Private networking and security groups"] -.blocks.-> B
    AU["Authentication and TLS required by config"] -.blocks.-> C
    EN["Backup encryption with managed keys"] -.blocks.-> E
    IM["Immutable, isolated backup copies"] -.blocks.-> E
    INV["Data store and backup inventory"] -.blocks.-> A
    D --> D1["External attack surface scanning"]
    C --> D2["Anonymous or anomalous access alerts"]
```

## 4. Threat model

- **Preconditions:** a data store or backup is network-reachable from untrusted sources; authentication is off, default or shared; no inventory tracks the copy; backups are unencrypted.
- **Assets at risk / impact:** entire customer and employee datasets, credentials stored in databases, backup integrity needed for ransomware recovery; regulatory and contractual penalties.
- **Affected environments:** Elasticsearch/OpenSearch, MongoDB, Redis, CouchDB, Cassandra, MySQL/PostgreSQL/SQL Server, cloud managed databases, object storage, NAS and file shares, backup appliances and repositories, cloud snapshots.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Data stores on private subnets, no public IPs | Prevent | P1 |
| Configuration | Authentication and TLS enforced, defaults changed | Prevent | P1 |
| Cloud policy | Guardrails blocking public databases, snapshots and buckets | Prevent | P1 |
| Backup | Encryption at rest with managed keys | Prevent | P1 |
| Backup | Immutable or offline copy with separate credentials | Prevent/Respond | P1 |
| Governance | Inventory of data stores, copies and backup locations | Prevent | P1 |
| Data | Masked data in non-production instead of production copies | Prevent | P2 |
| Monitoring | External attack surface scanning | Detect | P1 |
| Monitoring | Cloud posture management and access logging | Detect | P2 |
| Response | Exposure playbook with breach assessment | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build an inventory from cloud APIs (databases, caches, search domains, snapshots, buckets), CMDB, and network scans of your own address space for common data store ports (for example 3306, 5432, 1433, 6379, 9200, 27017).
- Check each data store for public reachability, authentication mode, TLS and admin accounts.
- Search web roots, buckets and file shares for dump and backup file extensions (`.sql`, `.bak`, `.dump`, `.tar.gz`).
- Review backup jobs: where copies land, encryption, who can delete them, and whether an immutable copy exists.
- List snapshots shared publicly or with external accounts.

### Phase 2 — Implement

1. **Private networking.** Place data stores in private subnets, reachable only from application security groups or through private endpoints; no `0.0.0.0/0` ingress on data ports.
2. **Enforce authentication and TLS.** Examples of the relevant settings:

```yaml
# mongod.conf
net:
  bindIp: 10.0.2.15        # private interface only
  tls:
    mode: requireTLS
security:
  authorization: enabled
```

```yaml
# elasticsearch.yml
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
network.host: 10.0.3.20
```

For Redis, set `protected-mode yes`, bind to a private address and configure ACL users (`requirepass` or `ACL SETUSER`).

3. **Cloud guardrails.** Block public access at the organization level.

```hcl
resource "aws_db_instance" "app" {
  identifier           = "app-db"
  publicly_accessible  = false
  storage_encrypted    = true
  kms_key_id           = aws_kms_key.db.arn
  backup_retention_period = 14
  deletion_protection  = true
  # remaining arguments omitted
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

Add service control policies or Azure Policy / GCP organization policy constraints that deny public database endpoints and public snapshot sharing.

4. **Encrypt backups** with KMS-managed keys; separate key administrators from backup operators.
5. **Immutable copies.** Use object lock (S3 Object Lock in compliance mode, Azure immutable blob storage) or a backup vault lock, stored in a separate account with separate credentials.
6. **No production data in lower environments.** Provide masked or synthetic datasets; if production restores are unavoidable, apply production controls to that environment.
7. **Lifecycle cleanup.** Expire ad-hoc dumps and migration copies automatically; require a ticket and owner tag for any data copy.
8. **Rotate defaults** on admin consoles and databases; use SSO or IAM authentication where supported.

### Phase 3 — Roll out

- **Pilot:** apply guardrails in audit mode in one cloud account; fix findings.
- **Broad:** enable deny policies across accounts; migrate exposed stores behind private endpoints.
- **Enforce:** block deployment of public data stores in IaC pipelines (policy as code) and keep external scanning continuous.
- **Compatibility risks:** analysts or vendors connecting directly over the internet lose access (provide VPN or bastion); enabling TLS or authentication requires client changes; object lock retention cannot be shortened in compliance mode. **Rollback:** temporary scoped exceptions with expiry, never re-opening anonymous access.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Data store and backup inventory | Cloud platform / CMDB owner | M |
| Network isolation and authentication | DBA / platform team | M |
| Organization guardrails | Cloud security | S |
| Backup encryption and immutability | Backup / infrastructure team | M |
| Masked non-production data | Data engineering | M |
| External exposure scanning | Security operations | S |

## 7. Verification and testing

- **Config audit:** IaC scanners (Checkov, tfsec, cloud posture tools) report zero public databases, snapshots or buckets with personal data.
- **External view:** authorized, in-scope scanning of your own public IP ranges shows no data store ports open.
- **Authentication check:** from an internal test host, an unauthenticated connection attempt to each data store is rejected.
- **Backup restore test:** quarterly restore from the immutable copy into an isolated environment; verify encryption and integrity.

```bash
# AWS: list DB instances and snapshots that are public
aws rds describe-db-instances \
  --query 'DBInstances[?PubliclyAccessible==`true`].DBInstanceIdentifier'
aws rds describe-db-snapshot-attributes --db-snapshot-identifier "$SNAP" \
  --query 'DBSnapshotAttributesResult.DBSnapshotAttributes[?AttributeName==`restore`].AttributeValues'
```

## 8. Detection and monitoring

**Log sources:** cloud audit logs (AWS CloudTrail, Azure Activity Log, GCP Cloud Audit Logs), database audit logs, VPC flow logs, backup software logs, external attack surface management results.

**Key signals:**
- A data store becoming publicly accessible or a snapshot shared externally.
- Connections to data ports from internet IPs in flow logs.
- Large reads or `DROP`/delete operations from unfamiliar sources.
- Backup deletion, retention changes or failed backup jobs.

```kql
// Azure: storage, database or snapshot configuration changed to public
AzureActivity
| where TimeGenerated > ago(1d)
| where OperationNameValue has_any ("Microsoft.Sql/servers/firewallRules/write",
    "Microsoft.Compute/snapshots/beginGetAccess/action",
    "Microsoft.Storage/storageAccounts/write")
| project TimeGenerated, Caller, OperationNameValue, ResourceId, ActivityStatusValue
```

**Expected false positives:** approved temporary snapshot exports, firewall rules for known partner IPs, scheduled backup rotation.

## 9. Incident response playbook

1. **Triage:** confirm the exposure, data store, data categories and time window; capture configuration and access logs before changes.
2. **Contain:** remove public access, enable authentication, revoke shared snapshot permissions; rotate credentials stored in or used by the data store.
3. **Scope:** use access logs, flow logs and database audit logs to determine whether data was read or deleted and by whom; check for ransom notes or deleted collections.
4. **Eradicate:** remove unneeded copies, fix IaC so the configuration cannot recur.
5. **Recover:** restore deleted data from immutable backups; notify regulators and individuals where required.
6. **Lessons learned:** add guardrails and scanner rules for the specific service; tighten copy approval.

## 10. Implementation checklist

- [ ] Inventory of all data stores, snapshots, dumps and backup locations
- [ ] No data store reachable from the internet, private endpoints only
- [ ] Authentication and TLS enforced on every database, cache and search cluster
- [ ] Default and shared admin credentials replaced
- [ ] Organization policies deny public databases, buckets and snapshot sharing
- [ ] Backups encrypted with managed keys
- [ ] Immutable backup copy in a separate account with separate credentials
- [ ] Masked or synthetic data in non-production
- [ ] Ad-hoc dumps expire automatically and require an owner
- [ ] Continuous external attack surface scanning
- [ ] Alerts on public exposure changes and backup deletion
- [ ] Quarterly restore test from immutable backups

## 11. References

- CIS Benchmarks for MongoDB, Elasticsearch, PostgreSQL, MySQL and cloud providers
- MongoDB Security Checklist; Elastic Stack security documentation; Redis security documentation
- NIST SP 800-209 — Security Guidelines for Storage Infrastructure
- NIST SP 800-122 — Guide to Protecting the Confidentiality of PII
- GDPR Article 32 (security of processing) and Articles 33–34 (breach notification)
- AWS Well-Architected Framework — Security Pillar (data protection)
- MITRE ATT&CK T1530 Data from Cloud Storage and T1213 Data from Information Repositories
- MITRE CWE-1188: Initialization of a Resource with an Insecure Default
