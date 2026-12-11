# Excessive data retention

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md)
> **Standards:** CWE-359 / CWE-212

## 1. Summary

Excessive data retention is keeping personal data longer than needed for its purpose: old customer records, closed accounts, former employees, expired applications, logs and backups that are never deleted. It is not an attack technique itself, but it multiplies the impact of every other attack: a breach, extortion or insider exposes years of data that should no longer exist, and it is a direct breach of the storage limitation principle in GDPR Article 5(1)(e) and similar laws. The control that matters most is a retention schedule mapped to data stores and enforced by automated deletion (TTLs, lifecycle policies, scheduled purge jobs) that also covers backups, logs and copies. Policy without automation rarely deletes anything.

## 2. How the attack works

Retention risk accumulates silently. Systems are built to create data, not delete it; storage is cheap; teams fear deleting something that might be needed. Over time, data stores hold records about people who are no longer customers or employees, in places nobody tracks.

In depth:
- **No defined schedule.** Without per-category retention periods, the default becomes "forever".
- **Deletion that does not propagate.** Account deletion removes the primary row but leaves data in replicas, search indexes, caches, analytics warehouses, data lakes, logs, email, and third-party processors.
- **Soft delete only.** A `deleted_at` flag hides records from the UI but keeps them readable to anyone with database access.
- **Backups and archives.** Backups kept for years contain every record ever deleted; legal holds are applied broadly and never released.
- **Unstructured copies.** Spreadsheets, exports, email attachments, chat uploads and personal drives hold personal data outside any lifecycle.
- **Legacy systems.** Decommissioned applications whose databases are kept "just in case".

Why it matters: breach disclosures frequently include records of former customers kept long after the relationship ended, and regulators have fined organizations specifically for keeping data beyond its necessary period. Less data also means smaller ransomware extortion leverage, cheaper subject access requests and smaller e-discovery scope.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Personal data collected for a purpose"] --> B["Purpose ends, data not deleted"]
    B --> C["Copies spread to replicas, logs, lakes and backups"]
    C --> D["Breach, insider or extortion reaches stale data"]
    D --> E["Impact scaled by years of retained records"]
    RS["Retention schedule per data category"] -.blocks.-> B
    AD["Automated TTL and purge jobs"] -.blocks.-> B
    PR["Deletion propagated via data map and events"] -.blocks.-> C
    BK["Backup retention aligned to schedule"] -.blocks.-> C
    MIN["Minimize collection at source"] -.blocks.-> A
    C --> D1["Data discovery scans find aged records"]
    B --> D2["Purge job success metrics and alerts"]
```

## 4. Threat model

- **Preconditions:** no enforced retention schedule; no data map of where personal data lives; deletion is manual or soft-only; backups and logs have unlimited retention.
- **Assets at risk / impact:** records of former customers, employees, applicants and users; regulatory fines for storage limitation violations; larger breach notification populations; higher legal discovery cost.
- **Affected environments:** OLTP databases, data warehouses and lakes, search indexes, logs and SIEM, backups and archives, email and collaboration platforms, SaaS applications, file shares.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Retention schedule per data category with legal basis | Prevent | P1 |
| Governance | Data map linking categories to stores and owners | Prevent | P1 |
| Data | TTL indexes, partition drops and scheduled purge jobs | Prevent | P1 |
| Data | Storage lifecycle rules on buckets and archives | Prevent | P1 |
| Data | Deletion propagated to replicas, indexes, lakes and processors | Prevent | P1 |
| Backup | Backup retention aligned with the schedule | Prevent | P2 |
| SaaS | Retention policies in mail and collaboration suites | Prevent | P2 |
| Legal | Scoped, time-limited legal holds with review | Prevent | P2 |
| Monitoring | Data discovery scans for aged personal data | Detect | P2 |
| Monitoring | Purge job metrics and failure alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build or update the record of processing activities (GDPR Article 30) and a data map listing each personal data category, its systems, purpose and owner.
- For each store, measure the age distribution of records and the number of records tied to closed accounts or ended relationships.
- Identify where deletion currently happens and where it does not propagate (replicas, search, warehouse, backups, processors).
- Review backup, log and archive retention settings, and outstanding legal holds.
- Run a data discovery tool across file shares and SaaS to find unmanaged copies.

### Phase 2 — Implement

1. **Retention schedule.** For each category, set a period and trigger (for example "closed account + N years for tax records", "application rejected + N months"), approved by legal and the privacy office.
2. **Database TTLs and purge jobs.**

```javascript
// MongoDB: documents expire automatically 30 days after createdAt
db.sessions.createIndex({ createdAt: 1 }, { expireAfterSeconds: 2592000 })
```

```sql
-- PostgreSQL: monthly partitions make expiry a cheap DROP
DROP TABLE IF EXISTS events_2023_01;
-- Scheduled purge for closed accounts past their retention period
DELETE FROM customers
WHERE closed_at < now() - interval '7 years';
```

3. **Storage lifecycle rules.**

```json
{
  "Rules": [{
    "ID": "expire-exports",
    "Filter": { "Prefix": "exports/" },
    "Status": "Enabled",
    "Expiration": { "Days": 30 },
    "NoncurrentVersionExpiration": { "NoncurrentDays": 7 }
  }]
}
```

4. **Propagate deletion.** Emit a deletion event when a record reaches end of retention or a user erases their account; consumers (search index, warehouse, caches, CRM, processors via API) delete their copies and report completion.
5. **Hard delete or crypto-shred.** Replace soft delete with hard delete after a short grace period, or encrypt per-user data with a per-user key and destroy the key to make all copies unreadable, including backups.
6. **Backups.** Set backup retention to the shortest period that meets recovery needs; document that deleted data ages out of backups and is not restored into production.
7. **Logs.** Retain raw application logs for a short period; keep scrubbed security logs longer only where justified.
8. **Collaboration suites.** Configure retention policies in Microsoft Purview or Google Vault for mail, chat and files, with labels for categories needing longer retention.
9. **Legal holds.** Scope holds to named custodians and data, record an owner and review date, release when the matter closes.

### Phase 3 — Roll out

- **Pilot:** run purge jobs in report-only mode (count what would be deleted) for one domain; review with data owners.
- **Broad:** enable deletion per store, starting with the lowest-risk categories (logs, temporary exports).
- **Enforce:** new systems must declare retention in design review; data discovery runs monthly.
- **Compatibility risks:** deleting data some report or model depends on; legal requirements to retain certain records (tax, employment, regulatory); irreversible deletion. **Rollback:** grace period between soft and hard delete; dry-run counts approved before each first execution.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Retention schedule | Legal and privacy office | M |
| Data map and record of processing | Privacy office with data owners | L |
| TTLs, partitions and purge jobs | Application and data engineering | M |
| Deletion propagation events | Platform engineering | L |
| Backup and log retention alignment | Infrastructure / observability | S |
| Collaboration suite retention policies | IT / messaging admins | S |

## 7. Verification and testing

- **Purge job tests:** integration tests seed records older and newer than the threshold and assert only the old ones are removed.
- **Propagation test:** erase a test user end to end and confirm absence in the primary store, search index, warehouse and each processor's API.
- **Age audit:** a scheduled query per store reports the oldest record of each category; it must not exceed its retention period.
- **Configuration checks:** lifecycle rules present on buckets; backup retention matches policy.

```sql
-- Should return zero rows if retention is enforced
SELECT COUNT(*) FROM customers
WHERE closed_at < now() - interval '7 years';
```

## 8. Detection and monitoring

**Log sources:** purge job logs and metrics, data discovery tool results, storage inventory reports, backup configuration audits, collaboration suite retention reports.

**Key signals:**
- Purge job failures or zero deletions over a period when deletions are expected.
- Records older than the retention period found by age audits.
- New buckets or tables containing personal data without a lifecycle rule or retention tag.
- Lifecycle rule deleted or backup retention increased.

```spl
index=jobs sourcetype=purge_job earliest=-7d
| stats sum(deleted_count) AS deleted, count(eval(status="failed")) AS failures BY job_name
| where failures > 0 OR deleted = 0
```

**Expected false positives:** categories with no records reaching end of retention yet, records under legal hold, new jobs during dry-run phase.

## 9. Incident response playbook

1. **Triage:** when a breach or audit reveals over-retained data, identify the categories, volume and age of records beyond retention.
2. **Contain:** apply access restrictions on the stale data immediately.
3. **Scope:** for an active breach, include over-retained records in the affected population and notification analysis.
4. **Eradicate:** delete the stale data across all copies after legal confirms no hold applies; document the deletion.
5. **Recover:** fix purge jobs or propagation gaps; report to the regulator where required.
6. **Lessons learned:** add the store to the data map and age audits; require retention declaration in design reviews.

## 10. Implementation checklist

- [ ] Retention schedule approved for every personal data category
- [ ] Data map linking categories to stores, owners and processors
- [ ] TTLs, partition drops or purge jobs in every primary store
- [ ] Lifecycle rules on buckets, exports and archives
- [ ] Deletion events propagated to indexes, warehouses, caches and processors
- [ ] Hard delete or crypto-shredding after a short grace period
- [ ] Backup and log retention aligned with the schedule
- [ ] Mail, chat and file retention policies configured
- [ ] Legal holds scoped, owned and reviewed
- [ ] Monthly data discovery and age audits
- [ ] Alerts for purge job failures and missing lifecycle rules
- [ ] Integration tests for purge and erasure propagation

## 11. References

- GDPR Article 5(1)(e) (storage limitation), Article 17 (right to erasure), Article 30 (records of processing)
- ISO/IEC 27701 — Privacy information management
- ISO/IEC 27001:2022 Annex A control 8.10 Information deletion
- NIST Privacy Framework v1.0 (Control-P and Protect-P functions)
- NIST SP 800-88 Rev. 1 — Guidelines for Media Sanitization
- NIST SP 800-53 Rev. 5 — SI-12 Information Management and Retention
- MITRE CWE-212: Improper Removal of Sensitive Information Before Storage or Transfer
- MITRE CWE-359: Exposure of Private Personal Information to an Unauthorized Actor
