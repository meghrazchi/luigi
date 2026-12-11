# Privacy & data protection

[← All categories](../README.md) · Part III — Specialized domains · 7 attacks

Privacy and data protection attacks aim at personal data itself: collecting it at scale, linking it back to individuals, or finding it where it was never supposed to be kept. They matter because a single exposure can affect millions of people at once and triggers legal obligations under regimes such as GDPR and sector-specific laws, on top of the security impact. The common root cause is collecting, copying and keeping more personal data than a purpose requires, with weak inventory of where it flows, so data minimization, retention limits and governed sharing are the core defenses.

```mermaid
flowchart TD
    R["Privacy and data protection attacks"]
    R --> H["Collection and tracking"]
    R --> L["Linkage and inference"]
    R --> E["Exposure of stored data"]
    R --> G["Governance and data flow failures"]
    H --> H1["Web scraping and data harvesting"]
    H --> H2["Browser fingerprinting and tracking"]
    L --> L1["Re-identification of anonymized data"]
    E --> E1["PII leakage in logs and telemetry"]
    E --> E2["Backup and data store exposure"]
    G --> G1["Excessive data retention"]
    G --> G2["Cross-border and third-party data sharing leaks"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Web scraping and data harvesting](01-web-scraping-and-data-harvesting.md) | Medium | Web scraping and data harvesting is the automated, large-scale collection of data from a site, app or API, often personal data such as profiles, contact details, phone numbers or user-generated content. |
| [Re-identification of anonymized data](02-re-identification-of-anonymized-data.md) | High | Re-identification is linking records in a supposedly anonymized or pseudonymized dataset back to real people, usually by joining quasi-identifiers (ZIP code, birth date, gender, timestamps, locations) with other data sources. |
| [Browser fingerprinting and tracking](03-browser-fingerprinting-and-tracking.md) | Medium | Browser fingerprinting and tracking means identifying and following a person across sites and sessions using cookies, storage, tracking pixels, or a fingerprint built from browser and device characteristics that survives cookie clearing. |
| [PII leakage in logs and telemetry](04-pii-leakage-in-logs-and-telemetry.md) | High | PII leakage in logs and telemetry happens when applications, proxies, crash reporters and observability tools record personal data, credentials or tokens (emails, card numbers, passwords, session tokens, request bodies, location) into logs, traces, metrics labels or error reports. |
| [Backup and data store exposure](05-backup-and-data-store-exposure.md) | Critical | Backup and data store exposure is the leak of personal data from databases, search clusters, caches, file shares and backup copies that are reachable without proper authentication, or from backups that are unencrypted and stored outside normal controls. |
| [Excessive data retention](06-excessive-data-retention.md) | Medium | Excessive data retention is keeping personal data longer than needed for its purpose: old customer records, closed accounts, former employees, expired applications, logs and backups that are never deleted. |
| [Cross-border and third-party data sharing leaks](07-cross-border-and-third-party-data-sharing-leaks.md) | High | Cross-border and third-party data sharing leaks occur when personal data flows to vendors, partners, sub-processors or other jurisdictions without adequate legal basis, contractual safeguards, minimization or security, and is then exposed, misused or accessed by parties the data subjects never expected. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
