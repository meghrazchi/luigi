# Re-identification of anonymized data

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Web scraping and data harvesting](../30-privacy-data/01-web-scraping-and-data-harvesting.md), [Cross-border and third-party data sharing leaks](../30-privacy-data/07-cross-border-and-third-party-data-sharing-leaks.md), [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md), [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-359 / CWE-202

## 1. Summary

Re-identification is linking records in a supposedly anonymized or pseudonymized dataset back to real people, usually by joining quasi-identifiers (ZIP code, birth date, gender, timestamps, locations) with other data sources. Datasets released for research, analytics, partners or open data can expose sensitive attributes such as health, location or purchases once a few records are linked. The control that matters most is a formal de-identification process with measured re-identification risk before release: generalization and suppression to meet k-anonymity-style thresholds, or differential privacy for aggregate outputs, plus contractual and access controls on the recipients. Removing names and IDs alone is not anonymization.

## 2. How the attack works

Removing direct identifiers (name, email, account ID) leaves quasi-identifiers, attributes that are not unique alone but become unique in combination. Classic research showed that ZIP code, full birth date and gender together uniquely identify a large majority of the US population, and that a handful of location points or purchase timestamps identify most individuals in mobility and card datasets.

In depth:
- **Linkage attacks.** A released dataset is joined with a public or purchased dataset (voter rolls, social media, data broker files) on shared quasi-identifiers. A famous case re-identified a state governor's hospital record this way.
- **Sparse high-dimensional data.** Ratings, browsing histories, purchase baskets and location traces are so sparse that a few known points match one record. The Netflix Prize and AOL search log releases were re-identified by researchers this way.
- **Pseudonym reversal.** Hashing an email or phone number without a secret key is reversible by hashing candidate values; small identifier spaces (phone numbers, national IDs) are fully enumerable.
- **Differencing and aggregate attacks.** Repeated queries against an analytics interface, or two overlapping aggregate tables, can isolate one person's value when small cells are not suppressed.
- **Attribute disclosure.** Even without singling out a person, a group where everyone shares a sensitive value (all records in a small cell have the same diagnosis) reveals that value.
- **Model outputs.** Machine-learning models trained on personal data can leak membership or attributes; see membership inference.

Why it matters: under GDPR, pseudonymized data is still personal data (Recital 26), so a "de-identified" release that can be re-identified is an unauthorized disclosure. Under HIPAA, de-identification must follow Safe Harbor or Expert Determination.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Dataset released with direct identifiers removed"] --> B["Quasi-identifiers remain in records"]
    B --> C["Joined with external auxiliary data"]
    C --> D["Unique matches single out individuals"]
    D --> E["Sensitive attributes linked to named people"]
    G["Generalization and suppression to k threshold"] -.blocks.-> B
    K["Keyed pseudonyms with secret key"] -.blocks.-> C
    DP["Differential privacy on aggregate outputs"] -.blocks.-> D
    S["Small-cell suppression and query auditing"] -.blocks.-> D
    L["Data use agreement and controlled access enclave"] -.blocks.-> C
    D --> D1["Release risk scoring before publication"]
    C --> D2["Query pattern monitoring in analytics enclave"]
```

## 4. Threat model

- **Preconditions:** a dataset or analytics interface is shared beyond the original controller; quasi-identifiers remain at fine granularity; auxiliary data about the same population exists; recipients are not technically or contractually restricted.
- **Assets at risk / impact:** health, financial, location, behavioral and demographic data; regulatory breach status; loss of trust; research program shutdowns.
- **Affected environments:** open-data portals, research data sharing, analytics exports to partners and ad-tech, data warehouses and BI dashboards with self-service queries, ML training sets, test data copied from production.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Documented de-identification standard and release review | Prevent | P1 |
| Data | Remove direct identifiers, generalize and suppress quasi-identifiers | Prevent | P1 |
| Data | Measure k-anonymity, l-diversity and uniqueness before release | Prevent | P1 |
| Data | Keyed pseudonymization (HMAC with secret key, not plain hash) | Prevent | P1 |
| Analytics | Differential privacy for published statistics and query APIs | Prevent | P2 |
| Analytics | Minimum cell size and query auditing | Prevent/Detect | P2 |
| Access | Controlled enclave instead of file export | Prevent | P2 |
| Legal | Data use agreement prohibiting re-identification | Prevent | P2 |
| Test data | Synthetic or masked data in non-production | Prevent | P2 |
| Monitoring | Logging of enclave queries and exports | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every dataset leaving the production boundary: partner feeds, research extracts, open data, BI extracts, ML training sets, test environment copies.
- For each, list direct identifiers, quasi-identifiers (dates, postcodes, age, gender, occupation, rare diagnoses, location traces) and sensitive attributes.
- Find plain-hash pseudonyms: unsalted SHA-256 or MD5 of email, phone or national ID are reversible by enumeration.
- Measure uniqueness: the share of records unique on their quasi-identifier combination.

```sql
-- Equivalence classes on quasi-identifiers; classes below k are risky
SELECT zip3, birth_year, gender, COUNT(*) AS class_size
FROM research_extract
GROUP BY zip3, birth_year, gender
HAVING COUNT(*) < 5
ORDER BY class_size;
```

### Phase 2 — Implement

1. **Adopt a de-identification standard** (based on NIST SP 800-188 and ISO/IEC 20889 terminology) defining release models (public, controlled, enclave), required thresholds and who approves releases.
2. **Remove and generalize.** Drop direct identifiers; truncate postcodes, convert birth dates to year or age band, round timestamps, coarsen locations to regions, top-code extreme values.
3. **Suppress small classes.** Enforce a minimum equivalence class size (k of 5 to 11 is common for public releases, chosen by policy) and check l-diversity for sensitive attributes.
4. **Keyed pseudonyms.** Replace identifiers with HMAC values using a secret key held by the data controller, rotated per release when linkage across releases is not needed.

```python
import hmac, hashlib

def pseudonym(identifier: str, key: bytes) -> str:
    # Key lives in a KMS/secret store, never shipped with the dataset
    return hmac.new(key, identifier.strip().lower().encode(), hashlib.sha256).hexdigest()
```

5. **Differential privacy for aggregates.** Publish statistics through a vetted DP library (for example OpenDP or Google's differential-privacy library) with a tracked privacy budget (epsilon) per dataset.
6. **Minimum cell sizes in BI.** Configure dashboards and query APIs to suppress counts below the threshold and to block queries that differ only by one record.
7. **Prefer enclaves over exports.** Give researchers access in a controlled environment where only vetted aggregate outputs can leave (output checking).
8. **Contracts.** Data use agreements prohibit re-identification, linkage with other data and onward sharing, with audit rights.
9. **Non-production data.** Use masking or synthetic data generation for test and development copies rather than raw production extracts.

### Phase 3 — Roll out

- **Pilot:** apply the standard to one recurring release; compare utility (analyst feedback) against measured risk.
- **Broad:** require release review for all new extracts; retrofit existing partner feeds by priority of sensitivity.
- **Enforce:** block exports from the warehouse without an approved release ticket; DP budget tracked centrally.
- **Compatibility risks:** reduced analytic utility from generalization and noise; partners relying on stable identifiers across releases. **Rollback:** keep previous release pipelines available for controlled-access recipients only while utility issues are resolved.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| De-identification standard and release board | Privacy office / DPO | M |
| Risk measurement scripts | Data engineering | M |
| Keyed pseudonymization service | Data platform | S |
| Differential privacy for statistics | Data science | L |
| Enclave and output checking | Data platform / research IT | L |
| Data use agreements | Legal | S |

## 7. Verification and testing

- **Risk metrics in CI for data pipelines:** a release job computes minimum class size and the share of unique records and fails if below policy.
- **Pseudonym check:** confirm that hashing a sample of known emails with plain SHA-256 does not match any pseudonym in the release.
- **Motivated-intruder test:** an authorized internal team attempts linkage against permitted public data under a documented, in-scope test and reports match rates.
- **BI checks:** query a dashboard filter combination that yields a small cell and confirm it is suppressed.
- **DP audit:** confirm the epsilon ledger matches published outputs.

```python
def test_release_meets_k(df, quasi=("zip3", "birth_year", "gender"), k=5):
    sizes = df.groupby(list(quasi)).size()
    assert sizes.min() >= k, f"classes below k: {(sizes < k).sum()}"
```

## 8. Detection and monitoring

**Log sources:** data warehouse query logs (Snowflake `QUERY_HISTORY`, BigQuery audit logs, Redshift `STL_QUERY`), enclave session and output-check logs, DLP alerts on exports, data catalog lineage.

**Key signals:**
- Exports of tables tagged as personal outside an approved release.
- Many narrow queries on the same population that differ by one filter (differencing pattern).
- Queries joining de-identified tables with tables containing direct identifiers.

```sql
-- Snowflake: large exports from tables tagged PII (tag lookup is a placeholder view)
SELECT user_name, query_text, rows_produced, start_time
FROM snowflake.account_usage.query_history
WHERE start_time > DATEADD(day, -1, CURRENT_TIMESTAMP())
  AND query_text ILIKE '%research_extract%'
  AND rows_produced > 100000;
```

**Expected false positives:** scheduled approved release jobs, data quality checks, analysts doing legitimate drill-downs.

## 9. Incident response playbook

1. **Triage:** confirm whether records were actually re-identified or a credible method exists; identify the dataset, version and recipients.
2. **Contain:** withdraw the dataset from public portals, revoke partner access and keys, request deletion from recipients under the data use agreement.
3. **Scope:** determine which individuals and attributes are exposed and how many copies exist.
4. **Eradicate:** rotate pseudonymization keys, re-run the release with stronger generalization or DP.
5. **Recover:** assess notification duties (GDPR Art. 33 and 34, HIPAA breach rule where relevant) and notify regulators and individuals as required.
6. **Lessons learned:** update thresholds, add the auxiliary data source used to the risk model, and retrain the release board.

## 10. Implementation checklist

- [ ] Inventory of all datasets leaving production with identifier classification
- [ ] De-identification standard with release models and approvers
- [ ] Direct identifiers removed and quasi-identifiers generalized
- [ ] Minimum class size and uniqueness checks enforced in release pipelines
- [ ] Plain hashes replaced by keyed HMAC pseudonyms with managed keys
- [ ] Differential privacy for published statistics with tracked epsilon
- [ ] Small-cell suppression in BI dashboards and query APIs
- [ ] Controlled enclave with output checking for sensitive research data
- [ ] Data use agreements prohibiting re-identification
- [ ] Masked or synthetic data in non-production environments
- [ ] Warehouse query and export monitoring for PII-tagged tables
- [ ] Re-identification incident playbook including recall of datasets

## 11. References

- NIST SP 800-188 — De-Identifying Government Datasets
- NIST IR 8053 — De-Identification of Personal Information
- ISO/IEC 20889 — Privacy enhancing data de-identification terminology and classification of techniques
- Article 29 Working Party Opinion 05/2014 on Anonymisation Techniques
- GDPR Recital 26 and Article 4(5) (pseudonymisation)
- HHS guidance on de-identification under the HIPAA Privacy Rule (Safe Harbor and Expert Determination)
- UK ICO guidance on anonymisation and pseudonymisation
- MITRE CWE-359: Exposure of Private Personal Information to an Unauthorized Actor
