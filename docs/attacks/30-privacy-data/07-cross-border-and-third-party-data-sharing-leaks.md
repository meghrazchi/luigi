# Cross-border and third-party data sharing leaks

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md), [Browser fingerprinting and tracking](../30-privacy-data/03-browser-fingerprinting-and-tracking.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-359 / CWE-200 / MITRE ATT&CK T1199

## 1. Summary

Cross-border and third-party data sharing leaks occur when personal data flows to vendors, partners, sub-processors or other jurisdictions without adequate legal basis, contractual safeguards, minimization or security, and is then exposed, misused or accessed by parties the data subjects never expected. Breaches at processors (support platforms, marketing tools, payroll, file transfer services, AI services) regularly expose customer data of hundreds of organizations at once, and unlawful transfers carry large fines. The control that matters most is knowing every outbound data flow: a vendor and data-flow register with risk assessment, contracts (data processing agreements and transfer mechanisms), and technical minimization so each third party receives only the fields it needs, preferably pseudonymized and encrypted.

## 2. How the attack works

Data leaves the organization through many legitimate channels: SaaS processors, API integrations, file exports to partners, analytics and advertising tags, outsourced support, offshore development teams and AI services. Each channel inherits the third party's security posture and jurisdiction.

In depth:
- **Processor breaches.** A vendor holding your customers' data is compromised; widely used file-transfer appliances and customer-support platforms have been mass-exploited, exposing data of many client organizations at once.
- **Over-sharing.** Integrations send full records when the vendor needs a few fields; staff upload whole datasets to a tool for convenience.
- **Unknown sub-processors.** Vendors pass data on to their own providers in other countries without notice.
- **Unlawful transfers.** Personal data moves to jurisdictions without an adequacy decision or appropriate safeguards; the Schrems II judgment (CJEU, 2020) invalidated the EU-US Privacy Shield and required transfer impact assessments for Standard Contractual Clauses.
- **Government access risk.** Data held by providers subject to foreign surveillance laws can be compelled without the controller's knowledge.
- **Onward use.** Partners use shared data for their own purposes (advertising, model training, resale), turning a processor into an unauthorized controller.
- **Offboarding gaps.** Terminated vendors keep data and access tokens.

Why it matters: the controller remains accountable for processors (GDPR Article 28) and for transfers (Articles 44–49). Regulators have issued some of the largest GDPR fines for unlawful transfers.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Personal data shared with vendor or partner"] --> B["Full records sent, more than needed"]
    B --> C["Stored in other jurisdiction or passed to sub-processors"]
    C --> D["Vendor breach, misuse or foreign access"]
    D --> E["Customer data exposed beyond expectations"]
    VR["Vendor risk assessment and register"] -.blocks.-> A
    DPA["DPA, SCCs and transfer impact assessment"] -.blocks.-> C
    MIN["Field minimization and pseudonymization"] -.blocks.-> B
    ENC["Encryption with customer-held keys and regional hosting"] -.blocks.-> D
    OFF["Offboarding with deletion certification"] -.blocks.-> D
    B --> D1["Egress and DLP monitoring of data flows"]
    D --> D2["Vendor breach notification and threat intel"]
```

## 4. Threat model

- **Preconditions:** outbound data flows not inventoried; no contractual or security review of vendors; integrations sending full records; data stored or accessed in jurisdictions without safeguards; no offboarding process.
- **Assets at risk / impact:** customer, employee and patient data held by third parties; regulatory penalties for unlawful transfer or inadequate processor oversight; contract liability; reputational harm from a vendor's breach.
- **Affected environments:** SaaS applications, data integrations and ETL, SFTP and managed file transfer, marketing and ad platforms, outsourced support and BPO, offshore engineering access, cloud regions, AI and LLM APIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Vendor and data-flow register with data categories and locations | Prevent | P1 |
| Governance | Security and privacy assessment before onboarding | Prevent | P1 |
| Legal | DPA (Art. 28), SCCs or other transfer mechanism, TIA | Prevent | P1 |
| Data | Field-level minimization and pseudonymization in integrations | Prevent | P1 |
| Data | Encryption in transit and at rest, customer-managed keys where possible | Prevent | P2 |
| Hosting | Data residency settings and regional endpoints | Prevent | P2 |
| Access | Scoped API credentials per vendor, short-lived | Prevent | P2 |
| Monitoring | DLP and egress monitoring for unapproved destinations | Detect | P2 |
| Monitoring | Vendor breach and sub-processor change tracking | Detect | P2 |
| Response | Offboarding with deletion certification and credential revocation | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build the register from procurement records, SSO app catalogs, OAuth grants, firewall and proxy egress logs, ETL job definitions and expense reports (to find shadow SaaS).
- For each vendor: data categories shared, volume, purpose, storage and support locations, sub-processors, contract status (DPA, transfer mechanism), security attestations (SOC 2 Type II, ISO/IEC 27001).
- Map cross-border transfers and the mechanism used for each (adequacy decision, SCCs, binding corporate rules, derogations).
- Review integration payloads: which fields are sent versus needed.

### Phase 2 — Implement

1. **Tiered vendor assessment.** Classify vendors by data sensitivity and volume; require questionnaires and attestations proportional to tier; reassess annually.
2. **Contracts.** Article 28 DPA with security measures, breach notification timelines, sub-processor approval, audit rights, deletion on termination; Standard Contractual Clauses (2021 EU modules) plus a transfer impact assessment for restricted transfers.
3. **Minimize fields at the integration layer.**

```python
VENDOR_FIELDS = {
    "email_service": {"customer_ref", "email", "locale"},
    "shipping": {"order_ref", "name", "address", "postcode", "country"},
}

def payload_for(vendor: str, record: dict) -> dict:
    allowed = VENDOR_FIELDS[vendor]          # KeyError for unregistered vendors
    return {k: v for k, v in record.items() if k in allowed}
```

4. **Pseudonymize** identifiers shared with analytics or research partners using keyed HMAC references held only by you.
5. **Residency and encryption.** Select regional data residency options in SaaS where available; use customer-managed keys (BYOK/HYOK) for high-sensitivity data so the provider cannot read it without your key.
6. **Scoped credentials.** Issue each vendor its own API credentials with least privilege, IP allowlisting where feasible and expiry; avoid shared service accounts.
7. **Egress control.** Restrict outbound file transfers and uploads to approved destinations via secure web gateway or CASB policies; DLP rules for bulk personal data leaving to unapproved domains.
8. **AI services.** Route LLM use through approved enterprise endpoints with no-training and retention terms; block consumer AI uploads of classified data.
9. **Offboarding.** On termination: revoke credentials and OAuth grants, obtain deletion certification, remove from the register.

### Phase 3 — Roll out

- **Pilot:** apply the register and assessment to the top 20 vendors by data volume.
- **Broad:** extend to all vendors; integrate assessments into procurement so no purchase order is issued without them.
- **Enforce:** CASB and DLP rules move from monitor to block for unapproved destinations.
- **Compatibility risks:** business teams blocked from tools they rely on; minimization breaking vendor features; residency options adding cost. **Rollback:** time-bound exceptions approved by the privacy office with compensating controls.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Vendor and data-flow register | Privacy office / procurement | M |
| Vendor security assessments | Third-party risk management | M |
| DPAs, SCCs and TIAs | Legal | M |
| Integration minimization and pseudonymization | Integration engineering | M |
| CASB, DLP and egress controls | Security engineering | M |
| Offboarding process | Procurement with IT | S |

## 7. Verification and testing

- **Register completeness:** reconcile the register against SSO apps, OAuth grants and egress destinations monthly; unknown destinations are findings.
- **Payload tests:** contract tests assert each vendor payload contains only allowlisted fields.
- **Contract audit:** sample vendors and confirm DPA, transfer mechanism and TIA are on file.
- **Egress test:** from a managed test device, an upload of test-labeled data to an unapproved destination is blocked by DLP.
- **Offboarding audit:** terminated vendors have no active credentials or grants.

```python
def test_shipping_payload_is_minimal():
    rec = {"order_ref": "o1", "name": "A", "address": "x", "postcode": "1",
           "country": "NL", "email": "a@b.c", "dob": "1990-01-01"}
    assert set(payload_for("shipping", rec)) == VENDOR_FIELDS["shipping"]
```

## 8. Detection and monitoring

**Log sources:** CASB and secure web gateway logs, DLP alerts, OAuth and SSO app grant logs, ETL and MFT transfer logs, vendor breach notifications, sub-processor change notices.

**Key signals:**
- Bulk uploads of personal data to domains not in the register.
- New OAuth applications granted access to mail or files.
- Transfer volumes to a vendor far above baseline.
- Vendor breach disclosures and newly added sub-processors.

```kql
// Microsoft Defender for Cloud Apps: large uploads to unsanctioned apps
CloudAppEvents
| where Timestamp > ago(1d) and ActionType has "Upload"
| join kind=inner (UnsanctionedApps) on Application  // placeholder table of unsanctioned apps
| summarize Uploads=count() by AccountDisplayName, Application
| where Uploads > 50
```

**Expected false positives:** approved vendors not yet in the register, legitimate bulk migrations, personal use of consumer storage without personal data.

## 9. Incident response playbook

1. **Triage:** on a vendor breach notice or detected leak, identify which datasets the vendor held, volume and data categories from the register.
2. **Contain:** suspend the integration, rotate shared credentials and API keys, revoke OAuth grants.
3. **Scope:** obtain the vendor's investigation details, affected time window and whether sub-processors were involved.
4. **Eradicate:** require remediation evidence before re-enabling; reduce fields shared or switch vendor.
5. **Recover:** as controller, assess notification duties to regulators and individuals (the processor's notice to you starts your own clock in practice).
6. **Lessons learned:** update vendor tiering, contract clauses and minimization rules.

## 10. Implementation checklist

- [ ] Vendor and data-flow register with data categories, locations and sub-processors
- [ ] Tiered security and privacy assessment before onboarding
- [ ] DPA in place for every processor
- [ ] Transfer mechanism and transfer impact assessment for restricted transfers
- [ ] Integration payloads limited to allowlisted fields
- [ ] Keyed pseudonymization for analytics and research partners
- [ ] Data residency and customer-managed keys for high-sensitivity data
- [ ] Per-vendor scoped and expiring credentials
- [ ] CASB/DLP controls on uploads to unapproved destinations
- [ ] Approved enterprise AI endpoints with no-training terms
- [ ] Monthly reconciliation of register against SSO, OAuth and egress data
- [ ] Offboarding with credential revocation and deletion certification

## 11. References

- GDPR Article 28 (processors) and Chapter V Articles 44–49 (transfers)
- European Data Protection Board Recommendations 01/2020 on supplementary measures for transfers
- European Commission Standard Contractual Clauses (2021)
- ISO/IEC 27701 — Privacy information management
- ISO/IEC 27036 — Information security for supplier relationships
- NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management Practices
- NIST Privacy Framework v1.0
- MITRE ATT&CK T1199 Trusted Relationship
