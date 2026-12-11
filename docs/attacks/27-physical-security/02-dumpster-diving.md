# Dumpster diving

> **Category:** Physical security · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Pretexting](../12-social-engineering/06-pretexting.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Lost or stolen devices](05-lost-or-stolen-devices.md), [Excessive data retention](../30-privacy-data/06-excessive-data-retention.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CAPEC-406 Dumpster Diving / NIST SP 800-88 Rev. 1 / NIST SP 800-53 MP-6 / ISO/IEC 27001:2022 A.7.14

## 1. Summary

Dumpster diving is recovering useful information from an organization's discarded paper, media and equipment: printouts, sticky notes, org charts, invoices, old drives and phones. It matters because discarded material is outside every digital control and often feeds social engineering, account takeover or direct data breaches, and data-protection regulators treat careless disposal as a reportable failure. The control that matters most is a secure disposal chain: locked collection consoles, cross-cut shredding or certified destruction for paper, and NIST SP 800-88 sanitization with certificates for any storage media.

## 2. How the attack works

Organizations generate a steady stream of discarded material that still carries information. Once it leaves the desk it typically passes through open recycling bins, cleaning staff, loading docks and external waste containers, often with no one tracking it. Anyone with access along that path, inside or outside, can collect it.

What is typically recovered and why it matters:
- **Reconnaissance material.** Internal phone lists, org charts, project names, vendor invoices and meeting notes give an attacker the names, jargon and relationships needed for convincing pretexting and spear phishing.
- **Credentials and secrets.** Sticky notes with passwords, printed onboarding letters with initial passwords, Wi-Fi keys, and printed configuration or recovery codes.
- **Regulated data.** Customer records, medical or HR documents, payment slips and contracts, which create breach-notification obligations if found.
- **Storage media and devices.** Hard drives, SSDs, USB sticks, printers and copiers with internal disks, and phones that were discarded or sent for recycling without sanitization. Data remains recoverable after a simple delete or quick format.
- **Strip-cut shreds.** Low-security strip shredding can be reassembled; it is better than nothing but insufficient for sensitive material.

In many jurisdictions material in an external bin may not be legally protected once discarded, so legal recourse is weak. Insider variants include staff or contractors removing material from internal recycling. The root causes are unclear data classification, convenience bins next to desks, unsupervised waste areas, and asset disposal handled by facilities without security involvement.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Sensitive paper or media discarded"] --> B["Open bin or recycling"]
    B --> C["Waste moves to loading dock or external container"]
    C --> D["Material collected by outsider or insider"]
    D --> E["Information reconstructed"]
    E --> F["Social engineering, account takeover or breach"]
    CD["Clear desk and print-on-release"] -.blocks.-> A
    LC["Locked shred consoles"] -.blocks.-> B
    SC["Secured, locked waste area"] -.blocks.-> C
    DS["Cross-cut shredding and certified destruction"] -.blocks.-> E
    SAN["NIST 800-88 media sanitization"] -.blocks.-> E
    C --> D1["Detect: CCTV on waste area"]
    B --> D2["Detect: periodic bin audits"]
```

## 4. Threat model

- **Preconditions:** sensitive information is printed or written down; disposal relies on open bins or unshredded recycling; external waste containers are unlocked or accessible; media disposal lacks sanitization or verification.
- **Assets at risk / impact:** personal and customer data, credentials, internal structure and project information, intellectual property, data on retired drives and devices; regulatory fines and breach notification.
- **Affected environments:** offices, branches, clinics, warehouses, home workers printing at home, IT asset disposal (ITAD) chains, leased copiers and printers returned to lessors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Data classification with disposal rules per level | Prevent | P1 |
| Paper | Locked shred consoles, cross-cut shredding (DIN 66399 P-4 or higher for sensitive) | Prevent | P1 |
| Vendor | Certified destruction vendor (for example NAID AAA) with certificates of destruction | Prevent | P1 |
| Media | NIST SP 800-88 clear/purge/destroy with documented verification | Prevent | P1 |
| Facility | Locked, lit, camera-covered waste and recycling area | Prevent/Detect | P2 |
| Printing | Secure print release; reduce printing | Prevent | P2 |
| User | Clear desk policy and no written passwords | Prevent | P2 |
| Monitoring | Periodic bin audits and CCTV review | Detect | P3 |
| Response | Disposal-incident playbook tied to breach assessment | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Walk the disposal path for each site: desks, print rooms, internal recycling, cleaning crew handling, loading dock, external containers, and the vendor pickup.
- Perform an authorized bin audit: with facilities and privacy sign-off, sample recycling and general waste for sensitive material and record what was found and from which area.
- Inventory how retired laptops, drives, phones, printers and copiers leave the organization, and whether sanitization certificates exist for them.
- Review the destruction vendor contract for chain-of-custody, background checks, destruction standards and audit rights.

### Phase 2 — Implement

1. **Classify and set disposal rules.** Map each classification level to a disposal method: public → normal recycling; internal → shred console; confidential and restricted → shred console with certified destruction, never desk-side bins.
2. **Deploy locked consoles.** Place locked shred consoles next to printers and in every work area; remove open "confidential" boxes. Keys held by the vendor only.
3. **Contract a certified vendor.** Require on-site or tracked off-site destruction, a particle size appropriate to the data (DIN 66399 or ISO/IEC 21964 level P-4 or higher for personal data), and a certificate of destruction per pickup.
4. **Sanitize media per NIST SP 800-88.** Choose clear, purge or destroy per media type and confidentiality; use cryptographic erase on self-encrypting drives and encrypted endpoints, then verify. Example for a Linux-managed NVMe drive before reuse:

```bash
# Run only on decommissioned assets, after asset-ID confirmation.
# Cryptographic erase on NVMe via the format command (Secure Erase Setting 2).
DEV=/dev/nvme0n1
nvme id-ctrl "$DEV" | grep -i -E 'fna|sanicap'   # confirm crypto erase support
nvme format "$DEV" --ses=2
# Record the result against the asset ID in the ITAD register
echo "$(date -Is) $(hostname) $DEV crypto-erase done" >> /var/log/itad-sanitize.log
```

5. **Leased devices.** Require copier and printer disks to be wiped or retained at lease end; add this clause to contracts.
6. **Secure the waste area.** Lock external containers, fence or enclose the area, add lighting and CCTV, and restrict loading dock access.
7. **Reduce what is printed.** Enable secure print release (badge or PIN at the printer) and set retention limits on print queues.
8. **Clear desk.** Publish and train a clear desk policy; prohibit writing passwords down and roll out a password manager.

### Phase 3 — Roll out

- **Pilot:** one site with consoles, vendor and bin audit before/after comparison.
- **Broad:** all sites and home-worker guidance (personal shredders or return of printed material to the office).
- **Enforce:** quarterly bin audits with results reported to site leads; ITAD releases require a sanitization record.
- **Compatibility risks:** cost of consoles and vendor pickups; legal holds that require retention instead of destruction. **Rollback:** not applicable to destruction itself; keep legal-hold checks before each destruction run.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Disposal policy and classification mapping | Privacy / information governance | S |
| Consoles and vendor contract | Facilities / procurement | M |
| Media sanitization process | IT asset management | M |
| Waste area hardening | Facilities / physical security | M |
| Bin audits and training | Security awareness team | S |

## 7. Verification and testing

- **Bin audits:** repeat the authorized sampling quarterly; the count of sensitive items found should trend to zero.
- **Certificates:** reconcile every vendor pickup against a certificate of destruction; reconcile every retired asset ID against a sanitization record.
- **Media spot checks:** on a sample of sanitized drives, use an approved forensic tool to confirm no recoverable data remains (verification step from NIST SP 800-88).
- **Vendor audit:** exercise contract audit rights; observe a destruction run.
- **Facility check:** confirm waste containers are locked and cameras cover the area during a walkthrough.

## 8. Detection and monitoring

**Log sources:** CCTV of waste and loading areas, facility access logs for the waste area, ITAD register, vendor certificates, bin-audit records.

**Key signals:**
- Unknown persons at external containers, especially off hours.
- Retired assets without a matching sanitization record.
- Pickups without a matching certificate of destruction.

```sql
-- Placeholder tables: itad_assets, sanitization_records.
-- Assets marked disposed with no sanitization evidence.
SELECT a.asset_id, a.asset_type, a.disposed_date
FROM itad_assets a
LEFT JOIN sanitization_records s ON s.asset_id = a.asset_id
WHERE a.status = 'DISPOSED' AND s.asset_id IS NULL;
```

**Expected false positives:** records entered late by the vendor, assets destroyed in bulk with a single batch certificate, legitimate waste contractors at unusual times.

## 9. Incident response playbook

1. **Triage:** identify what was found or lost (reported by an employee, the public, or a journalist), its classification, and the originating team.
2. **Contain:** recover the material if possible; lock and secure the disposal point; reset any credentials or Wi-Fi keys exposed.
3. **Scope:** determine the period and volume of exposure and whether personal data is involved.
4. **Eradicate:** fix the disposal gap (missing console, unlocked container, unsanitized asset class).
5. **Recover:** notify affected people and regulators where required; brief staff likely to be targeted by social engineering using the exposed information.
6. **Lessons learned:** update the disposal policy and vendor contract; add the area to bin-audit rotation.

## 10. Implementation checklist

- [ ] Disposal rules mapped to each data classification level
- [ ] Locked shred consoles at every print area; no open confidential boxes
- [ ] Certified destruction vendor with certificates per pickup
- [ ] Cross-cut destruction at DIN 66399 / ISO/IEC 21964 P-4 or higher for sensitive paper
- [ ] NIST SP 800-88 sanitization with verification for all retired media
- [ ] Copier and printer disk wipe clauses in lease contracts
- [ ] External waste area locked, lit and covered by CCTV
- [ ] Secure print release enabled
- [ ] Clear desk policy published and password manager available
- [ ] Quarterly bin audits with tracked results
- [ ] Disposal-incident playbook linked to breach assessment

## 11. References

- NIST SP 800-88 Rev. 1 — Guidelines for Media Sanitization
- NIST SP 800-53 Rev. 5 — MP-6 Media Sanitization, PE-3 Physical Access Control
- ISO/IEC 27001:2022 Annex A 7.10 Storage media, 7.14 Secure disposal or re-use of equipment
- ISO/IEC 21964 (DIN 66399) — Destruction of data carriers
- i-SIGMA NAID AAA Certification program
- MITRE CAPEC-406 Dumpster Diving
- IEEE 2883 — Standard for Sanitizing Storage
