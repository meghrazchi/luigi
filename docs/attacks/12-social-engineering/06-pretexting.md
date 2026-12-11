# Pretexting

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Vishing](../12-social-engineering/04-vishing.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Tailgating / impersonation](../12-social-engineering/10-tailgating-impersonation.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** CAPEC-407 (Pretexting) · MITRE ATT&CK T1598 (Phishing for Information), T1656 (Impersonation)

## 1. Summary
Pretexting uses a fabricated scenario and false identity — auditor, new vendor, IT technician — to build enough trust to obtain information or access. Each disclosure seems harmless, but together they map the organization and enable the next attack. The control that matters most is **documented verification procedures for identity and need-to-know that staff follow every time**, supported by least disclosure and a fast, blame-free reporting channel.

## 2. How the attack works
A fabricated scenario and false identity build enough trust to obtain information or access.

The attacker invents a plausible role and story (auditor, new vendor, IT, new colleague) and gradually elicits details — org structure, system names, processes, credentials — that enable the next step. Pretexts often chain: information from one call (a manager's name, a ticket format) makes the next call more convincing. Requests are usually small and reasonable-sounding, which is why they work.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Research and invent role and story"] --> A2["Contact reception, help desk, or staff"]
    A2 --> A3["Elicit small details: names, systems, processes"]
    A3 --> A4["Chain details into more convincing pretext"]
    A4 --> A5["Obtain credentials or access"]
    C1["Least disclosure: classify org charts, limit guest directory"] -.limits.-> A1
    C2["Verification: ticket number, directory callback, engagement letter"] -.blocks.-> A2
    C3["Decline script for front-line staff"] -.blocks.-> A3
    C4["Fast reporting channel pools similar inquiries"] -.detects.-> A4
    D1["Detect: tickets without valid reference"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** no defined verification steps; staff rewarded for helpfulness only; internal details publicly or guest-visible.
- **Assets at risk / impact:** internal information, credentials, physical and logical access, enabling of BEC and intrusion.
- **Affected environments:** reception, help desk, HR, finance, procurement, guest/B2B directory access.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | Verification: ticket number or directory callback; vendors vs onboarding contacts; auditors vs Legal engagement letter | Prevent | P1 |
| Data | Classify org charts, system names, vendor lists as internal; restrict guest directory fields | Prevent | P2 |
| People | Front-line decline script; praise challengers | Prevent | P2 |
| Detection | Fast reporting channel (security mailbox/chat) | Detect | P1 |
| Assurance | Periodic authorized social-engineering assessments | Detect | P3 |

## 6. Implementation plan
### Phase 1 — Assess
- Map which teams receive unsolicited external contact (reception, help desk, AP, HR, procurement).
- Review what guest/B2B users can see in the directory and GAL.
- Check whether written verification steps exist for each request type.

### Phase 2 — Implement
1. **Define verification procedures:** confirm callers through a ticket number or a callback to the directory number, confirm vendors against contacts recorded at onboarding, and confirm auditors against an engagement letter from Legal. Put them in a one-page matrix per team.
```text
Request type                 | Verify by                                  | If cannot verify
-----------------------------|--------------------------------------------|-------------------------
Caller claims to be IT       | Ticket number in ITSM + callback directory | Decline, report
Caller claims to be employee | Callback to directory number               | Decline, report
Vendor asks for info/change  | Contact recorded at onboarding             | Decline, route to procurement
Auditor/regulator            | Engagement letter held by Legal            | Route to Legal
```
2. **Least disclosure:** classify org charts, system names, and vendor lists as internal; limit GAL/directory fields visible to guests; give front-line staff a script for declining information requests.
```powershell
# Entra ID: restrict guest users to their own directory object
Update-MgPolicyAuthorizationPolicy -GuestUserRoleId "2af84b1e-32c8-42b7-82bc-daa82404023b"
```
   (`2af84b1e-...` is the "Restricted Guest User" role template; verify in your tenant documentation before applying.)
3. **Reporting:** give staff a fast reporting channel (a security mailbox or chat channel) and praise those who challenge.
4. **Assessment:** run authorized social-engineering assessments periodically to measure adherence.

### Phase 3 — Roll out
- **Pilot:** verification matrix for help desk and reception.
- **Broad:** extend to finance, HR, procurement; guest restriction after checking B2B collaboration needs.
- **Enforce:** include adherence in team KPIs (reported/declined requests, not just speed). Rollback: guest restriction can be reverted via the same policy. Risk: friction with genuine callers — keep the decline script polite and offer a callback.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Verification matrix per team | Security GRC + team leads | M |
| Information classification and guest restrictions | Data governance / identity team | M |
| Decline scripts and training | Security awareness | S |
| Reporting channel | SOC | S |
| Authorized assessments | Red team / external provider | M |

## 7. Verification and testing
- Run tabletop exercises and authorized pretext calls against reception and the help desk (scoped and approved by management), and confirm the verification script is followed and logged.
- Sign in as a test guest account and confirm directory browsing is restricted.
- Sample help-desk tickets for recorded verification evidence.

## 8. Detection and monitoring
**Log sources:** security reporting mailbox/channel, ITSM tickets, guest-access audit and sign-in logs.
```spl
index=itsm sourcetype=servicenow:incident category IN ("access request","information request")
| where isnull(caller_verification_method) OR caller_verification_method="none"
| stats count BY assignment_group, opened_by
| where count > 3
```
**Key signals:** similar unusual inquiries across several departments (pooled through the reporting channel), help-desk tickets requesting information or access without a valid reference, external directory-enumeration attempts in guest-access logs (many directory reads by one guest).
**False positives:** new partners onboarding, genuine audit periods.

## 9. Incident response playbook
1. **Triage:** gather reports, identify what the pretexter asked for and what was disclosed.
2. **Contain:** alert targeted teams with the pretext details; block the phone numbers, email addresses, or guest accounts used.
3. **Eradicate:** rotate any disclosed credentials; revoke any access granted.
4. **Recover:** assess whether disclosed info enables further attack (e.g., BEC) and pre-warn finance.
5. **Lessons learned:** update the verification matrix and training with the scenario; recognise staff who reported.

## 10. Implementation checklist
- [ ] Verification matrix published for each front-line team
- [ ] Directory callback rule in place
- [ ] Vendor contacts recorded at onboarding and used for verification
- [ ] Auditor verification via Legal engagement letter
- [ ] Org charts, system names, vendor lists classified internal
- [ ] Guest directory access restricted
- [ ] Decline script issued to front-line staff
- [ ] Security reporting channel promoted
- [ ] Periodic authorized social-engineering assessment scheduled

## 11. References
- NIST SP 800-50 Rev. 1, Building a Cybersecurity and Privacy Learning Program
- NIST SP 800-63A, Enrollment and Identity Proofing
- CAPEC-407 Pretexting
- Microsoft Entra: Restrict guest access permissions
- SANS Security Awareness: social engineering resources
