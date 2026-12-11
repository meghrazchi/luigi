# AD CS certificate template abuse

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [NTLM relay](../10-network/15-ntlm-relay.md), [Shadow credentials](../18-active-directory-identity/10-shadow-credentials.md), [ACL / DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Golden ticket forgery](../18-active-directory-identity/04-golden-ticket-forgery.md)
> **Standards:** MITRE ATT&CK T1649 (Steal or Forge Authentication Certificates) / CWE-732 (Incorrect Permission Assignment for Critical Resource)

## 1. Summary

Active Directory Certificate Services (AD CS) issues certificates that domain controllers accept for Kerberos logon (PKINIT) and Schannel authentication. Misconfigured certificate templates, CA settings or PKI object permissions let a low-privileged user obtain a certificate that authenticates as someone else, including a domain admin, and that certificate keeps working after password resets until it expires or is revoked. The SpecterOps "Certified Pre-Owned" research catalogued these paths as ESC1 to ESC8. The control that matters most is a template and CA configuration audit that removes requester-supplied subjects from authentication templates, restricts enrollment rights, and enforces strong certificate mapping on domain controllers.

## 2. How the attack works

A certificate template defines who may enroll, what the certificate can be used for (Extended Key Usages, EKUs) and how the subject is built. If a certificate carries an authentication EKU such as Client Authentication (`1.3.6.1.5.5.7.3.2`), Smart Card Logon (`1.3.6.1.4.1.311.20.2.2`) or PKINIT Client Authentication (`1.3.6.1.5.2.3.4`), a DC will map it to an account and issue a TGT.

The main misconfiguration classes from "Certified Pre-Owned":
- **ESC1 — requester supplies the subject.** The template has `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` set in `msPKI-Certificate-Name-Flag`, an authentication EKU, broad enrollment rights, and no manager approval or authorized signatures. The requester can name any user in the Subject Alternative Name.
- **ESC2 — Any Purpose or no EKU.** Certificates usable for any purpose, including authentication or as subordinate signing material.
- **ESC3 — enrollment agent templates.** The Certificate Request Agent EKU (`1.3.6.1.4.1.311.20.2.1`) lets a holder request certificates on behalf of other users without restrictions.
- **ESC4 — weak template ACLs.** Low-privileged principals can modify a template and make it vulnerable.
- **ESC5 — weak PKI object ACLs.** Write access to the CA computer object, the NTAuthCertificates object or other PKI containers.
- **ESC6 — `EDITF_ATTRIBUTESUBJECTALTNAME2` on the CA.** Any template can accept a requester-specified SAN.
- **ESC7 — weak CA permissions.** Non-admins hold ManageCA or ManageCertificates (Issue and Manage Certificates) rights.
- **ESC8 — NTLM relay to HTTP enrollment.** Web enrollment endpoints accept NTLM without Extended Protection, so relayed DC or user authentication yields a certificate.

Later research extended the series (ESC9 onward), notably around weak certificate-to-account mapping, which Microsoft addressed with strong certificate binding (KB5014754). Certificates are attractive to attackers because they survive password changes, are rarely monitored, and are often valid for one year or more.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Low-privileged domain user"] --> B["Finds vulnerable template, CA or PKI ACL"]
    B --> C["Requests certificate naming a privileged identity"]
    C --> D["CA issues authentication certificate"]
    D --> E["PKINIT TGT as privileged user"]
    E --> F["Domain compromise and long-lived persistence"]
    T1["Template audit: no enrollee-supplied subject on auth templates"] -.blocks.-> C
    T2["Restricted enrollment rights and manager approval"] -.blocks.-> C
    T3["Remove EDITF_ATTRIBUTESUBJECTALTNAME2 and tighten CA ACLs"] -.blocks.-> D
    T4["EPA and HTTPS on web enrollment or disable it"] -.blocks.-> B
    T5["Strong certificate binding full enforcement"] -.blocks.-> E
    D --> M1["CA events 4886 and 4887 with SAN mismatch"]
    E --> M2["4768 PKINIT for privileged account"]
```

## 4. Threat model

- **Preconditions:** an Enterprise CA trusted in NTAuth; at least one vulnerable template, CA flag, ACL or NTLM-enabled HTTP enrollment endpoint; the attacker holds any domain account (or can relay NTLM for ESC8).
- **Assets at risk / impact:** full domain compromise; persistence that survives password resets; possible compromise of the CA itself, whose private key would let an attacker forge certificates for any account.
- **Affected environments:** any AD forest with AD CS Enterprise CAs, including CA Web Enrollment, Certificate Enrollment Web Service and NDES role services; hybrid environments where certificates are also used for Wi-Fi, VPN or cloud authentication.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Templates | Remove `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` from templates with auth EKUs, or require manager approval | Prevent | P1 |
| Templates | Restrict Enroll/Autoenroll to specific groups; remove Domain Users / Authenticated Users | Prevent | P1 |
| Templates | Remove Any Purpose / empty EKU templates; restrict enrollment agent templates | Prevent | P1 |
| ACLs | Only Tier 0 admins can write templates, CA objects, NTAuth and PKI containers | Prevent | P1 |
| CA | Remove `EDITF_ATTRIBUTESUBJECTALTNAME2`; limit ManageCA / ManageCertificates | Prevent | P1 |
| Web enrollment | Disable if unused; otherwise HTTPS only, EPA required, NTLM disabled | Prevent | P1 |
| DC | `StrongCertificateBindingEnforcement` = 2 (Full Enforcement) | Prevent | P1 |
| CA | Treat CA servers as Tier 0; protect CA keys with an HSM | Prevent | P1 |
| Monitoring | CA auditing (4886, 4887, 4898-4900) and PKINIT 4768 monitoring | Detect | P1 |
| Response | Revoke rogue certificates, publish CRL, rotate CA if its key is exposed | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate Enterprise CAs and templates published on each CA. Defender-oriented tools such as PSPKIAudit and Locksmith automate ESC checks; the PowerShell below covers the core ESC1/ESC2 indicators.
- For each published template, record: name flags, EKUs, enrollment flags, required authorized signatures, and who holds Enroll/Autoenroll/Write rights.
- On each CA, record EditFlags, CA ACL holders (ManageCA, ManageCertificates), installed role services (Web Enrollment, CES, NDES) and their IIS authentication settings.
- On DCs, read `StrongCertificateBindingEnforcement` and check System log KDC events 39, 40 and 41 for certificates that would fail strong mapping.

```powershell
$cfg = (Get-ADRootDSE).configurationNamingContext
$auth = '1.3.6.1.5.5.7.3.2','1.3.6.1.4.1.311.20.2.2','1.3.6.1.5.2.3.4','2.5.29.37.0'
Get-ADObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfg" `
  -Filter 'objectClass -eq "pKICertificateTemplate"' `
  -Properties msPKI-Certificate-Name-Flag, pKIExtendedKeyUsage, msPKI-Enrollment-Flag, msPKI-RA-Signature |
ForEach-Object {
  [pscustomobject]@{
    Template       = $_.Name
    EnrolleeSubj   = [bool]($_.'msPKI-Certificate-Name-Flag' -band 0x1)
    ManagerApprove = [bool]($_.'msPKI-Enrollment-Flag' -band 0x2)
    AuthEku        = [bool]($_.pKIExtendedKeyUsage | Where-Object { $_ -in $auth }) -or
                     -not $_.pKIExtendedKeyUsage   # no EKU = any purpose
    RaSignatures   = $_.'msPKI-RA-Signature'
  }
} | Where-Object { $_.EnrolleeSubj -and $_.AuthEku -and -not $_.ManagerApprove }
```

### Phase 2 — Implement

1. **Fix ESC1/ESC2 templates.** In the Certificate Templates console, set Subject Name to "Build from this Active Directory information", or keep "Supply in the request" only with CA certificate manager approval and authorized signatures. Remove Any Purpose and no-EKU templates, or unpublish them.
2. **Restrict enrollment rights** to named groups that need each template. Remove Enroll from Domain Users, Domain Computers and Authenticated Users on any template that allows authentication.
3. **Restrict enrollment agent templates (ESC3)** with enrollment agent restrictions on the CA (which agents may enroll for which users and templates).
4. **Lock down ACLs (ESC4/ESC5/ESC7).** Only Tier 0 admin groups get Write/FullControl on templates, the CA object, `CN=Public Key Services` and NTAuthCertificates; only designated PKI admins hold ManageCA and ManageCertificates.
5. **Remove the SAN flag from the CA (ESC6).**

```powershell
# Run on each CA, then restart the service
certutil -getreg policy\EditFlags
certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
Restart-Service certsvc
```

6. **Harden HTTP enrollment (ESC8).** Remove CA Web Enrollment if unused. Otherwise require HTTPS, enable Extended Protection for Authentication (Required) in IIS, and disable NTLM (Negotiate:Kerberos only) per Microsoft KB5005413 guidance.
7. **Enforce strong certificate binding** on all DCs after reviewing compatibility events.

```powershell
# On each DC: 1 = Compatibility, 2 = Full Enforcement (KB5014754)
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' `
  -Name 'StrongCertificateBindingEnforcement' -PropertyType DWord -Value 2 -Force
```

8. **Enable CA auditing** so request and issuance events are logged (also enable the "Audit Certification Services" subcategory via advanced audit policy).

```powershell
certutil -setreg CA\AuditFilter 127
Restart-Service certsvc
auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable
```

9. **Treat CAs as Tier 0:** admin only from privileged access workstations, store CA private keys in an HSM, back up the CA key offline, and monitor CA server logons.

### Phase 3 — Roll out

- **Pilot:** change one vulnerable template at a time, starting with unused ones (unpublish first, observe for two weeks). Run DCs in Compatibility mode and collect KDC events 39/40/41.
- **Broad:** fix enrollment rights and subject settings for active templates; reissue certificates for consumers through autoenrollment with the corrected template (a duplicated template with a new name eases rollback).
- **Enforce:** move DCs to Full Enforcement; block template changes outside change control; schedule a quarterly ESC audit.
- **Compatibility risks:** devices or apps that relied on requester-supplied SANs (some MDM, network gear, web servers); certificates without the SID security extension fail under Full Enforcement. **Rollback:** republish the previous template version from a documented backup or set binding enforcement to 1 temporarily.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Template and CA ESC audit | PKI team / identity security | M |
| Template, ACL and CA flag remediation | PKI team | M |
| Web enrollment hardening or removal | PKI / IIS administrators | S |
| Strong certificate binding enforcement | AD / DC administrators | M |
| CA audit logging and detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Re-run the audit** script and a defensive tool (Locksmith or PSPKIAudit) and confirm zero ESC1-ESC8 findings.
- **CA flags:** `certutil -getreg policy\EditFlags` does not list `EDITF_ATTRIBUTESUBJECTALTNAME2`.
- **Enrollment test:** as a standard test user, confirm enrollment is denied for restricted templates, and that a request with a custom SAN to a fixed-subject template issues a certificate with the requester's own identity only.
- **Binding:** on each DC, the `StrongCertificateBindingEnforcement` value is 2 and no new KDC event 39/40/41 appears for production certificates.
- **ESC8:** an authorized, in-scope test confirms the web enrollment endpoint rejects NTLM over HTTP and requires EPA.

## 8. Detection and monitoring

**Log sources:** CA Security log (4886 certificate request received, 4887 request approved and certificate issued, 4888 request denied, 4898 template loaded, 4899 template updated, 4900 template security updated), DC Security log 4768 (certificate fields populated for PKINIT), 5136 on template objects, KDC System events 39/40/41.

**Key signals:**
- 4887 where the requester differs from the subject or SAN identity (compare with the CA database when the event lacks SAN details).
- Certificate requests by a user for templates that allow supplied subjects, especially naming admin accounts.
- 4768 with certificate information for a privileged account that does not normally use smart cards.
- 5136/4899/4900 changes to templates or CA permissions outside change windows.

```kql
// SecurityEvent (Sentinel); EventData parsing varies by collector - placeholder fields
SecurityEvent
| where EventID == 4887
| extend Requester = extract(@"Requester:\s*([^\r\n]+)", 1, tostring(EventData)),
         Subject   = extract(@"Subject:\s*([^\r\n]+)", 1, tostring(EventData)),
         Template  = extract(@"Template:\s*([^\r\n]+)", 1, tostring(EventData))
| where isnotempty(Requester) and isnotempty(Subject)
| where Subject !contains tostring(split(Requester, @"\")[1])
| project TimeGenerated, Computer, Requester, Subject, Template
```

**Expected false positives:** enrollment agents and MDM/NDES services legitimately requesting on behalf of users; web server templates where subject is supplied by design (non-auth EKUs).

## 9. Incident response playbook

1. **Triage:** identify the issued certificate (serial number, template, requester, subject/SAN) and whether it was used for PKINIT (4768 for the named account).
2. **Contain:** revoke the certificate on the CA and publish a new CRL immediately; disable the template or remove enrollment rights; block the requester account.
3. **Scope:** search the CA database for all certificates issued from vulnerable templates since they became vulnerable; review TGTs and logons by impersonated accounts.
4. **Eradicate:** fix the template/CA misconfiguration; if the CA server or its private key may be compromised, plan a CA rebuild with a new key and remove the old CA certificate from NTAuth.
5. **Recover:** reset passwords for impersonated accounts (revocation is the main control, since certificates survive password resets); consider krbtgt rotation if Tier 0 was used to create persistence.
6. **Lessons learned:** add template-change alerts and periodic ESC audits to the PKI operating model.

## 10. Implementation checklist

- [ ] All published templates inventoried with EKUs, name flags and enrollment rights
- [ ] No auth-capable template allows enrollee-supplied subject without manager approval
- [ ] Any Purpose / no-EKU templates removed or unpublished
- [ ] Enrollment agent restrictions configured
- [ ] Template, CA and PKI container ACLs limited to Tier 0
- [ ] `EDITF_ATTRIBUTESUBJECTALTNAME2` removed on every CA
- [ ] Web enrollment removed or HTTPS + EPA + no NTLM
- [ ] `StrongCertificateBindingEnforcement` = 2 on all DCs
- [ ] CA auditing (`AuditFilter` 127) and 4886/4887/4898-4900 collected
- [ ] Alert on requester/subject mismatch and template changes
- [ ] CA keys in HSM and CA servers managed as Tier 0
- [ ] IR runbook covers revocation, CRL publication and CA compromise

## 11. References

- SpecterOps: "Certified Pre-Owned: Abusing Active Directory Certificate Services" (Schroeder and Christensen)
- MITRE ATT&CK T1649 — Steal or Forge Authentication Certificates
- Microsoft KB5014754 — Certificate-based authentication changes on Windows domain controllers
- Microsoft KB5005413 — Mitigating NTLM relay attacks on Active Directory Certificate Services
- Microsoft: Securing PKI — AD CS hardening guidance
- Microsoft: MS-CRTD Certificate Templates Structure (flag definitions)
- CIS Microsoft Windows Server Benchmark — audit policy sections
