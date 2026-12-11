# Golden SAML

> **Category:** Active Directory & identity infrastructure · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [SAML signature wrapping](../09-authentication-session/14-saml-signature-wrapping.md), [Single sign-on misconfiguration](../09-authentication-session/20-single-sign-on-misconfiguration.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Golden ticket forgery](../18-active-directory-identity/04-golden-ticket-forgery.md), [Primary refresh token and cloud token theft](../18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md)
> **Standards:** MITRE ATT&CK T1606.002 / T1552.004

## 1. Summary

Golden SAML is the forgery of SAML assertions with a stolen identity provider (IdP) token-signing private key, most often the AD FS token-signing certificate. Any service provider that trusts that IdP, including Microsoft Entra ID for federated domains, AWS, Salesforce and other SaaS, accepts the forged assertion for any user with any claims, bypassing passwords and MFA. The control that matters most is protecting the token-signing key as a Tier 0 secret (HSM or a cloud-managed IdP), and, where possible, retiring on-premises federation in favor of cloud authentication.

## 2. How the attack works

In SAML federation the service provider (SP) trusts any assertion that carries a valid signature from the IdP's token-signing certificate. The SP never talks to the IdP when it validates an assertion; it only checks the signature against the public key it was configured with.

In depth:
- **Key theft.** In AD FS, the token-signing private key is stored encrypted in the AD FS configuration database (WID or SQL). The decryption key material (the Distributed Key Manager, DKM, key) is stored in Active Directory under the AD FS container in the Program Data branch. An attacker with administrative access to an AD FS server, or with Domain Admin plus database access, can recover both and export the signing key.
- **Offline forgery.** With the key, an attacker builds and signs assertions offline for any identity, including users that do not exist on-premises, and with any claims (for example, MFA-performed claims or privileged role claims).
- **No IdP footprint.** Because the forged token is never issued by AD FS, the AD FS server logs nothing for that sign-in. The SP sees a perfectly valid federated sign-in.
- **Variants.** The same pattern applies to any SAML or WS-Federation IdP whose signing key leaks (Shibboleth, PingFederate, Okta-as-IdP misconfigured with exported keys). A related cloud-side technique adds a second, attacker-controlled federation configuration or signing certificate to a federated domain in Entra ID, which has the same effect.
- **Persistence.** The forgery works until the signing certificate is rotated twice (so the old key is fully removed from the SP trust) and any backdoor federation configuration is deleted. Password resets do not help.

Real-world context: the technique was used in the 2020 SolarWinds/Solorigate intrusions against Microsoft 365 tenants, and it is a standard step after Tier 0 compromise in hybrid environments.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains admin on AD FS or Tier 0"] --> B["Reads AD FS config and DKM key"]
    B --> C["Exports token-signing private key"]
    C --> D["Forges SAML assertion offline"]
    D --> E["SP accepts assertion as any user"]
    E --> F["Cloud and SaaS data access and persistence"]
    P1["AD FS treated as Tier 0 with PAW-only admin"] -.blocks.-> A
    P2["Restrict and audit DKM container reads"] -.blocks.-> B
    P3["Token-signing key in HSM"] -.blocks.-> C
    P4["Migrate to cloud authentication"] -.blocks.-> E
    P5["Phishing-resistant MFA enforced at SP side"] -.blocks.-> E
    B --> D1["Event 4662 on DKM object"]
    E --> D2["SP sign-in with no matching AD FS 1200 event"]
    E --> D3["Federation settings change in AuditLogs"]
```

## 4. Threat model

- **Preconditions:** an IdP that signs assertions with a key the attacker can extract (software-stored key, admin access to the IdP server or its database, or rights to change federation trust settings on the SP side).
- **Assets at risk / impact:** every application federated with the IdP; access as any user including global and cloud admins; mailbox and file exfiltration; creation of cloud persistence (app registrations, credentials, new federation trusts); very long dwell time because sign-ins look legitimate.
- **Affected environments:** AD FS (all versions) federated with Entra ID / Microsoft 365, AWS IAM SAML providers, Google Workspace, Salesforce and other SAML SPs; third-party IdPs that allow key export.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Move federated domains to Entra ID managed authentication (PHS or PTA) and decommission AD FS | Prevent | P1 |
| Key protection | Store the token-signing key in an HSM so it cannot be exported | Prevent | P1 |
| Tiering | AD FS and WAP servers managed as Tier 0 from PAWs only | Prevent | P1 |
| Access | Restrict read on the AD FS DKM container to the AD FS service account | Prevent | P1 |
| Rotation | Planned token-signing certificate rotation; double rollover after compromise | Respond | P2 |
| Audit | AD FS auditing (Verbose) and Application Generated success/failure on AD FS servers | Detect | P1 |
| Audit | SACL on the DKM container to log reads (event 4662) | Detect | P1 |
| Correlation | Match SP federated sign-ins to AD FS issuance events | Detect | P1 |
| Cloud | Alert on federation configuration changes on Entra ID domains | Detect | P1 |
| Response | Pre-approved playbook for signing key rotation and trust rebuild | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all IdPs and their signing keys: AD FS farms, third-party IdPs, and every SP that trusts each one (relying party trusts).
- For each Entra ID domain, record its authentication type (Managed or Federated) and federation settings, including signing certificates and issuer URIs.
- Check where the AD FS token-signing key lives (software in the config DB, or HSM) and whether `AutoCertificateRollover` is enabled.
- List principals with local admin on AD FS servers and read access to the AD FS DKM container in AD.

```powershell
# On an AD FS server
Get-AdfsCertificate -CertificateType Token-Signing |
  Select-Object Thumbprint, IsPrimary, StoreLocation, Certificate
Get-AdfsProperties | Select-Object AutoCertificateRollover, AuditLevel
# Entra ID side (Microsoft Graph PowerShell)
Get-MgDomain | Select-Object Id, AuthenticationType
Get-MgDomainFederationConfiguration -DomainId contoso.com |
  Select-Object IssuerUri, SigningCertificate, NextSigningCertificate
```

### Phase 2 — Implement

1. **Prefer cloud authentication.** Plan migration of federated domains to password hash sync or pass-through authentication with staged rollout, then remove the federation trust and decommission AD FS. This removes the forgeable key entirely for Entra ID.
2. **If AD FS must stay, protect the key.** Use an HSM-backed token-signing certificate so the private key is non-exportable. Disable or tightly control AutoCertificateRollover only if an HSM process replaces it.
3. **Tier 0 the farm.** Manage AD FS and its SQL backend only from PAWs; remove non-Tier 0 admins; block internet browsing and email on these servers; keep WAP in a DMZ with no domain admin logons.
4. **Restrict DKM access.** Confirm that only the AD FS service account (gMSA) and Tier 0 admins can read the DKM container, and add an auditing SACL for reads.
5. **Enable AD FS auditing.**

```powershell
# AD FS servers: enable verbose AD FS auditing and the OS audit subcategory
Set-AdfsProperties -AuditLevel Verbose
auditpol.exe /set /subcategory:"Application Generated" /failure:enable /success:enable
# AD FS service account also needs "Generate security audits" user right
```

6. **Harden the SP side.** In Entra ID, require compliant devices or phishing-resistant authentication strengths for admin roles through Conditional Access, and do not rely solely on an MFA claim asserted by the federated IdP for privileged access.
7. **Monitor federation configuration.** Alert on any change to domain authentication or federation settings and on new SAML/WS-Fed providers in AWS IAM and other SPs.
8. **Document key rotation.** Write and rehearse the double rollover of the token-signing certificate and the update of every relying party.

### Phase 3 — Roll out

- **Pilot:** enable auditing and the correlation detection first; run staged rollout of cloud authentication for a pilot group.
- **Broad:** move remaining users to cloud authentication; move AD FS to an HSM if retained; finish Tier 0 isolation.
- **Enforce:** convert domains to managed and decommission AD FS, or keep a documented exception with HSM keys and quarterly access review.
- **Compatibility risks:** some relying parties depend on AD FS claim rules or on-premises MFA adapters; a signing certificate rotation breaks SPs that do not consume federation metadata automatically. **Rollback:** staged rollout lets users return to federated sign-in by removing them from the staged group; keep the previous certificate as secondary until all SPs are updated.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| IdP and relying party inventory | Identity team | S |
| Migration to cloud authentication | Identity team / application owners | L |
| HSM for token-signing key | PKI / identity team | M |
| Tier 0 hardening of AD FS | AD / infrastructure team | M |
| Auditing and correlation detections | SOC / detection engineering | M |
| Rotation runbook | Identity team | S |

## 7. Verification and testing

- `Get-MgDomain` shows Managed for migrated domains; `Get-MgDomainFederationConfiguration` lists only expected signing certificates and issuers for any remaining federated domain.
- `Get-AdfsCertificate` shows the token-signing key on the HSM provider; an attempt to export the private key fails.
- Read the DKM container ACL and confirm only the AD FS service account and Tier 0 groups can read it; trigger a test read in a lab and confirm event 4662.
- Generate a normal federated sign-in and confirm AD FS event 1200 is logged and the correlation rule shows a match (no alert).
- Make an approved test change to a non-production domain's federation settings and confirm the alert fires.

## 8. Detection and monitoring

**Log sources:** AD FS Security log (AD FS auditing), DC Security log (4662 on the DKM container), Entra ID `SigninLogs` and `AuditLogs`, AWS CloudTrail for IAM SAML provider changes, EDR on AD FS servers.

**Key signals:**
- Federated sign-ins at the SP with no corresponding AD FS token issuance (event 1200) for the same user and time window.
- Event 4662 read access on the DKM container by anything other than the AD FS service account.
- Entra ID audit events changing domain authentication or federation settings, or adding a federated domain.
- Sign-ins with claims that AD FS never issues (unusual MFA method claims, unknown users, immutable IDs that do not exist on-premises).
- Microsoft Entra ID Protection detections such as token issuer anomaly.

```kql
AuditLogs
| where OperationName has_any ("Set federation settings on domain",
                                "Set domain authentication",
                                "Add unverified domain", "Verify domain")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         App = tostring(InitiatedBy.app.displayName),
         Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, App, Target, Result
```

Verify the exact operation names in your tenant's AuditLogs before deploying. **Expected false positives:** planned certificate rollovers, AD Connect or Entra Connect federation configuration tasks, and domain onboarding by identity admins.

## 9. Incident response playbook

1. **Triage:** confirm forgery by finding SP sign-ins without matching IdP issuance, unexplained federation configuration, or evidence of key export on AD FS servers.
2. **Contain:** convert affected Entra ID domains to managed authentication if possible, or remove any rogue federation configuration; block sign-in for compromised privileged accounts; isolate AD FS servers.
3. **Rotate:** roll the token-signing certificate twice (so the stolen key is no longer trusted anywhere) and update every relying party; rotate the DKM key material by rebuilding the farm if Tier 0 compromise is confirmed.
4. **Eradicate:** hunt for cloud persistence created during the forged sessions (app registrations and service principal credentials, new admin role assignments, mail forwarding, OAuth consents) and remove it; revoke refresh tokens and sessions for affected users.
5. **Recover:** rebuild AD FS on clean Tier 0 infrastructure or complete migration to cloud authentication; treat the on-premises domain as compromised and follow full AD recovery if Tier 0 was taken.
6. **Lessons learned:** close the access path to AD FS, add HSM protection, and keep the correlation detection as a standing control.

## 10. Implementation checklist

- [ ] Inventory of IdPs, signing keys and relying parties
- [ ] Federated domains migrated to cloud authentication, or exception documented
- [ ] Remaining token-signing keys stored in HSM
- [ ] AD FS and its database managed as Tier 0 from PAWs
- [ ] DKM container read access restricted and audited
- [ ] AD FS auditing at Verbose and Application Generated auditing enabled
- [ ] Correlation of SP federated sign-ins with AD FS 1200 events
- [ ] Alerts on federation and domain authentication changes in AuditLogs
- [ ] Phishing-resistant authentication enforced at the SP for admins
- [ ] Double rollover rotation runbook tested
- [ ] IR playbook covers cloud persistence hunting and token revocation

## 11. References

- Microsoft Learn — AD FS Operations: Best practices for securing AD FS and Web Application Proxy
- Microsoft Learn — AD FS troubleshooting: auditing enhancements and events (event 1200, 1202)
- Microsoft Learn — Migrate from federation to cloud authentication (staged rollout)
- Microsoft Learn — Microsoft Graph domain federation configuration (internalDomainFederation)
- MITRE ATT&CK T1606.002 — Forge Web Credentials: SAML Tokens
- CISA Alert AA20-352A — Advanced Persistent Threat Compromise of Government Agencies, Critical Infrastructure, and Private Sector Organizations
- NIST SP 800-63C — Federation and Assertions
