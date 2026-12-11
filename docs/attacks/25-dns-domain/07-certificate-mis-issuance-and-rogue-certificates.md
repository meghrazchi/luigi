# Certificate mis-issuance and rogue certificates

> **Category:** DNS, domains & certificates · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [AD CS certificate template abuse](../18-active-directory-identity/08-ad-cs-certificate-template-abuse.md), [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [Domain and registrar account hijacking](../25-dns-domain/02-domain-and-registrar-account-hijacking.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md)
> **Standards:** CWE-295 / MITRE ATT&CK T1588.004, T1587.003, T1553.004 / CAPEC-459

## 1. Summary

A rogue certificate is a certificate for your domain that you did not request, either issued by a publicly trusted CA because someone passed domain validation (through DNS hijack, subdomain takeover, BGP hijack or a CA error), or issued by an untrusted or private CA that has been installed into clients' trust stores. Either way, the holder can impersonate your services over TLS and intercept traffic without browser warnings. The controls that matter most are CAA records that restrict which CA and which ACME account may issue (RFC 8657 `accounturi` and `validationmethods`), protected by DNSSEC, and continuous Certificate Transparency monitoring so any unexpected certificate is caught and revoked within hours.

## 2. How the attack works

TLS trust rests on two things: the client's root store and the CA's check that the requester controls the domain. Weakening either produces a certificate that clients accept.

In depth:
- **Domain validation abuse.** Public CAs validate control via ACME HTTP-01, DNS-01 or TLS-ALPN-01, or via email to constructed addresses (admin@, webmaster@) or WHOIS contacts. Anyone who temporarily controls DNS (registrar compromise, dangling record, subdomain takeover), the web root, or a validation mailbox can obtain a valid certificate. BGP or DNS cache poisoning attacks against the CA's view of the network have been demonstrated; the CA/Browser Forum's multi-perspective issuance corroboration (MPIC) requirement responds to this.
- **CA compromise or error.** DigiNotar (2011) was breached and issued certificates for major domains, leading to its removal from all root stores. Other CAs have mis-issued through validation bugs or poor controls, and some (for example Symantec's PKI) were distrusted by browsers after repeated failures.
- **Rogue roots on endpoints.** Malware, adware (Superfish, 2015), unmanaged TLS-inspection tools or an attacker with admin rights install a private root into the OS or browser trust store, then mint certificates for any site.
- **Internal PKI abuse.** Misconfigured enterprise CAs (for example AD CS templates) let low-privileged users obtain certificates usable for server impersonation or authentication.
- **Stolen keys.** A legitimately issued certificate whose private key leaks (from a repo, image or backup) is functionally a rogue certificate until revoked.

Why it matters: a valid certificate removes the main visible signal users and clients rely on. Certificate Transparency changed the economics: browsers such as Chrome and Safari require publicly trusted certificates to be logged in CT, so domain owners can see every certificate issued for their names. Older mechanisms, HTTP Public Key Pinning (HPKP) and the `Expect-CT` header, are deprecated and should not be deployed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains temporary control of DNS, web root or mailbox"] --> B["Requests certificate from public CA"]
    B --> C["CA validates domain control"]
    C --> D["Certificate issued and logged in CT"]
    D --> E["Attacker impersonates service with valid TLS"]
    R["Rogue root installed on endpoint"] --> E
    E --> F["Traffic interception and credential theft"]
    CAA["CAA with accounturi and validationmethods"] -.blocks.-> C
    DS["DNSSEC on zone"] -.blocks.-> A
    DH["Dangling DNS and registrar lock controls"] -.blocks.-> A
    TS["Managed trust store baseline"] -.blocks.-> R
    D --> D1["CT monitoring alert on unexpected issuer"]
    R --> D2["EDR alert on root store change"]
    D1 --> RV["Revoke via CA problem report"]
```

## 4. Threat model

- **Preconditions:** for public mis-issuance, the attacker can satisfy a CA's domain validation (or the CA errs) and no CAA record forbids that CA or method; for rogue roots, the attacker can write to a client trust store; for impersonation, the attacker can get on the network path or redirect DNS.
- **Assets at risk / impact:** confidentiality and integrity of TLS sessions (credentials, session tokens, API keys, personal data), code-signing and update channels, mTLS-authenticated APIs, brand trust.
- **Affected environments:** all public web and API domains; mail servers using TLS; mobile apps; enterprise endpoints (Windows, macOS, Linux, mobile) with modifiable trust stores; internal PKIs including AD CS.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| DNS | CAA `issue`/`issuewild` restricted to approved CAs; `issuewild ";"` if no wildcards | Prevent | P1 |
| DNS | CAA `accounturi` and `validationmethods` parameters (RFC 8657) | Prevent | P1 |
| DNS | DNSSEC signing so CAA and validation records cannot be spoofed | Prevent | P2 |
| DNS / Registrar | Registrar lock, MFA, no dangling records (blocks validation abuse) | Prevent | P1 |
| PKI ops | Protect ACME account keys and DNS API credentials; short-lived automated certs | Prevent | P2 |
| Monitoring | Certificate Transparency monitoring for all owned domains | Detect | P1 |
| Endpoint | Managed root store baseline; alert on root additions | Prevent/Detect | P1 |
| Internal PKI | Harden enterprise CA templates and issuance policies | Prevent | P2 |
| Response | Revocation and CA problem-report runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every domain and subdomain that serves TLS, which CAs currently issue for them, and how (ACME client, manual, cloud-managed).
- Pull historical CT data for all domains (for example crt.sh or another CT search service) to see every issuer and find unknown certificates.
- Check existing CAA records (`dig CAA example.com`) and DNSSEC status for each zone.
- Baseline endpoint trust stores: compare against the OS vendor root program list and the enterprise-approved additions (TLS inspection root, internal CA).
- Review enterprise CA templates and who can enroll.

### Phase 2 — Implement

1. **Publish CAA.** Allow only the CAs you use, bind issuance to your ACME account and validation method, and get incident reports:

```dns
example.com. 3600 IN CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=dns-01"
example.com. 3600 IN CAA 0 issue "digicert.com"
example.com. 3600 IN CAA 0 issuewild ";"
example.com. 3600 IN CAA 0 iodef "mailto:pki-security@example.com"
```

CAA is inherited by subdomains unless a subdomain publishes its own. Confirm each CA supports the RFC 8657 parameters before relying on them for protection; a CA that does not implement them gives you only the coarser CA-name restriction.

2. **Sign zones with DNSSEC** (see [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md)) so CAA and DNS-01 answers seen by CAs cannot be forged.
3. **Close validation paths.** Remove dangling CNAMEs, lock registrar accounts with MFA and registry lock, and restrict who can create validation mailboxes (admin@, hostmaster@, webmaster@, postmaster@, administrator@).
4. **Protect issuance credentials.** Store ACME account keys and DNS provider API tokens in a secrets manager, scope DNS API tokens to `_acme-challenge` records where the provider supports it, and automate short-lived certificates so leaked keys expire quickly.
5. **CT monitoring.** Subscribe to a CT monitoring service, or run your own job that compares issuers against an allowlist:

```python
import requests

ALLOWED_ISSUER_ORGS = {"Let's Encrypt", "DigiCert Inc"}

def unexpected_certs(domain: str):
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json", "exclude": "expired"}
    certs = requests.get(url, params=params, timeout=60).json()
    for c in certs:
        issuer = c.get("issuer_name", "")
        if not any(f"O={org}" in issuer for org in ALLOWED_ISSUER_ORGS):
            yield c["id"], c["name_value"], issuer

for cid, names, issuer in unexpected_certs("example.com"):
    print(f"ALERT crt.sh id={cid} names={names!r} issuer={issuer}")
```

Also alert on certificates from allowed CAs that no automation requested (match against your issuance logs).

6. **Endpoint trust store control.** Manage roots by policy (Intune / GPO "Trusted Root Certification Authorities", macOS configuration profiles), remove user ability to add roots where possible, and monitor changes. Inventory current roots:

```powershell
Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root |
  Select-Object PSParentPath, Subject, Thumbprint, NotAfter |
  Export-Csv roots.csv -NoTypeInformation
```

7. **Do not deploy HPKP or `Expect-CT`.** Both are deprecated; rely on CAA, CT enforcement in browsers and monitoring. For mobile apps, pin to a CA or intermediate set with backup pins only when you control app updates, never to a single leaf.
8. **Harden internal PKI** per [AD CS certificate template abuse](../18-active-directory-identity/08-ad-cs-certificate-template-abuse.md): restrict enrollment, require manager approval for templates that allow subject supply, and do not let internal roots chain for public names.

### Phase 3 — Roll out

- **Pilot:** start CT monitoring in report-only mode for 2–4 weeks to learn your legitimate issuers, including CDNs and SaaS providers that issue on your behalf.
- **Broad:** publish CAA on all zones listing every legitimate issuer (include CDN and SaaS CAs); add `accounturi` once ACME accounts are consolidated.
- **Enforce:** CT alerts page the on-call; trust store policy blocks user root additions; certificate requests outside automation require approval.
- **Compatibility risks:** a CAA record that omits a CA used by a CDN, email provider or SaaS custom-domain feature will silently block their renewals and cause outages. **Rollback:** CAA changes take effect at the next issuance, so add the missing issuer and re-trigger renewal; keep a documented list of third parties that issue for your names.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| CAA and DNSSEC on all zones | DNS / platform team | M |
| ACME consolidation and secret storage | Platform / SRE | M |
| CT monitoring and alert routing | Security operations | S |
| Endpoint trust store policy | Endpoint engineering | M |
| Internal PKI hardening | Identity / PKI team | M |

## 7. Verification and testing

- **CAA:** `dig +short CAA example.com` returns the expected records; use an online CAA test or a staging ACME endpoint (for example Let's Encrypt staging) from a non-approved account to confirm issuance is refused.
- **DNSSEC:** `dig +dnssec CAA example.com` returns RRSIGs and the validating resolver sets the `ad` flag.
- **CT monitoring:** issue a test certificate for a dedicated test subdomain and confirm the alert fires within the agreed time.
- **Trust store:** compare the root inventory against the approved baseline; any extra thumbprint fails the compliance check.

```bash
dig +short CAA example.com
dig +dnssec +multi CAA example.com | grep -E "RRSIG|flags"
```

## 8. Detection and monitoring

**Log sources:** CT monitors, ACME client logs, CA account portals, DNS provider audit logs, EDR/Sysmon registry events, macOS unified logs for trust settings, internal CA issuance logs.

**Key signals:**
- Certificate for an owned name from an issuer not on the allowlist, or from an allowed CA without a matching internal request.
- CAA `iodef` reports from CAs that refused issuance.
- New root certificate written to a Windows root store outside change windows.

```yaml
title: Root certificate added to Windows trusted root store
status: experimental
logsource:
  product: windows
  category: registry_set     # Sysmon Event ID 13
detection:
  selection:
    TargetObject|contains:
      - '\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\'
      - '\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates\'
      - '\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates\'
  filter_admin_tools:
    Image|endswith: '\ccmexec.exe'   # placeholder: your management agent
  condition: selection and not filter_admin_tools
level: high
falsepositives:
  - Windows root certificate auto-update and approved software installers
```

**Expected false positives:** CDN or SaaS providers issuing for custom domains, precertificates paired with final certificates (count once), Windows automatic root updates.

## 9. Incident response playbook

1. **Triage:** retrieve the certificate from CT, identify the issuer, names covered and validity; check whether any internal team or vendor requested it.
2. **Contain:** report to the CA's problem-reporting address and request revocation (CAs must act within Baseline Requirements timelines); tighten CAA immediately; for rogue roots, remove the root from affected endpoints and isolate them.
3. **Eradicate:** find how validation was passed (DNS change, dangling record, mailbox, web root, ACME key leak) and close it; rotate DNS API credentials and ACME account keys; rotate the private keys of legitimate certificates if key theft is suspected.
4. **Recover:** monitor for traffic interception (unexpected certificate fingerprints seen by clients or TLS inspection); invalidate sessions and credentials that may have been intercepted.
5. **Lessons learned:** add missing CAA parameters, extend CT monitoring to newly found names, and report to browser root programs if the CA failed its obligations.

## 10. Implementation checklist

- [ ] CAA `issue` and `issuewild` records on every zone listing only approved CAs
- [ ] `accounturi` and `validationmethods` used where CAs support RFC 8657
- [ ] `iodef` contact configured
- [ ] DNSSEC enabled on zones carrying CAA
- [ ] Registrar lock, MFA and no dangling records on certificate-bearing names
- [ ] ACME account keys and DNS API tokens in a secrets manager, scoped
- [ ] CT monitoring with issuer allowlist and paging
- [ ] Endpoint root store baseline enforced and changes alerted
- [ ] HPKP and `Expect-CT` not deployed
- [ ] Internal CA templates hardened
- [ ] Revocation and CA problem-report runbook tested

## 11. References

- RFC 8659 DNS Certification Authority Authorization (CAA) Resource Record
- RFC 8657 CAA Record Extensions for Account URI and ACME Method Binding
- RFC 8555 Automatic Certificate Management Environment (ACME)
- RFC 9162 Certificate Transparency Version 2.0 and RFC 6962
- CA/Browser Forum Baseline Requirements for TLS Server Certificates
- Chrome Certificate Transparency Policy and Apple Certificate Transparency policy
- NIST SP 1800-16 Securing Web Transport Layer Security (TLS) Servers
- MITRE ATT&CK T1588.004, T1587.003, T1553.004; CAPEC-459
