# Active Directory & identity infrastructure

[← All categories](../README.md) · Part III — Specialized domains · 14 attacks

Active Directory and the identity infrastructure around it (Kerberos, AD CS, Group Policy, AD FS and Entra ID) is the control plane for most enterprises: whoever controls it controls every joined server, workstation and federated cloud app. Attacks in this category rarely exploit code bugs; they abuse legitimate protocol features, over-broad permissions and long-lived secrets such as the krbtgt key, CA templates and token-signing certificates. The common root cause is identity hygiene debt — excessive rights, legacy protocols left enabled and tier-0 assets that are not isolated or monitored — so the fixes centre on tiering, least privilege, protocol hardening and directory-change auditing.

```mermaid
flowchart TD
    R["AD and identity attacks"]
    R --> K["Kerberos abuse"]
    R --> C["Credential capture and replay"]
    R --> D["Directory and object control"]
    R --> F["Federation and cloud identity"]
    K --> K1["AS-REP roasting"]
    K --> K2["Golden ticket forgery"]
    K --> K3["Silver ticket forgery"]
    K --> K4["Kerberos delegation abuse"]
    C --> C1["Pass-the-ticket"]
    C --> C2["LLMNR NBT-NS mDNS poisoning"]
    C --> C3["Shadow credentials"]
    C --> C4["AD CS certificate template abuse"]
    D --> D1["DCSync"]
    D --> D2["DCShadow"]
    D --> D3["GPO abuse"]
    D --> D4["ACL and DACL abuse in AD"]
    F --> F1["Golden SAML"]
    F --> F2["Primary refresh token and cloud token theft"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [AS-REP roasting](01-as-rep-roasting.md) | High | AS-REP roasting targets Active Directory accounts that have Kerberos pre-authentication disabled. |
| [DCSync](02-dcsync.md) | Critical | DCSync abuses the legitimate directory replication protocol (MS-DRSR) to ask a domain controller for password data, as if the requester were another DC. |
| [DCShadow](03-dcshadow.md) | Critical | DCShadow is a persistence and defense-evasion technique in which an attacker with highly privileged rights temporarily registers a machine as a domain controller and pushes arbitrary changes into Active Directory through normal replication. |
| [Golden ticket forgery](04-golden-ticket-forgery.md) | Critical | A golden ticket is a Kerberos ticket-granting ticket (TGT) forged with the key of the domain's `krbtgt` account. |
| [Silver ticket forgery](05-silver-ticket-forgery.md) | High | A silver ticket is a Kerberos service ticket (TGS) forged with the long-term key of a service account or computer account. |
| [Pass-the-ticket](06-pass-the-ticket.md) | High | Pass-the-ticket means stealing a valid Kerberos ticket (a TGT or a service ticket) and its session key from one machine's memory, then reusing it from another logon session or host to act as the victim, with no password and no hash needed. |
| [LLMNR / NBT-NS / mDNS poisoning](07-llmnr-nbt-ns-mdns-poisoning.md) | High | When DNS cannot resolve a name, Windows and other systems fall back to broadcast or multicast name resolution (LLMNR, NetBIOS Name Service and mDNS) and accept an answer from any host on the local segment. |
| [AD CS certificate template abuse](08-ad-cs-certificate-template-abuse.md) | Critical | Active Directory Certificate Services (AD CS) issues certificates that domain controllers accept for Kerberos logon (PKINIT) and Schannel authentication. |
| [Kerberos delegation abuse](09-kerberos-delegation-abuse.md) | Critical | Kerberos delegation lets a service act on behalf of a user towards other services, for example a web front end accessing a SQL back end as the signed-in user. |
| [Shadow credentials](10-shadow-credentials.md) | High | Shadow credentials abuse the `msDS-KeyCredentialLink` attribute that Windows Hello for Business and related features use to store public keys for passwordless Kerberos (PKINIT) logon. |
| [GPO abuse](11-gpo-abuse.md) | Critical | Group Policy Objects (GPOs) push configuration, scripts, scheduled tasks and security settings to every computer and user in the OUs they are linked to. |
| [Golden SAML](12-golden-saml.md) | Critical | Golden SAML is the forgery of SAML assertions with a stolen identity provider (IdP) token-signing private key, most often the AD FS token-signing certificate. |
| [Primary refresh token and cloud token theft](13-primary-refresh-token-and-cloud-token-theft.md) | High | Cloud identity platforms issue long-lived tokens after a successful sign-in: refresh tokens, session cookies and, on Windows devices joined or registered to Microsoft Entra ID, the Primary Refresh Token (PRT) that provides device-wide SSO. |
| [ACL / DACL abuse in AD](14-acl-dacl-abuse-in-ad.md) | Critical | Every Active Directory object carries a security descriptor whose discretionary access control list (DACL) decides who can read, write or take control of it. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
