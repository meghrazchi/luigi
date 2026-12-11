# NTLM relay

> **Category:** Network · **Part:** Part II — Common · **Severity:** Critical · **Related:** [SMB relay](../10-network/14-smb-relay.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-294 / MITRE ATT&CK T1557.001, T1187, T1649

## 1. Summary

NTLM relay forwards coerced or intercepted NTLM authentication to a different service, such as LDAP on a domain controller, Active Directory Certificate Services (AD CS) web enrollment, or another HTTP service, to act as the victim there. When the victim is a domain controller's machine account, relaying to AD CS can yield a certificate that leads to full domain takeover. The controls that matter most are enforcing LDAP signing and channel binding on DCs, Extended Protection for Authentication (EPA) on AD CS and other IIS services, removing coercion vectors, and progressively disabling NTLM.

## 2. How the attack works

Coerced NTLM authentication is forwarded to a service (LDAP, AD CS, HTTP) to escalate privileges.

Coercion techniques force a machine or user to authenticate to the attacker — for example by abusing RPC interfaces such as the Print Spooler (MS-RPRN), Encrypting File System RPC (MS-EFSR) or DFS Namespace management (MS-DFSNM), or by triggering WebDAV (HTTP) authentication through the WebClient service. The attacker relays it to a service lacking signing/channel binding — e.g., relaying to AD Certificate Services to mint a certificate for domain takeover, or to LDAP to modify directory objects (for example configuring resource-based constrained delegation). NTLM itself does not bind the authentication to the intended server; signing (for SMB and LDAP) and channel binding tokens (for TLS-protected LDAPS and HTTPS, via EPA) add that binding. Cross-protocol relay (SMB or HTTP authentication relayed to LDAP or HTTP) is why every NTLM-accepting service needs its own protection.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker triggers coercion RPC on DC or server"] --> A2["Machine account authenticates to attacker via NTLM"]
    A2 --> A3["Attacker relays to LDAP or AD CS HTTP enrollment"]
    A3 --> A4["Certificate issued or directory modified as victim"]
    A4 --> A5["Domain privilege escalation"]
    C1["Spooler disabled on DCs, RPC filters for EFSRPC and DFSNM, patches"] -.blocks.-> A1
    C2["Outbound NTLM restricted, Protected Users, WebClient disabled"] -.blocks.-> A2
    C3["LDAP signing and channel binding required"] -.blocks.-> A3
    C4["AD CS web enrollment removed or HTTPS with EPA Required and NTLM disabled"] -.blocks.-> A3
    D1["Detect: DS 2889, 3039, NTLM 8001-8004, 4624 DC$ NTLM, AD CS 4886 and 4887"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Attacker with network access and usually any domain credentials (for authenticated coercion); a reachable coercion vector on a high-value machine; at least one relay target that accepts NTLM without signing or channel binding (LDAP without enforcement, AD CS HTTP enrollment, IIS without EPA).
- **Assets at risk / impact:** Domain controllers and the whole AD forest; certificate-based impersonation of DCs and users; directory object tampering; Exchange and other IIS applications.
- **Affected environments:** Active Directory with AD CS Web Enrollment or Certificate Enrollment Web Service; DCs with default LDAP settings on older builds; any Windows server running Print Spooler; workstations with the WebClient service; Exchange and IIS apps using Windows authentication.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| DC / LDAP | LDAP server signing = Require signing | Prevent | P1 |
| DC / LDAP | LDAP channel binding = Always; prefer LDAPS | Prevent | P1 |
| AD CS | Remove HTTP enrollment or HTTPS + EPA Required + NTLM disabled | Prevent | P1 |
| Coercion | Disable Print Spooler on DCs and non-print servers | Prevent | P1 |
| Coercion | RPC filters for EFSRPC / MS-DFSNM, patch DCs and CAs | Prevent | P1 |
| Endpoint | Stop WebClient where WebDAV is not needed | Prevent | P2 |
| Identity | Audit then restrict NTLM; admins in Protected Users | Prevent | P2 |
| Applications | EPA on Exchange/IIS | Prevent | P2 |
| SMB | SMB signing required (see SMB relay) | Prevent | P1 |
| Monitoring | DS 2889/3039, NTLM operational log, AD CS 4886/4887, MDI | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enable LDAP diagnostic logging (`HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics`, `16 LDAP Interface Events` = 2) on DCs to log event 2889 identifying clients doing unsigned binds; review daily summary event 2887.
- Enable NTLM auditing ("Network security: Restrict NTLM: Audit NTLM authentication in this domain" = Enable all on DCs, "Audit Incoming NTLM Traffic" on servers) and collect the `Microsoft-Windows-NTLM/Operational` log.
- Inventory AD CS: CAs, web enrollment and CES/CEP endpoints, templates; run defensive audit tools (Locksmith, PSPKIAudit).
- List servers with Spooler running (`Get-Service Spooler` across DCs and servers) and workstations with WebClient.

### Phase 2 — Implement

1. On DCs, require LDAP signing (GPO "Domain controller: LDAP server signing requirements" = Require signing) and LDAP channel binding ("Domain controller: LDAP server channel binding token requirements" = Always); require LDAPS where possible.

```powershell
# On domain controllers (prefer the equivalent GPO settings)
$p = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
Set-ItemProperty -Path $p -Name LDAPServerIntegrity -Value 2 -Type DWord        # require signing
Set-ItemProperty -Path $p -Name LdapEnforceChannelBinding -Value 2 -Type DWord  # always require CBT
# The Print Spooler is a common coercion vector on DCs
Stop-Service Spooler; Set-Service Spooler -StartupType Disabled
```

Also set the client side ("Network security: LDAP client signing requirements" = Require signing) once all DCs support it.

2. AD CS: remove HTTP-based enrollment (Web Enrollment/CES) if unused; otherwise require HTTPS with Extended Protection for Authentication = Required and disable NTLM on those IIS sites (Microsoft KB5005413 guidance).

```powershell
# Remove Web Enrollment if not needed
Uninstall-AdcsWebEnrollment -Force
# If it must stay: require EPA on the CertSrv application
Set-WebConfigurationProperty -PSPath 'IIS:\' -Location 'Default Web Site/CertSrv' `
  -Filter 'system.webServer/security/authentication/windowsAuthentication' `
  -Name 'extendedProtection.tokenChecking' -Value 'Require'
```

Also remove the HTTP (port 80) binding so only HTTPS is served, and configure Windows authentication providers for Kerberos only (remove NTLM) per KB5005413.

3. Reduce coercion: patch DCs and CAs, disable the Print Spooler on DCs and servers that do not print, filter EFSRPC/MS-DFSNM with RPC filters (`netsh rpc filter`), and stop the WebClient service on workstations that do not need WebDAV. Example RPC filter blocking the EFSRPC interface (apply with `netsh -f file.txt`):

```text
rpc
filter
add rule layer=um actiontype=block
add condition field=if_uuid matchtype=equal data=c681d488-d850-11d0-8c52-00c04fd90f7e
add filter
add rule layer=um actiontype=block
add condition field=if_uuid matchtype=equal data=df1941c5-fe89-4e79-bf10-463657acf44d
add filter
quit
```

Test RPC filters carefully: blocking EFSRPC breaks remote EFS operations if any are in use; a permit rule can be added for specific authenticated principals instead.

4. WebClient on workstations: `Set-Service WebClient -StartupType Disabled` via GPO (System Services) where WebDAV is unused.
5. Audit NTLM (`Network security: Restrict NTLM: Audit NTLM authentication in this domain`), then deny it for servers and privileged accounts; put admins in Protected Users (which cannot use NTLM) and enable EPA on Exchange/IIS.
6. Require SMB signing everywhere (see [SMB relay](../10-network/14-smb-relay.md)) so SMB-to-SMB relay is also blocked.
7. Mark privileged accounts "Account is sensitive and cannot be delegated" and keep `ms-DS-MachineAccountQuota` at 0 so relayed LDAP sessions cannot create machine accounts.

### Phase 3 — Roll out

- **Pilot:** Collect 2889/3039 and NTLM audit events for 2-4 weeks; fix or reconfigure clients doing unsigned binds (LDAP-integrated appliances, scripts, older Linux SSSD/OpenLDAP configs).
- **Broad:** Set channel binding to "When supported" (value 1) first, then "Always" (2); enable signing requirement; disable Spooler on all DCs; deploy RPC filters.
- **Enforce:** NTLM restrictions for privileged tiers; AD CS HTTP endpoints removed or EPA-required; compliance checks.
- **Compatibility risks:** Third-party LDAP clients doing simple binds over plain LDAP will fail; applications relying on NTLM to IIS; print services on DCs; RPC filter side effects on EFS/DFS management. **Rollback:** set `LdapEnforceChannelBinding` to 1 and `LDAPServerIntegrity` to 1 temporarily; remove individual RPC filters (`netsh rpc filter delete filter filterkey=<key>`).

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| LDAP/NTLM auditing and client remediation | AD / identity team | M |
| LDAP signing and channel binding enforcement | AD / identity team | M |
| AD CS hardening | PKI team | M |
| Spooler, WebClient, RPC filters | Windows server / endpoint teams | S |
| NTLM restriction programme | Identity team with app owners | L |
| Detection content | SOC / detection engineering | S |

## 7. Verification and testing

- Confirm the GPO values with `gpresult /h` on DCs; `Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' | Select LDAPServerIntegrity, LdapEnforceChannelBinding` shows `2`, `2`.
- `Get-Service Spooler` shows Disabled on DCs; `netsh rpc filter show filter` lists the EFSRPC/DFSNM filters.
- Run defensive AD CS audit tools (Locksmith, PSPKIAudit) to confirm no NTLM-enabled HTTP enrollment endpoints remain; `Invoke-WebRequest http://<ca>/certsrv/` fails (no HTTP binding).
- Event 2887 daily summary shows zero unsigned binds after enforcement.
- In an authorized, in-scope assessment, a relay attempt to LDAP or AD CS from a test host should fail and generate the detection events below.

## 8. Detection and monitoring

- **Log sources:** DC Directory Service log, Security log (4624, 4776), `Microsoft-Windows-NTLM/Operational`, AD CS Security log (requires CA auditing enabled), Defender for Identity, IIS logs on CA.
- **Key signals:** Directory Service events 2889 (unsigned/cleartext LDAP binds) and 3039 (binds without a valid channel binding token); NTLM Operational log (8001–8004) usage by DC machine accounts; 4624 NTLM logons by `DC$` accounts from unexpected IPs; AD CS events 4886/4887 for certificate requests on behalf of DC/computer accounts from unusual hosts.
- **Example detection (Sigma):**

```yaml
title: NTLM Network Logon By Domain Controller Machine Account
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: NTLM
    TargetUserName|endswith: '$'
  dcs:
    TargetUserName|contains: 'DC'   # replace with lookup of real DC account names
  filter_dc_ips:
    IpAddress|cidr: '10.0.0.0/28'   # replace with DC subnet
  condition: selection and dcs and not filter_dc_ips
level: high
```

- **Expected false positives:** DC-to-DC replication from addresses outside the configured range, monitoring tools using NTLM, misnamed non-DC accounts matching the name filter. Replace name/IP heuristics with authoritative DC lists.

## 9. Incident response playbook

1. **Triage:** Identify the coerced machine, attacker IP, relay target and outcome: certificates issued (CA database, 4887), directory changes (5136 on modified objects such as `msDS-AllowedToActOnBehalfOfOtherIdentity`), new machine accounts (4741).
2. **Contain:** Isolate the attacker host; revoke any certificates issued to the attacker (and publish a new CRL); disable rogue machine accounts; remove malicious delegation attributes.
3. **Eradicate:** Enforce LDAP signing/channel binding and AD CS EPA immediately; disable Spooler and apply RPC filters on all DCs and CAs.
4. **Recover:** If a DC certificate or domain credentials were obtained, treat as domain compromise: reset the `krbtgt` password twice (with replication between resets), reset affected machine and privileged account passwords, review CA for further mis-issuance.
5. **Lessons learned:** Accelerate NTLM removal, schedule recurring AD CS audits, and expand detection coverage of coercion RPC calls.

## 10. Implementation checklist

- [ ] LDAP interface diagnostic logging enabled; 2887/2889 reviewed
- [ ] NTLM auditing enabled domain-wide and logs collected
- [ ] LDAP server signing = Require signing on all DCs
- [ ] LDAP channel binding = Always on all DCs
- [ ] AD CS Web Enrollment/CES removed or HTTPS-only with EPA Required and NTLM disabled
- [ ] Print Spooler disabled on DCs and non-print servers
- [ ] RPC filters for EFSRPC and MS-DFSNM deployed and tested
- [ ] WebClient disabled where WebDAV is unused
- [ ] Privileged accounts in Protected Users; `ms-DS-MachineAccountQuota` = 0
- [ ] SMB signing required everywhere
- [ ] Defender for Identity and Sigma/SIEM rules for 2889, 3039, 4624 DC$ NTLM, 4886/4887
- [ ] Domain-compromise recovery runbook (krbtgt reset, cert revocation) documented

## 11. References

- Microsoft KB5005413, Mitigating NTLM Relay Attacks on Active Directory Certificate Services (AD CS)
- Microsoft ADV190023, Guidance for enabling LDAP channel binding and LDAP signing
- Microsoft documentation: Network security: Restrict NTLM policy settings; NTLM auditing
- Microsoft documentation: Extended Protection for Authentication overview
- Microsoft documentation: Protected Users security group
- CIS Microsoft Windows Server Benchmark (Domain controller LDAP settings)
- SpecterOps, Certified Pre-Owned (AD CS abuse research and defensive guidance)
- MITRE ATT&CK T1557.001, T1187 Forced Authentication, T1649 Steal or Forge Authentication Certificates
