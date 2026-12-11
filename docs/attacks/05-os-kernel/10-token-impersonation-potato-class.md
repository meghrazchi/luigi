# Token impersonation (Potato-class)

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Pass the hash](../09-authentication-session/10-pass-the-hash.md), [NTLM relay](../10-network/15-ntlm-relay.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md)
> **Standards:** CWE-250 Execution with Unnecessary Privileges / CWE-269 Improper Privilege Management / MITRE ATT&CK T1134 Access Token Manipulation / CAPEC-633

## 1. Summary

Token impersonation of the "Potato" class lets a process that holds a Windows impersonation privilege coerce a privileged service (often SYSTEM) into authenticating back to a local listener, then capture and impersonate that service's access token. It converts a service account foothold into SYSTEM-level code execution on a single host. The control that matters most is removing the enabling privileges — `SeImpersonatePrivilege` and `SeAssignPrimaryTokenPrivilege` — from service accounts that do not strictly need them, and keeping Windows patched against the specific coercion channels. Defense in depth adds least-privilege service identities and detection on anomalous token use.

## 2. How the attack works

Windows access tokens carry a user's identity and privileges. Services such as IIS, SQL Server and MSSQL run under reduced accounts (for example `NT SERVICE\*`, `IIS APPPOOL\*`, or `NETWORK SERVICE`) that nonetheless keep `SeImpersonatePrivilege` so they can impersonate authenticated clients. The Potato family abuses exactly this legitimate capability.

In depth:
- **Coercion.** The attacker-controlled low-privilege process triggers a privileged component to authenticate to a local endpoint it controls. Historical variants used DCOM/NTLM reflection, the printer "spooler" change-notification channel, or local RPC. Newer variants (the Rotten/Juicy/PrintSpoofer/RoguePotato/GodPotato lineage) differ mainly in the coercion channel they use.
- **Capture.** The local listener receives the privileged authentication and obtains a handle to the caller's token, frequently a SYSTEM token.
- **Impersonation.** With `SeImpersonatePrivilege`, the process calls `ImpersonateLoggedOnUser` or duplicates the token into a primary token and spawns a new process, inheriting SYSTEM rights.
- **Why it matters.** Many web and database workloads run as service accounts with impersonation privilege by design, so a single application bug (web shell, deserialization, SQLi to xp_cmdshell) that lands as a service account is one short hop from full host compromise. It is a staple local-privilege-escalation technique on Windows servers.

Common root causes: service accounts granted impersonation privilege they do not need, unpatched coercion channels, and over-broad application identities that run business code with the same token used to impersonate clients.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker runs code as service account"] --> B["Account holds SeImpersonatePrivilege"]
    B --> C["Coerce privileged service to authenticate locally"]
    C --> D["Capture SYSTEM token handle"]
    D --> E["Duplicate or impersonate token"]
    E --> F["Spawn process as SYSTEM"]
    P1["Remove impersonation privilege from account"] -.blocks.-> B
    P2["Patch coercion channels and disable spooler"] -.blocks.-> C
    P3["Least-privilege service identity and isolation"] -.blocks.-> A
    D --> D1["Detect SYSTEM logon from local pipe"]
    F --> D2["Detect service account spawning SYSTEM process"]
```

## 4. Threat model

- **Preconditions:** the attacker already executes code as a non-admin account (typically a service account) that holds `SeImpersonatePrivilege` or `SeAssignPrimaryTokenPrivilege`; a privileged service reachable for coercion exists and the relevant channel is unpatched or enabled.
- **Assets at risk / impact:** full control of the host (SYSTEM), including credential material in LSASS, local admin persistence, tampering with security agents, and lateral movement using harvested secrets.
- **Affected environments:** Windows servers and workstations running IIS, SQL Server, Exchange, print services, or any application pool / service identity granted impersonation privilege; on-prem and IaaS Windows alike.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| OS privilege | Remove `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` from accounts that do not need them | Prevent | P1 |
| Patch | Apply Windows updates for known coercion channels | Prevent | P1 |
| Service | Run workloads under least-privilege virtual/managed service accounts | Prevent | P1 |
| Attack surface | Disable Print Spooler on servers that do not print | Prevent | P2 |
| Isolation | App isolation (separate app pools, gMSA, containers) | Prevent | P2 |
| Monitoring | Alert on service-account to SYSTEM token transitions | Detect | P2 |
| Response | Rotate secrets and rebuild on confirmed SYSTEM compromise | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate which accounts hold impersonation privileges. On each server review the local policy with `secedit /export` or query effective rights; list every service and app-pool identity.
- Inventory privileged services commonly abused as coercion targets (Print Spooler, DCOM activators) and their patch level.
- Map application identities to the privileges they actually use; flag any business workload that holds `SeImpersonatePrivilege` without impersonating clients.

### Phase 2 — Implement

1. **Strip unnecessary privileges.** Via Group Policy `Computer Configuration > Windows Settings > Security Settings > Local Policies > User Rights Assignment`, scope "Impersonate a client after authentication" and "Replace a process level token" to only the identities that require them (service SIDs that genuinely impersonate clients).

```powershell
# Audit current holders of impersonation on this host (read-only)
secedit /export /cfg C:\temp\secpol.cfg | Out-Null
Select-String -Path C:\temp\secpol.cfg `
  -Pattern 'SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege'
```

2. **Patch coercion channels.** Keep Windows current; several Potato variants were mitigated by specific cumulative updates. Track the servicing stack and security updates for print and DCOM components.

3. **Disable Print Spooler where unused.** On servers that do not print, stop and disable the service to remove the spooler coercion channel.

```powershell
Stop-Service -Name Spooler -Force
Set-Service  -Name Spooler -StartupType Disabled
Get-Service  -Name Spooler | Select-Object Status, StartType
```

4. **Use least-privilege service identities.** Prefer group Managed Service Accounts (gMSA) or virtual accounts over highly privileged domain accounts; grant only the file, registry and network rights the workload needs.

5. **Harden DCOM activation.** Where feasible, raise DCOM authentication-level requirements and restrict activation permissions so arbitrary local RPC coercion is harder.

```reg
; Require packet integrity for DCOM; test for app compatibility first
[HKLM\SOFTWARE\Microsoft\Ole\AppCompat]
"RequireIntegrityActivationAuthenticationLevel"=dword:00000001
```

6. **Isolate web applications.** Run each site in its own application pool with a distinct identity, and consider Windows containers so a compromised pool cannot reach other tenants' tokens.

### Phase 3 — Roll out

- **Pilot:** apply the privilege-stripping GPO to a canary OU and validate that IIS, SQL and other services still serve traffic and impersonate real clients.
- **Broad:** expand the GPO to all member servers; disable Spooler across the non-print fleet; roll gMSA onto services that previously used broad accounts.
- **Enforce:** audit User Rights Assignment quarterly; block drift with GPO. **Compatibility risks:** some legacy apps genuinely need impersonation — removing it breaks client delegation. **Rollback:** keep the prior `secedit` baseline to restore an account's privilege quickly if a service breaks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Privilege inventory and GPO scoping | Windows platform / IAM | M |
| Patch management for coercion channels | Patch / SCCM team | S |
| gMSA / virtual-account migration | App owners + platform | L |
| Spooler disable across fleet | Platform engineering | S |
| Detection rules | SOC / detection engineering | M |

## 7. Verification and testing

- Confirm with `secedit /export` (or `whoami /priv` run as the service account in an authorized test) that non-essential accounts no longer list `SeImpersonatePrivilege`.
- Verify Spooler is `Disabled` on non-print servers across the fleet via a configuration query.
- Validate that patched hosts report the expected cumulative update build via `Get-HotFix` / update inventory.
- In an authorized, in-scope test environment only, confirm that a service-account shell can no longer elevate; treat any success as a finding to remediate.
- Functional regression: confirm that services requiring legitimate impersonation (for example SQL linked-server delegation) still work.

## 8. Detection and monitoring

**Log sources:** Windows Security event log (logon events 4624/4672, special privileges), Sysmon process creation (Event ID 1), named-pipe events (Sysmon 17/18).

**Key signals:**
- A service/app-pool account spawning a child process that runs as SYSTEM.
- SYSTEM logon (Logon Type 3) originating from a local named pipe shortly before privileged process creation.
- Known Potato tooling artifacts (named pipes, temporary binaries) created by a web/DB service identity.

```kql
// Microsoft Defender / Sentinel - service account spawning SYSTEM process
DeviceProcessEvents
| where InitiatingProcessAccountName has_any ("IIS APPPOOL", "NT SERVICE", "NETWORK SERVICE")
| where AccountName == "SYSTEM" or AccountSid == "S-1-5-18"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, ProcessCommandLine
```

**Expected false positives:** legitimate management agents or installers that run as a service and intentionally launch SYSTEM helpers; tune by allowlisting known binaries and paths.

## 9. Incident response playbook

1. **Triage:** confirm the alert by correlating the SYSTEM process creation with its service-account parent and any local-pipe logon; capture command lines and binaries.
2. **Contain:** isolate the host from the network; suspend the compromised service account's sessions; preserve memory and event logs.
3. **Eradicate:** remove attacker binaries and persistence (services, scheduled tasks, run keys); strip the enabling privilege; patch the coercion channel.
4. **Recover:** rebuild from a known-good image if SYSTEM was obtained (assume full compromise); restore services under least-privilege identities.
5. **Rotate secrets:** reset local and domain credentials exposed on the host, including any gMSA/service passwords and cached domain creds.
6. **Lessons learned:** add the service account to the privilege-review list, extend detection, and confirm the root-cause application bug that granted initial foothold is fixed.

## 10. Implementation checklist

- [ ] Inventory of all accounts holding `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege`
- [ ] GPO scopes impersonation rights to only required service SIDs
- [ ] Windows cumulative updates current on all servers
- [ ] Print Spooler disabled on non-print servers
- [ ] Services migrated to gMSA / virtual accounts where possible
- [ ] Each web app in its own isolated application pool / identity
- [ ] DCOM activation hardened and tested for compatibility
- [ ] Detection for service-account to SYSTEM process creation deployed
- [ ] Detection for SYSTEM logon from local named pipe deployed
- [ ] IR playbook includes credential rotation and host rebuild
- [ ] Quarterly audit of User Rights Assignment

## 11. References

- Microsoft Docs — Access tokens and impersonation (Windows security)
- Microsoft Docs — User Rights Assignment (SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege)
- MITRE ATT&CK — T1134 Access Token Manipulation
- CIS Microsoft Windows Server Benchmark — Local Policies / User Rights Assignment section
- Microsoft Security Response Center guidance on print spooler and DCOM hardening
- NIST SP 800-53 Rev. 5 — AC-6 Least Privilege
