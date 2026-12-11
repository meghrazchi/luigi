# Hypervisor management plane compromise (ESXi, vCenter)

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Hypervisor ransomware](../26-virtualization/03-hypervisor-ransomware.md), [VM snapshot and disk image theft](../26-virtualization/04-vm-snapshot-and-disk-image-theft.md), [Rogue and unmanaged VMs](../26-virtualization/06-rogue-and-unmanaged-vms.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [DCSync](../18-active-directory-identity/02-dcsync.md)
> **Standards:** MITRE ATT&CK T1078 (Valid Accounts) / T1190 (Exploit Public-Facing Application) / T1021.004 (Remote Services: SSH)

## 1. Summary

The management plane of a virtualization platform (vCenter Server, the ESXi host client and API, SSH and shell on hosts, Hyper-V and SCVMM, Proxmox or oVirt consoles) controls every VM it manages. An attacker who takes it over, through stolen admin credentials, an Active Directory group abuse, or an unpatched vCenter or ESXi service, can power off, copy, modify or encrypt the whole estate while staying invisible to guest-based EDR. The most important control is to treat the management plane as Tier-0: an isolated management network, separate non-AD-dependent admin identities with MFA, and hosts in lockdown mode with SSH disabled.

## 2. How the attack works

Attackers reach the management plane either by logging in with valid credentials or by exploiting the management services themselves, then use legitimate administrative features to act on all VMs.

In depth:
- **Credential and identity paths.** vCenter Single Sign-On is often linked to Active Directory, so a domain compromise becomes a vSphere compromise. CVE-2024-37085 showed that AD-joined ESXi hosts granted full administrative access to members of a domain group named "ESX Admins" by default; ransomware operators exploited this by creating that group. Password reuse between AD and local `root`, and admin credentials stored in password vaults or scripts, are common too.
- **Exploiting management services.** vCenter has had several critical pre-authentication bugs, including CVE-2021-21972 and CVE-2021-21985 (plugin endpoints) and CVE-2023-34048 (DCERPC), which Mandiant linked to the espionage actor UNC3886. On ESXi, the OpenSLP service was abused by the ESXiArgs campaign (CVE-2021-21974). These services are dangerous when reachable from user or internet networks.
- **Persistence on hosts.** Actors have installed malicious vSphere Installation Bundles (VIBs) to keep backdoors on ESXi (Mandiant's VIRTUALPITA/VIRTUALPIE reporting), lowered the VIB acceptance level, enabled SSH, or turned off `execInstalledOnly` so arbitrary binaries run.
- **Why EDR misses it.** ESXi has limited support for third-party security agents, and vCenter is an appliance. Activity happens below the guest OS, so guest EDR sees VMs shut down or disks vanish, not the action that caused it.

Recent intrusion sets (for example the 2025 reporting on Scattered Spider targeting vCenter) follow the same pattern: compromise an IT admin identity through help-desk social engineering, log into vCenter, enable SSH on hosts, then steal or encrypt VMs.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Stolen AD admin creds or exposed vCenter service"] --> B["Login to vCenter or ESXi host"]
    B --> C["Enable SSH or ESXi Shell, change roles"]
    C --> D["Install VIB backdoor or disable execInstalledOnly"]
    D --> E["Mass VM actions: copy, power off, encrypt"]
    P1["Isolated management network and jump hosts"] -.blocks.-> A
    P2["Separate vSphere admin identities with MFA"] -.blocks.-> B
    P3["Lockdown mode and SSH disabled"] -.blocks.-> C
    P4["Secure Boot plus execInstalledOnly enforcement"] -.blocks.-> D
    P5["Least-privilege vCenter roles"] -.blocks.-> E
    B --> D1["Unusual login source alert"]
    C --> D2["SSH enabled or lockdown disabled event"]
    D --> D3["VIB install or acceptance level change alert"]
```

## 4. Threat model

- **Preconditions:** management interfaces reachable from user, server or internet networks; vSphere permissions tied to broad AD groups; hosts not in lockdown mode; unpatched vCenter/ESXi; weak or shared `root` passwords; no MFA on vCenter.
- **Assets at risk / impact:** every VM and datastore (confidentiality, integrity, availability), domain controllers and backup servers running as VMs, stored credentials, and long-term stealthy persistence below guest EDR.
- **Affected environments:** VMware vSphere (vCenter Server, ESXi), Microsoft Hyper-V with SCVMM or Windows Admin Center, Nutanix Prism, Proxmox VE, oVirt/RHV, and any hyperconverged appliance with a web management console.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Management VLAN reachable only from PAW/jump hosts; no internet exposure | Prevent | P1 |
| Identity | Dedicated vSphere admin accounts, MFA via identity federation, no daily-use AD admin rights | Prevent | P1 |
| Identity | Remove ESXi AD join or reconfigure "ESX Admins" group settings | Prevent | P1 |
| Host | Lockdown mode (normal or strict) with minimal exception users | Prevent | P1 |
| Host | SSH and ESXi Shell disabled, with shell timeouts | Prevent | P1 |
| Host | Secure Boot, TPM, `execInstalledOnly` enforced; VIB acceptance level PartnerSupported or higher | Prevent | P1 |
| Host | Account lockout and password quality settings; unique `root` per host in a vault | Prevent | P2 |
| Host | Disable SLP (`slpd`) and unused services | Prevent | P1 |
| Patch | vCenter and ESXi patched within critical SLA | Prevent | P1 |
| vCenter | Least-privilege custom roles, scoped permissions | Prevent | P2 |
| Monitoring | ESXi and vCenter syslog to SIEM with alerts | Detect | P1 |
| Response | Management-plane compromise playbook and offline rebuild media | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map which networks can reach vCenter (443, 5480 VAMI), ESXi (443, 902, 22) and SLP (427); run an authorized, in-scope port check from user and server VLANs.
- Export vCenter permissions and roles; flag AD groups with Administrator role at the root object and nested group membership.
- Per host, check lockdown mode, SSH/ESXi Shell service state, AD join, `execInstalledOnly`, VIB acceptance level and installed VIB list.
- Check vCenter and ESXi builds against VMware Security Advisories.

```powershell
Get-VMHost | ForEach-Object {
  $svc = Get-VMHostService -VMHost $_
  [pscustomobject]@{
    Host     = $_.Name
    Lockdown = $_.ExtensionData.Config.LockdownMode
    SSH      = ($svc | Where-Object Key -eq 'TSM-SSH').Running
    Shell    = ($svc | Where-Object Key -eq 'TSM').Running
    SLP      = ($svc | Where-Object Key -eq 'slpd').Running
    Accept   = (Get-EsxCli -VMHost $_ -V2).software.acceptance.get.Invoke()
    Build    = $_.Build
  }
} | Format-Table -AutoSize
```

### Phase 2 — Implement

1. **Isolate the management network.** Put vCenter, ESXi management VMkernel ports, out-of-band controllers (iLO, iDRAC) and backup management on a dedicated VLAN; allow access only from privileged access workstations or jump hosts; block from user networks and the internet.
2. **Separate identities.** Use a dedicated vSphere admin identity source or a separate admin forest; avoid granting Administrator to broad AD groups; enable MFA through vCenter identity federation (vSphere 8 supports external identity providers such as AD FS, Microsoft Entra ID and Okta). Keep a break-glass local account in a vault.
3. **Address CVE-2024-37085.** Patch hosts, and on AD-joined hosts change the advanced settings so the group is not auto-trusted, or remove AD join where not required.

```powershell
foreach ($h in Get-VMHost) {
  Get-AdvancedSetting -Entity $h -Name 'Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd' |
    Set-AdvancedSetting -Value $false -Confirm:$false
  Get-AdvancedSetting -Entity $h -Name 'Config.HostAgent.plugins.vimsvc.authValidateInterval' |
    Set-AdvancedSetting -Value 90 -Confirm:$false
  # Point esxAdminsGroup at a dedicated, tightly controlled group name
  Get-AdvancedSetting -Entity $h -Name 'Config.HostAgent.plugins.hostsvc.esxAdminsGroup' |
    Set-AdvancedSetting -Value 'vSphere-Host-Admins-T0' -Confirm:$false
}
```

4. **Harden host settings.** Disable SSH and ESXi Shell, set timeouts, lockout and remote syslog.

```powershell
foreach ($h in Get-VMHost) {
  Get-VMHostService -VMHost $h | Where-Object Key -in 'TSM-SSH','TSM','slpd' |
    ForEach-Object { Stop-VMHostService $_ -Confirm:$false
                     Set-VMHostService $_ -Policy Off -Confirm:$false }
  $s = @{
    'UserVars.ESXiShellTimeOut'            = 600
    'UserVars.ESXiShellInteractiveTimeOut' = 600
    'Security.AccountLockFailures'         = 5
    'Security.AccountUnlockTime'           = 900
    'Syslog.global.logHost'                = 'tcp://syslog.mgmt.example:514'
  }
  foreach ($k in $s.Keys) {
    Get-AdvancedSetting -Entity $h -Name $k | Set-AdvancedSetting -Value $s[$k] -Confirm:$false
  }
}
```

5. **Disable SLP fully** (also closes the ESXiArgs entry point) from the host shell during a maintenance session, then disable SSH again.

```bash
/etc/init.d/slpd stop
esxcli network firewall ruleset set -r CIMSLP -e 0
chkconfig slpd off
```

6. **Enforce code integrity.** Set VIB acceptance level to PartnerSupported or higher and require Secure Boot and `execInstalledOnly` (vSphere 7.0 U2+ with TPM 2.0), so unsigned binaries cannot run and the setting cannot be silently turned off.

```bash
esxcli software acceptance set --level=PartnerSupported
esxcli system settings kernel set -s execinstalledonly -v TRUE
esxcli system settings encryption set --mode=TPM
esxcli system settings encryption set --require-secure-boot=T
esxcli system settings encryption set --require-exec-installed-only=T
# Back up the recovery key and store it offline
esxcli system settings encryption recovery list
```

7. **Lockdown mode.** Enable normal lockdown (or strict for the highest tier) so hosts are managed only through vCenter; keep the Exception Users list minimal.

```powershell
foreach ($h in Get-VMHost) {
  $am = Get-View $h.ExtensionData.ConfigManager.HostAccessManager
  $am.ChangeLockdownMode('lockdownNormal')
}
```

8. **Least-privilege vCenter roles.** Create custom roles for operators (power, console) and backup service accounts; reserve Administrator for a small Tier-0 group; scope permissions to folders or clusters.
9. **Patch vCenter and ESXi** within the critical SLA, and remove unused vCenter plugins.

### Phase 3 — Roll out

- **Pilot:** one cluster; validate backup software, monitoring and hardware vendor agents still work under lockdown mode and with SLP disabled.
- **Broad:** apply via PowerCLI or vSphere Configuration Profiles cluster by cluster; move admin access to jump hosts before firewalling the management VLAN.
- **Enforce:** continuous compliance reporting against the VMware vSphere Security Configuration Guide; alert on drift.
- **Compatibility risks:** strict lockdown can lock you out if vCenter fails (keep DCUI and exception users documented); `--require-exec-installed-only` cannot be undone without the recovery key; some hardware monitoring uses CIM/SLP. **Rollback:** lockdown is reversible from vCenter or DCUI; keep the encryption recovery key offline.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Management network isolation and PAWs | Network / infrastructure security | M |
| Identity separation and MFA federation | IAM team | M |
| Host hardening baseline and lockdown | Virtualization team | M |
| Secure Boot and execInstalledOnly enforcement | Virtualization team | S |
| vCenter role redesign | Virtualization team / IAM | M |
| SIEM onboarding and detections | SOC / detection engineering | S |

## 7. Verification and testing

- Rerun the Phase 1 report: all hosts show lockdown enabled, SSH/Shell/SLP stopped with policy off, acceptance level PartnerSupported or higher.
- On each host (via an approved maintenance session), confirm enforcement and VIB integrity.

```bash
esxcli system settings encryption get     # Require Secure Boot / Exec Installed Only: true
esxcli system settings kernel list -o execinstalledonly
esxcli software vib list | grep -i CommunitySupported   # expect no output
```

- Authorized, in-scope reachability test from user VLANs to 443/902/22/427 on hosts and vCenter: all blocked.
- Confirm a test admin account without MFA cannot log into vCenter, and that membership in an AD group named "ESX Admins" grants nothing.
- Confirm syslog events from every host arrive in the SIEM.

## 8. Detection and monitoring

**Log sources:** ESXi syslog (`hostd.log`, `auth.log`, `shell.log`, `vobd.log`), vCenter events and tasks, vCenter SSO/VAMI logs, firewall logs for the management VLAN, AD group-change events (4728, 4732, 4756).

**Key signals:**
- `esx.audit.ssh.enabled`, `esx.audit.shell.enabled` or lockdown-mode-disabled events.
- VIB installation, acceptance level change, or `execinstalledonly` set to FALSE.
- Logins to vCenter or ESXi from outside jump hosts; new permissions or roles (`PermissionAddedEvent`, `RoleAddedEvent`).
- Creation of an AD group named "ESX Admins" or similar.

```spl
index=<esxi_syslog_placeholder>
  ("esx.audit.ssh.enabled" OR "esx.audit.shell.enabled" OR "lockdown"
   OR "software vib install" OR "acceptance set" OR "execinstalledonly")
| eval action=case(like(_raw,"%ssh.enabled%"),"ssh_enabled",
                   like(_raw,"%vib install%"),"vib_install",
                   like(_raw,"%execinstalledonly%"),"exec_policy",
                   true(),"other")
| stats count values(action) AS actions min(_time) AS first BY host
| convert ctime(first)
```

**Expected false positives:** planned maintenance where SSH is enabled temporarily, vendor driver/VIB updates, and lifecycle manager remediation. Require a change ticket and correlate with the change calendar.

## 9. Incident response playbook

1. **Triage:** identify the account and source used; pull vCenter events/tasks and host logs for the window; check for new VIBs, enabled services, new local accounts and permission changes.
2. **Contain:** disable the compromised identities, restrict the management VLAN to the IR jump host, reset vCenter administrator and host `root` passwords, and re-enable lockdown. Avoid alerting the attacker by bulk changes until scope is known if stealth matters.
3. **Scope:** list VMs accessed, cloned, exported or snapshotted; check for data theft of domain controller disks (see [VM snapshot and disk image theft](../26-virtualization/04-vm-snapshot-and-disk-image-theft.md)).
4. **Eradicate:** rebuild ESXi hosts that had untrusted VIBs or shell activity from vendor media; redeploy vCenter from a clean build and restore configuration from a trusted backup; patch exploited CVEs.
5. **Recover:** reintroduce hosts with the hardened baseline; rotate all credentials stored in or reachable from vCenter (service accounts, backup, AD if DC disks were exposed).
6. **Lessons learned:** close the access path (network, identity, patch), add missing detections, and test lockdown and syslog coverage quarterly.

## 10. Implementation checklist

- [ ] Management VLAN isolated, access only from PAWs or jump hosts
- [ ] Dedicated vSphere admin identities with MFA
- [ ] CVE-2024-37085 patched and `esxAdminsGroup` settings reviewed
- [ ] Lockdown mode enabled with minimal exception users
- [ ] SSH, ESXi Shell and `slpd` stopped and set to Off
- [ ] `UserVars.ESXiShellTimeOut` and `Security.AccountLockFailures` set
- [ ] Secure Boot, TPM and `execInstalledOnly` enforced; recovery keys stored offline
- [ ] VIB acceptance level PartnerSupported or higher; no CommunitySupported VIBs
- [ ] `Syslog.global.logHost` configured on all hosts
- [ ] Least-privilege vCenter roles; Administrator held by a small Tier-0 group
- [ ] Alerts for SSH enablement, VIB installs and lockdown changes
- [ ] Rebuild-from-media playbook tested

## 11. References

- VMware vSphere Security Configuration Guide (Broadcom)
- VMware vSphere Security documentation — Lockdown Mode, ESXi Secure Boot and TPM
- Broadcom/VMware advisories: VMSA-2021-0002, VMSA-2021-0010, VMSA-2023-0023, VMSA-2024-0013
- Microsoft Security Blog — ESXi hypervisor vulnerability CVE-2024-37085 abused by ransomware operators
- Mandiant — Bad VIB(E)s: investigating ESXi hypervisor persistence (VIRTUALPITA/VIRTUALPIE)
- CISA/FBI ESXiArgs ransomware advisory and recovery guidance
- CIS VMware ESXi Benchmark
- NIST SP 800-125A Rev. 1 — Security Recommendations for Server-based Hypervisor Platforms
