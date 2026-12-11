# Hypervisor ransomware

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Ransomware](../11-malware-endpoint/01-ransomware.md), [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md), [OT ransomware and wipers](../22-ot-ics-scada/09-ot-ransomware-and-wipers.md)
> **Standards:** MITRE ATT&CK T1486 (Data Encrypted for Impact) / T1529 (System Shutdown/Reboot) / T1490 (Inhibit System Recovery) / T1078 (Valid Accounts)

## 1. Summary

Hypervisor ransomware encrypts virtual machine files (virtual disks, configuration and snapshot files) directly on the hypervisor or its datastores, instead of encrypting files inside each guest. One action on one host takes down every VM on it, and guest EDR never sees the encryptor run. Most major ransomware groups now ship ESXi/Linux variants. The controls that matter most are preventing management-plane access (lockdown, isolated management network, MFA) together with `execInstalledOnly` enforcement on ESXi, and immutable, separately-administered backups that let you restore the whole estate.

## 2. How the attack works

Attackers first gain administrative access to the hypervisor or its management server, usually through stolen domain or vCenter credentials, an AD group abuse such as CVE-2024-37085, or an unpatched exposed service. They then stage a Linux/ESXi encryptor on the host and run it against datastores.

In depth:
- **Stop VMs, then encrypt.** Running VMs hold locks on their disk files, so encryptors first power off or kill VM processes (for example via the host's own VM management commands), then encrypt `.vmdk`, `.vmx`, `.vmsn`, `.vswp` and `.nvram` files. Many variants encrypt only parts of large files (intermittent encryption) to finish in minutes.
- **Destroy recovery.** Snapshots are deleted and backup servers, which often run as VMs on the same cluster or use domain credentials, are targeted first so restoration is impossible.
- **Defense evasion.** Attackers enable SSH, disable `execInstalledOnly` if it is not enforced via TPM, clear logs, and change the host's welcome message or web UI page to display the ransom note.
- **Exposed services.** The February 2023 ESXiArgs campaign mass-exploited internet-exposed ESXi hosts through the OpenSLP service (CVE-2021-21974 and related bugs) and encrypted VM configuration files.
- **Families.** Public reporting documents ESXi variants of LockBit, BlackCat/ALPHV, Black Basta, Royal/BlackSuit, Akira, Play and others; actors such as Scattered Spider have used help-desk social engineering to reach vCenter and then deploy hypervisor encryptors.

Why it matters: a single hypervisor compromise can encrypt hundreds of servers in under an hour, including domain controllers, databases and backup infrastructure, making it the highest-impact ransomware pattern in many enterprises. See also [Ransomware](../11-malware-endpoint/01-ransomware.md) for guest-level controls.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial access and AD or vCenter credential theft"] --> B["Admin login to vCenter or ESXi"]
    B --> C["Enable SSH and stage encryptor"]
    C --> D["Power off VMs and delete snapshots"]
    D --> E["Encrypt VMDK and VMX files on datastores"]
    E --> F["Backups targeted, ransom demanded"]
    P1["Isolated management plane, MFA, lockdown mode"] -.blocks.-> B
    P2["SSH disabled and alerting on enablement"] -.blocks.-> C
    P3["execInstalledOnly enforced via TPM"] -.blocks.-> C
    P4["Least-privilege roles, no bulk power-off rights"] -.blocks.-> D
    P5["Immutable, separately administered backups"] -.blocks.-> F
    C --> D1["SSH enabled and new binary alerts"]
    D --> D2["Mass VM power-off alert"]
```

## 4. Threat model

- **Preconditions:** attacker holds hypervisor or vCenter admin rights (directly, or via AD integration); hosts allow shell access; arbitrary binaries can execute on hosts; backups are reachable with the same credentials or sit on the same infrastructure.
- **Assets at risk / impact:** availability of every VM on affected hosts and datastores, backup integrity, and typically data exfiltrated beforehand for double extortion. Recovery time is dominated by backup restore throughput.
- **Affected environments:** VMware ESXi (most targeted), Microsoft Hyper-V hosts (encrypted like any Windows server), Nutanix AHV, Proxmox and KVM hosts, and NAS/SAN datastores mounted by hypervisors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Management plane | Isolated management network, MFA, lockdown mode (see [management plane](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md)) | Prevent | P1 |
| Host | `execInstalledOnly` enforced with Secure Boot and TPM | Prevent | P1 |
| Host | SSH/ESXi Shell off; SLP disabled; patched ESXi | Prevent | P1 |
| Identity | Hypervisor admin not inherited from AD Domain Admins; CVE-2024-37085 addressed | Prevent | P1 |
| Backup | Immutable or air-gapped copies (3-2-1-1-0), backup infra not domain-joined, separate credentials | Prevent/Respond | P1 |
| Backup | Backup servers outside the production cluster they protect | Prevent | P2 |
| Storage | Storage-array snapshots with retention lock, administered separately | Respond | P2 |
| Monitoring | ESXi/vCenter syslog to SIEM; alerts on SSH, mass power-off, snapshot deletion | Detect | P1 |
| Response | Bare-metal hypervisor rebuild and prioritized VM restore runbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Answer three questions: who can log into vCenter/hosts as admin (including through AD groups); which hosts allow SSH or arbitrary binaries; can an attacker with vCenter admin also delete backups?
- Check internet exposure of ESXi and vCenter (use your external attack surface tool or an authorized scan).
- Inventory backup architecture: where the backup server, proxies and repositories run, which identity they use, and whether any copy is immutable or offline.
- Measure realistic restore time for a full cluster.

### Phase 2 — Implement

1. **Close the management plane** using the controls in [Hypervisor management plane compromise](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md): management VLAN, MFA, lockdown mode, SSH off, SLP off, patching.
2. **Enforce code integrity on ESXi** (vSphere 7.0 U2+ with TPM 2.0) so an uploaded encryptor binary is refused, and the policy cannot be disabled from the shell without the recovery path.

```bash
esxcli system settings kernel set -s execinstalledonly -v TRUE
esxcli system settings encryption set --mode=TPM
esxcli system settings encryption set --require-secure-boot=T
esxcli system settings encryption set --require-exec-installed-only=T
esxcli system settings encryption get
```

3. **Separate backup trust.** Backup servers and repositories in a separate management domain (not joined to the production AD, or in a dedicated admin forest), unique credentials with MFA, and at least one immutable copy (object lock, hardened Linux repository, tape or vaulted copy).
4. **Remove bulk-destructive rights.** Backup and operations service accounts get custom roles without "Virtual machine > Inventory > Remove", datastore file management or host configuration; only a small Tier-0 group holds Administrator.
5. **Storage-layer safety net.** Enable array or NAS snapshots of datastores with retention lock where the platform supports it, administered by credentials distinct from vSphere.
6. **Hyper-V/KVM equivalents.** Hyper-V hosts: Server Core, not members of the general production domain or tiered as Tier-0, WDAC/AppLocker and Credential Guard, EDR. KVM/Proxmox: no shared root keys, MFA on the web UI, fapolicyd or IMA appraisal for executable allowlisting where supported.
7. **Logging that survives the host.** Forward ESXi logs off-host with `Syslog.global.logHost` and keep vCenter events in the SIEM; local logs are often wiped.

```powershell
Get-VMHost | Get-AdvancedSetting -Name 'Syslog.global.logHost' |
  Set-AdvancedSetting -Value 'tcp://syslog.mgmt.example:514' -Confirm:$false
Get-VMHost | Get-VMHostFirewallException -Name 'syslog' |
  Set-VMHostFirewallException -Enabled:$true
```

8. **Restore runbook.** Document bare-metal ESXi rebuild, vCenter redeployment, and VM restore order (identity, DNS, backup, core apps); keep install media and configuration backups offline.

### Phase 3 — Roll out

- **Pilot:** enforce `execInstalledOnly` and syslog on one cluster; confirm third-party VIBs (drivers, backup, storage plugins) are signed and still load.
- **Broad:** roll cluster by cluster; move backup infrastructure into its own trust zone; enable immutability on repositories.
- **Enforce:** quarterly full restore test of a representative application stack from the immutable copy.
- **Compatibility risks:** unsigned vendor tools fail under `execInstalledOnly`; TPM enforcement needs the recovery key if a host's TPM is replaced. **Rollback:** keep recovery keys offline; `execInstalledOnly` can be relaxed per host only through a documented break-glass process.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Management-plane hardening | Virtualization team | M |
| execInstalledOnly and TPM enforcement | Virtualization team | S |
| Backup trust separation and immutability | Backup / storage team | L |
| Storage snapshot retention lock | Storage team | M |
| SIEM detections | SOC / detection engineering | S |
| Restore runbook and tests | Infrastructure / BC-DR | M |

## 7. Verification and testing

- `esxcli system settings encryption get` shows "Require Exec Installed Only: true" and "Require Secure Boot: true" on every host.
- In an isolated lab host, an authorized test confirms that a harmless unsigned test binary copied to the host is refused execution.
- Confirm that a vCenter Administrator account cannot delete or modify the immutable backup copy, and that backup consoles reject production AD credentials.
- Run a timed restore of a full tier (for example identity plus one business app) and record RTO against target.
- Tabletop: "all ESXi hosts encrypted at 02:00", including who rebuilds hosts and from what media.

## 8. Detection and monitoring

**Log sources:** ESXi `shell.log`, `auth.log`, `hostd.log`, `vobd.log` via syslog; vCenter events and tasks; backup software job logs; storage array audit logs; AD security logs for vSphere admin groups.

**Key signals:**
- SSH or ESXi Shell enabled outside a change window, followed by logins.
- Many VMs powered off or killed within minutes on one host; snapshot removal across many VMs.
- `execinstalledonly` changes, new files in writable host directories (for example `/tmp`), firewall rule changes.
- Host welcome message or web UI changed; burst of datastore file renames.
- Backup jobs deleted or retention shortened.

```spl
index=<vcenter_events_placeholder>
  (event_type="VmPoweredOffEvent" OR event_type="VmRemovedEvent"
   OR task="RemoveAllSnapshots_Task" OR task="RemoveSnapshot_Task")
| bin _time span=10m
| stats dc(vm_name) AS vms values(event_type) AS events BY _time user
| where vms >= 10
```

```spl
index=<esxi_syslog_placeholder> source="*shell.log"
  ("vm process kill" OR "vmsvc/power.off" OR "snapshot.removeall"
   OR "execinstalledonly" OR "/etc/motd")
| stats count values(_raw) AS cmds BY host
```

**Expected false positives:** planned maintenance shutdowns, DR tests, VDI pool recompose, and snapshot consolidation by backup software. Correlate with change tickets and the backup service account.

## 9. Incident response playbook

1. **Triage:** confirm which hosts and datastores are affected; capture syslog/SIEM data (host logs may be wiped); identify the account and access path (vCenter login, SSH, exploit).
2. **Contain:** cut management-network access except for the IR jump host, disable compromised identities, reset vCenter and host credentials, and protect backup infrastructure first (disconnect or lock it down). Do not reboot encrypted hosts before evidence capture.
3. **Scope:** determine whether data was exfiltrated (firewall/proxy logs), whether domain controllers were affected, and whether backups and snapshots are intact.
4. **Eradicate:** rebuild ESXi hosts from vendor media, redeploy vCenter, close the access path, and rotate AD credentials if identity systems were touched.
5. **Recover:** restore from immutable copies in priority order, validate integrity, and monitor closely for re-entry; check for free vendor or law-enforcement decryptors before considering any other route (ESXiArgs had published recovery guidance).
6. **Lessons learned:** fix the access path and missing detections, update RTO estimates, and report to regulators and law enforcement as required.

## 10. Implementation checklist

- [ ] No internet exposure of ESXi or vCenter; SLP disabled
- [ ] Lockdown mode, SSH off and MFA on the management plane
- [ ] CVE-2024-37085 and other ESXi/vCenter critical CVEs patched
- [ ] `execInstalledOnly` enforced with Secure Boot and TPM; recovery keys offline
- [ ] Backup infrastructure in a separate trust zone with its own credentials and MFA
- [ ] At least one immutable or offline backup copy
- [ ] Storage-array snapshots with retention lock
- [ ] `Syslog.global.logHost` set on every host
- [ ] Alerts for SSH enablement, mass power-off and snapshot removal
- [ ] Bare-metal rebuild and restore runbook with offline media
- [ ] Quarterly timed restore test

## 11. References

- CISA #StopRansomware advisories (ESXiArgs recovery guidance and group-specific advisories)
- VMware vSphere Security Configuration Guide (Broadcom)
- VMware — ESXi ransomware hardening and execInstalledOnly documentation
- Microsoft Security Blog — CVE-2024-37085 abused by ransomware operators
- NIST SP 1800-25 and SP 1800-26 — Data Integrity: identifying, protecting, detecting, responding and recovering from ransomware
- NIST IR 8374 — Ransomware Risk Management: A Cybersecurity Framework Profile
- MITRE ATT&CK T1486, T1529, T1490
