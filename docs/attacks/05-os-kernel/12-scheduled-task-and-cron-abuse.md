# Scheduled task and cron abuse

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Writable service binaries and unquoted service paths](../05-os-kernel/14-writable-service-binaries-and-unquoted-service-paths.md), [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [UAC bypass](../05-os-kernel/11-uac-bypass.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Living off the land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md)
> **Standards:** CWE-732 Incorrect Permission Assignment for Critical Resource / CWE-269 Improper Privilege Management / MITRE ATT&CK T1053 Scheduled Task/Job (T1053.003 Cron, T1053.005 Scheduled Task) / CAPEC-478

## 1. Summary

Scheduled task and cron abuse covers two related problems: an attacker creating a new scheduled job to persist or run code as a privileged account, and an attacker tampering with the target of an existing privileged job (a writable script, a writable binary, or a writable directory on the job's path) so that the scheduler runs attacker code at elevated privilege. The controls that matter most are tight file-system permissions on every scheduled job's definition and its target, least-privilege run-as accounts, and change monitoring on the scheduler's own stores so new or altered jobs are caught quickly.

## 2. How the attack works

Scheduling subsystems — Windows Task Scheduler and the Unix cron / `at` / `systemd` timer family — run programs automatically, often as a privileged account (SYSTEM or root) and often on a timer the attacker does not have to trigger interactively. They are abused both for privilege escalation and for persistence.

In depth:
- **Writable job target (privilege escalation).** A cron entry owned by root, or a Windows task running as SYSTEM, invokes a script or binary that a lower-privileged user can modify. Editing that target means the next run executes the attacker's code as root/SYSTEM. The same happens when the job's directory, or a directory earlier on its `PATH`, is world-writable.
- **New job creation (persistence / escalation).** An attacker with sufficient rights writes a new crontab entry, drops a file in `/etc/cron.d`, `/etc/cron.daily`, a user crontab, a `systemd` timer unit, or registers a Task Scheduler job that runs their payload on logon, boot, or a schedule.
- **Weak permissions on the store.** World-writable `/etc/cron.*`, a user-writable `systemd` unit directory, or a Task Scheduler job file/registry key with loose ACLs lets a low-privileged user alter what a privileged job does.
- **Why it matters.** Scheduling is a top persistence and escalation mechanism precisely because it is legitimate, runs automatically, and often runs as the most privileged account. It survives reboots and user logoff, and blends in with normal administration.

Common root causes: scripts and binaries run by root/SYSTEM that are writable by others, world-writable cron/timer directories, overly broad run-as accounts, and no monitoring of scheduler changes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Low-privileged attacker on host"] --> B["Find writable job target or writable schedule store"]
    B --> C["Modify script or add new job"]
    C --> D["Scheduler runs target on timer or trigger"]
    D --> E["Code executes as root or SYSTEM"]
    E --> F["Persistence and privilege escalation"]
    P1["Least-privilege run-as account"] -.blocks.-> E
    P2["Harden permissions on jobs and targets"] -.blocks.-> B
    P3["Restrict who may create jobs"] -.blocks.-> C
    D1["FIM alerts on scheduler store change"] -.detects.-> C
    D2["Audit log of new or modified jobs"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** the attacker has a foothold as a non-privileged user and can either write to a file or directory used by a privileged scheduled job, or has rights to create a new job; a scheduling service is enabled and runs jobs with higher privilege.
- **Assets at risk / impact:** execution as root/SYSTEM, durable persistence across reboots and logoffs, and a reliable re-entry point that survives credential resets.
- **Affected environments:** Linux/Unix (cron, `at`, `systemd` timers), Windows (Task Scheduler, legacy `at`), and container hosts; especially shared multi-user servers and build/CI hosts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| File system | Correct ownership/permissions on job files and their targets | Prevent | P1 |
| Identity | Run jobs under least-privilege, dedicated accounts | Prevent | P1 |
| Authorization | Restrict who may create cron/tasks (cron.allow, task rights) | Prevent | P2 |
| Hardening | Absolute paths and pinned binaries in job definitions | Prevent | P2 |
| Integrity | File-integrity monitoring on all scheduler stores | Detect | P1 |
| Monitoring | Audit new/modified scheduled jobs | Detect | P1 |
| Response | Remove rogue jobs and rebuild on confirmed abuse | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate every scheduled job and its run-as account and target. Linux: list `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}`, per-user crontabs (`crontab -l` per user), and `systemctl list-timers`. Windows: `schtasks /query /fo LIST /v` or `Get-ScheduledTask`.
- For each privileged job, check permissions on the target script/binary and on every directory in its path for write access by non-privileged users.
- Review who is allowed to create jobs (`/etc/cron.allow`, `/etc/cron.deny`; Windows task-creation rights) and the ACLs on the scheduler stores.

### Phase 2 — Implement

1. **Fix permissions on jobs and targets.** Scheduler stores and privileged targets should be owned by root/administrators and not writable by others.

```bash
# Lock down cron stores and a root-run target script
chown root:root /etc/crontab
chown -R root:root /etc/cron.d
chmod 600 /etc/crontab
chmod 700 /etc/cron.d
chown root:root /opt/jobs/backup.sh
chmod 744 /opt/jobs/backup.sh   # root writes, others only read/execute
```

2. **Use least-privilege run-as accounts.** Run each job as a dedicated service account with only the rights it needs, not root/SYSTEM, unless strictly required.

3. **Pin absolute paths.** In cron and `systemd` units set an explicit, minimal `PATH` and reference binaries by absolute path so a writable directory earlier on the path cannot hijack the job.

```ini
# /etc/systemd/system/report.service hardening (triggered by report.timer)
[Service]
Type=oneshot
User=svc-report
ExecStart=/usr/local/bin/report --once
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/report
```

4. **Restrict job creation.** On Linux use `cron.allow` as an allowlist; on Windows limit task-creation rights and require tasks to run from protected paths.

```bash
# Allowlist: only these users may use cron; everyone else denied
printf 'root\nsvc-backup\n' > /etc/cron.allow
rm -f /etc/cron.deny
chmod 644 /etc/cron.allow
```

5. **Harden Windows tasks.** Create tasks that run from `%ProgramFiles%` or another admin-only path, run as a managed service account, and ensure the task action binary is not user-writable.

```powershell
$p = New-ScheduledTaskPrincipal -UserId 'NT SERVICE\svc-report' -LogonType Password
$a = New-ScheduledTaskAction -Execute 'C:\Program Files\Report\report.exe'
Register-ScheduledTask -TaskName 'Report' -Action $a -Principal $p
```

6. **Enable integrity monitoring and auditing.** Add all scheduler stores to the file-integrity monitoring baseline and enable audit of task/cron changes.

### Phase 3 — Roll out

- **Pilot:** apply permission and run-as changes to a small server group; confirm jobs still execute successfully and on time.
- **Broad:** push the hardened baseline and FIM rules fleet-wide; convert root-run jobs to dedicated accounts in waves.
- **Enforce:** block drift with configuration management; review job inventories quarterly. **Compatibility risks:** a job that relied on root or on a mutable path may fail under least privilege — fix by granting the specific capability or path, not by reverting to root. **Rollback:** keep the previous unit/crontab and permission state under version control for quick restore.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Job inventory and permission audit | System administrators | M |
| Run-as least-privilege migration | Platform / app owners | L |
| Job-creation restriction (allowlist/ACL) | Platform engineering | S |
| FIM + audit on scheduler stores | Security operations | M |
| Detection engineering | SOC | S |

## 7. Verification and testing

- Re-run the inventory and confirm no privileged job references a target or path directory writable by non-privileged users.
- Confirm `/etc/cron.allow` exists and limits cron to approved users; confirm Windows task actions resolve to admin-only paths.
- Validate that `systemd` hardening directives (`NoNewPrivileges`, `ProtectSystem`) are applied with `systemd-analyze security <unit>`.
- Verify FIM fires on an authorized test change to a cron/timer/Task store.
- Functional check: confirm all production jobs still complete after the run-as and permission changes.

## 8. Detection and monitoring

**Log sources:** Linux `auditd` and cron/syslog, `systemd` journal, file-integrity monitoring; Windows Security log (4698 task created, 4702 updated, 4699 deleted) and Sysmon.

**Key signals:**
- New or modified cron entries, `systemd` timers/units, or Task Scheduler jobs, especially outside change windows.
- Privileged jobs invoking shells, script hosts, or binaries from unusual paths.
- Writes to scheduler stores by non-administrative users.

```
# auditd rules: watch cron and systemd scheduling stores for changes
-w /etc/crontab -p wa -k sched_abuse
-w /etc/cron.d -p wa -k sched_abuse
-w /etc/systemd/system -p wa -k sched_abuse
-w /var/spool/cron -p wa -k sched_abuse
```

**Expected false positives:** legitimate deployments, package installs, and admin maintenance create/modify jobs; correlate with change tickets and known automation accounts.

## 9. Incident response playbook

1. **Triage:** identify the rogue or tampered job, its run-as account, target, and trigger; capture the job definition and target file hashes.
2. **Contain:** disable the job and isolate the host; preserve `auditd`/Security logs and the scheduler store.
3. **Eradicate:** remove the malicious job and payload, restore the legitimate target from a known-good copy, and fix the permission that allowed the write.
4. **Recover:** rebuild if the attacker ran code as root/SYSTEM; restore hardened job definitions from version control.
5. **Rotate secrets:** reset credentials cached or usable from the host and any service-account passwords the job used.
6. **Lessons learned:** add the affected store to FIM if missing, tighten job-creation rights, and confirm no other job shares the same weak pattern.

## 10. Implementation checklist

- [ ] Full inventory of cron, `systemd` timers, `at`, and Task Scheduler jobs with run-as accounts
- [ ] No privileged job target (or path directory) is writable by non-privileged users
- [ ] Scheduler stores owned by root/administrators with tight permissions
- [ ] Jobs run under least-privilege dedicated accounts, not root/SYSTEM unless required
- [ ] Absolute paths and minimal `PATH` in all job definitions
- [ ] `systemd` hardening (`NoNewPrivileges`, `ProtectSystem`) on timer-run services
- [ ] `cron.allow` allowlist and restricted Windows task-creation rights
- [ ] File-integrity monitoring on all scheduler stores
- [ ] Audit alerts on new/modified/deleted scheduled jobs (4698/4702/4699, auditd)
- [ ] IR playbook covers rogue-job removal and credential rotation
- [ ] Quarterly review of the scheduled-job inventory

## 11. References

- Microsoft Docs — Task Scheduler security and task-creation permissions
- man pages — crontab(5), cron(8), systemd.timer(5), systemd.exec(5)
- MITRE ATT&CK — T1053 Scheduled Task/Job (.003 Cron, .005 Scheduled Task)
- CIS Distribution Independent Linux Benchmark — cron and at configuration section
- CIS Microsoft Windows Benchmark — Scheduled Tasks auditing section
- NIST SP 800-53 Rev. 5 — CM-5 Access Restrictions for Change, AU-2 Event Logging
