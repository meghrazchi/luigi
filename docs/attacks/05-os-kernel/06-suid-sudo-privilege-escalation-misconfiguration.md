# SUID / sudo privilege-escalation misconfiguration

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Race conditions / TOCTOU](02-race-conditions-toctou.md), [Container escape](07-container-escape.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** CWE-250 (Execution with Unnecessary Privileges), CWE-269 (Improper Privilege Management), CWE-426 (Untrusted Search Path) / MITRE ATT&CK T1548.001 (Setuid and Setgid), T1548.003 (Sudo and Sudo Caching)

## 1. Summary

A setuid binary runs with its owner's privileges (usually root), and sudo grants users the right to run commands as root. When a setuid program trusts attacker-controlled environment or paths, or a sudo rule allows a command that can spawn a shell, any local user can become root without exploiting a single memory bug. The control that matters most is **least privilege by configuration**: a minimal, baselined setuid inventory and tightly scoped sudo rules with full paths, no shell-capable commands, and `NOPASSWD` used sparingly.

## 2. How the attack works

A setuid binary runs with its file owner's privileges, often root. A misconfigured or exploitable setuid program, a writable path it trusts, or an overly permissive sudo rule lets an unprivileged user become root — without any memory-safety bug.

Classic vectors include setuid programs that honor attacker-controlled environment variables or `PATH`, spawn helper processes insecurely, or follow writable symlinks; public catalogues (such as GTFOBins) document how many ordinary binaries can be turned into a root shell when they are setuid or allowed under sudo. The flaw is configuration and misplaced trust rather than a coding error.

Common misconfiguration patterns defenders should look for:

- General-purpose binaries (interpreters, editors, pagers, archivers, `find`, `env`) granted via sudo or carrying the setuid bit.
- Sudo rules with wildcards or relative paths, or that run scripts in user-writable locations.
- Root-owned scripts or binaries in directories writable by non-root users, or called via relative path.
- `env_keep` preserving variables such as `LD_PRELOAD`, `LD_LIBRARY_PATH` or `PYTHONPATH`.
- User-writable filesystems mounted without `nosuid`.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Local unprivileged user"] --> A2["Enumerate setuid files and sudo -l"]
  A2 --> A3["Find shell-capable or path-trusting entry"]
  A3 --> A4["Influence env, PATH or writable file"]
  A4 --> A5["Privileged program runs attacker choice"]
  A5 --> A6["Root shell"]

  C1["Minimal setuid baseline, file capabilities"] -.blocks.-> A3
  C2["Sudo rules with full paths, no shell-capable cmds"] -.blocks.-> A3
  C3["env_reset, secure_path, no LD_ env_keep"] -.blocks.-> A4
  C4["nosuid on writable mounts, root-owned paths"] -.blocks.-> A4
  C5["Sudo noexec, sudoedit, privilege drop in code"] -.blocks.-> A5

  D1["Detect: sudo log, command not allowed"] -.observes.-> A2
  D2["Detect: auditd euid=0 with uid not 0"] -.observes.-> A5
  D3["Detect: AIDE new SUID file"] -.observes.-> A6
```

## 4. Threat model

- **Preconditions:** A local account (or code execution as a service user); a setuid/setgid binary or sudo rule that can be steered into running attacker-chosen code; writable files or directories in a privileged execution path.
- **Assets at risk / impact:** Root on the host; access to all data, credentials and keys; persistence; lateral movement via harvested secrets; container escape if the host is a node.
- **Affected environments:** Linux and Unix servers and workstations, jump hosts and shared shell hosts, CI runners, container images that ship setuid binaries, macOS (sudo).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Filesystem | Baseline setuid/setgid inventory; remove unneeded bits; use file capabilities | Prevent | P1 |
| Filesystem | `nosuid,nodev` (and `noexec` where practical) on `/tmp`, `/var/tmp`, `/home`, `/dev/shm`, removable media | Prevent | P1 |
| sudo | Full command paths, no wildcards, no shell-capable commands, `sudoedit` for file edits | Prevent | P1 |
| sudo | `env_reset`, `secure_path`, `use_pty`, `noexec`, I/O logging | Prevent/Detect | P1 |
| Code | Drop privileges early, clear environment, absolute helper paths | Prevent | P2 |
| Containers | Run as non-root with `allowPrivilegeEscalation: false` / `no-new-privileges` | Prevent | P2 |
| Identity | Central sudo policy (LDAP/SSSD or config management); periodic access review | Prevent | P2 |
| Monitoring | auditd setuid exec and permission-change rules; FIM for new SUID files; sudo logs | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory setuid/setgid files and compare against the distribution's default package list:

```bash
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%m %u %g %p\n' 2>/dev/null \
  | sort > /var/lib/baseline/suid-$(hostname)-$(date +%F).txt
# Which package owns each? Unowned results deserve scrutiny
#   rpm -qf <file>   or   dpkg -S <file>
```

- Dump effective sudo policy for each user/group (`sudo -l -U <user>`), and grep `/etc/sudoers` and `/etc/sudoers.d/` for `NOPASSWD`, `ALL`, wildcards (`*`), relative paths, and `env_keep`.
- Check mount options: `findmnt -no TARGET,OPTIONS /tmp /var/tmp /home /dev/shm`.
- Find writable paths in privileged execution: root-owned scripts referenced by sudo/cron/systemd that are group/world-writable, or in writable directories.

### Phase 2 — Implement

1. **Shrink the setuid set.** Remove the bit (`chmod u-s`) where it isn't needed, or replace it with a narrow file capability (`setcap cap_net_raw+ep /usr/bin/ping`). Record the approved list as a baseline.
2. **Mount hardening** in `/etc/fstab`:

```text
tmpfs  /tmp      tmpfs  defaults,nosuid,nodev,noexec  0 0
tmpfs  /dev/shm  tmpfs  defaults,nosuid,nodev,noexec  0 0
/dev/mapper/vg-home  /home     ext4  defaults,nosuid,nodev  0 2
/dev/mapper/vg-vtmp  /var/tmp  ext4  defaults,nosuid,nodev,noexec  0 2
```

3. **Sudo rules:** full command paths and no wildcards; `sudoedit` instead of granting editors; never NOPASSWD for interpreters, editors, pagers or anything that can spawn a shell. Always validate with `visudo -c`.

```text
# /etc/sudoers.d/10-hardening   (edit with: visudo -f /etc/sudoers.d/10-hardening)
Defaults  env_reset, use_pty, !visiblepw
Defaults  secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
Defaults  logfile="/var/log/sudo.log", log_input, log_output
Defaults  noexec                       # block exec() from allowed commands
%webops   ALL=(root) /usr/bin/systemctl restart nginx.service
%webadm   ALL=(root) sudoedit /etc/nginx/nginx.conf
```

4. **Privileged program code:** drop privileges early (`setresuid`/`setresgid`), clear the environment (`clearenv()`, `secure_getenv()`), call helpers by absolute path, and open files with the caller's privileges.

```c
/* At start of a setuid helper that needs root only briefly */
if (clearenv() != 0) abort();
setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
/* ... perform the one privileged operation ... */
gid_t g = getgid(); uid_t u = getuid();
if (setresgid(g, g, g) != 0 || setresuid(u, u, u) != 0) abort();
if (setresuid(-1, 0, -1) == 0) abort();   /* verify privileges cannot be regained */
```

5. **Script hygiene:** scripts invoked via sudo, cron or systemd as root must be root-owned, mode `0755` or stricter, in root-owned directories, and must use absolute paths.
6. **Containers:** strip setuid binaries from images where possible, run as non-root and set `allowPrivilegeEscalation: false` (sets `no_new_privs`, neutralizing setuid inside the container).

### Phase 3 — Roll out

- **Pilot:** apply sudo hardening and mount options to a test group; `noexec` in sudo breaks commands that legitimately exec children (for example some package managers) — scope per rule with `EXEC:` tags where required.
- **Broad:** manage sudoers centrally through config management; deploy setuid removals through image builds rather than ad-hoc `chmod` (package updates may restore bits — use `dpkg-statoverride` or post-install hooks).
- **Enforce:** CI check on golden images fails on any setuid file not in the baseline; quarterly sudo access review.
- **Rollback:** keep previous sudoers files in version control; revert mount options by editing fstab and `mount -o remount`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Setuid inventory and baseline | OS engineering | S |
| Sudo policy redesign and review | IAM / platform team with service owners | M |
| Mount option hardening | OS engineering | S |
| Fixing in-house privileged programs | Developers / AppSec | M |
| auditd, FIM and sudo log alerting | Detection engineering | S |

## 7. Verification and testing

- `visudo -c` passes; `sudo -l -U <user>` shows only the intended commands for sampled users.
- Diff the current SUID inventory against the baseline (no unexpected additions).
- `findmnt` shows `nosuid,nodev` on the targeted mounts.
- Run a CIS benchmark (OpenSCAP or Lynis) to check sudo settings (`use_pty`, `logfile`) and mount options.
- Unit tests for privileged helpers: with a hostile `PATH`/`LD_PRELOAD` in the test environment, the helper ignores them and drops privileges (check `getresuid` after drop).
- Authorized, in-scope: run a local privilege-escalation audit script on lab copies of golden images and remediate findings.

## 8. Detection and monitoring

**Log sources:** auditd, sudo logfile and I/O logs, auth.log/journald, FIM (AIDE/Tripwire), EDR.

```text
# /etc/audit/rules.d/40-privesc.rules
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k setuid
-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k setuid
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
```

**Key signals:** new SUID files (AIDE/Tripwire), sudo "command not allowed" or repeated authentication failures, setuid executions of unusual binaries, shells spawned with euid 0 whose parent is a non-shell program allowed via sudo, edits to sudoers outside change windows.

**Expected false positives:** legitimate `passwd`, `su`, `sudo`, `pkexec` and `mount` executions (filter on known binaries and correlate with parent process); package updates touching setuid files.

## 9. Incident response playbook

1. **Triage:** review sudo I/O logs and auditd `setuid` records for the user; determine which binary or rule was abused.
2. **Contain:** lock the account; remove the abused sudo rule or setuid bit immediately; isolate the host if root was obtained.
3. **Eradicate:** check for persistence (new users, SSH keys in `/root/.ssh`, sudoers changes, cron/systemd units, new SUID files); rebuild if root activity cannot be fully scoped.
4. **Recover:** restore hardened sudoers and setuid baseline from version control; rotate credentials accessible as root on the host.
5. **Lessons learned:** add the abused binary to a deny-review list for sudo rules; extend the CI image check; review similar rules fleet-wide.

## 10. Implementation checklist

- [ ] Setuid/setgid inventory collected and baseline approved
- [ ] Unneeded setuid bits removed or replaced with file capabilities
- [ ] `nosuid,nodev` (and `noexec` where practical) on writable and removable mounts
- [ ] Sudo rules use full paths, no wildcards, no shell-capable commands
- [ ] `sudoedit` used for file editing grants
- [ ] `env_reset`, `secure_path`, `use_pty`, logging and `noexec` defaults set
- [ ] `visudo -c` enforced in config management pipeline
- [ ] Privileged programs drop privileges and sanitize environment
- [ ] Containers run non-root with `allowPrivilegeEscalation: false`
- [ ] auditd setuid/perm_mod/sudoers rules deployed
- [ ] FIM alerts on new SUID files
- [ ] Quarterly sudo access review scheduled

## 11. References

- sudoers(5) and sudo(8) man pages; visudo(8)
- CIS Benchmarks for Linux distributions (sections on sudo and filesystem mount options)
- SEI CERT C Coding Standard: POS36-C (observe correct revocation order while relinquishing privileges), POS37-C (ensure privilege relinquishment is successful)
- capabilities(7) and setcap(8) man pages
- Linux kernel documentation: "No New Privileges Flag"
- MITRE ATT&CK T1548.001, T1548.003
