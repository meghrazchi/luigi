# Race conditions / TOCTOU

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Application race condition / TOCTOU](../17-other/05-application-race-condition-toctou.md), [SUID / sudo privilege-escalation misconfiguration](06-suid-sudo-privilege-escalation-misconfiguration.md), [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-367 (Time-of-check Time-of-use Race Condition), CWE-362, CWE-59 (Link Following) / MITRE ATT&CK T1068 / CAPEC-29 (Leveraging Time-of-Check and Time-of-Use Race Conditions)

## 1. Summary

A time-of-check to time-of-use (TOCTOU) flaw lets an attacker change a resource between the moment a privileged program validates it and the moment it acts on it — classically swapping a checked file for a symlink before a privileged write. In the kernel, races such as Dirty COW and the Dirty Pipe class have delivered root by writing to read-only files. The control that matters most is **acting on the object you checked**: operate on file descriptors/handles instead of re-resolved paths, combined with the kernel's link protections and prompt kernel patching.

## 2. How the attack works

A time-of-check to time-of-use flaw exists when a program checks a condition (a file's permissions, a pointer's validity) and then acts on it, but an attacker changes the state in the gap between. A classic example is swapping a file for a symlink after the check but before the privileged write. Dirty COW was a famous kernel copy-on-write race used for privilege escalation.

The exploitable window is the gap between validating a resource and acting on it. Attackers widen that window deliberately — pinning the scheduler, using memory pressure, or filesystem tricks — so the swap (replacing a checked file with a symlink, or changing a mapping) reliably wins the race. Dirty COW abused a copy-on-write race to write to read-only files; later kernel races (such as the Dirty Pipe class) achieved similar privileged writes through different subsystems.

Two families matter for defenders:

- **User-space TOCTOU in privileged programs** (setuid binaries, root daemons, installers, Windows services) that check a path and later reopen it. Fixed by code changes and filesystem protections.
- **Kernel races** in memory management, pipes, filesystems or drivers. Fixed only by kernel patches; mitigated by reducing attack surface.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Attacker controls a path or shared state"] --> A2["Privileged program checks resource"]
  A2 --> A3["Attacker widens window - scheduling or memory pressure"]
  A3 --> A4["Swap resource - symlink, hardlink, remap"]
  A4 --> A5["Privileged program uses swapped resource"]
  A5 --> A6["Privileged write or read - escalation"]

  C1["Private tmp dirs, sticky dirs, PrivateTmp"] -.blocks.-> A1
  C2["fd-based check then act - fstat on opened fd"] -.blocks.-> A5
  C3["O_NOFOLLOW, openat2 RESOLVE flags"] -.blocks.-> A4
  C4["fs.protected_symlinks and hardlinks"] -.blocks.-> A4
  C5["Kernel patching for kernel races"] -.blocks.-> A6
  C6["TSan and CodeQL TOCTOU query in CI"] -.blocks.-> A2

  D1["Detect: auditd ANOM_LINK records"] -.observes.-> A4
  D2["Detect: watch rules on sensitive files"] -.observes.-> A6
```

## 4. Threat model

- **Preconditions:** A privileged process that checks then re-resolves a path an attacker can influence (world-writable directory, user-owned directory, shared temp); or a kernel with an unpatched race reachable by a local user; ability to run code locally and repeatedly retry.
- **Assets at risk / impact:** Overwrite of `/etc/shadow`, `/etc/passwd`, sudoers, cron files or binaries; reading secrets; root privilege escalation; corruption of system state.
- **Affected environments:** Linux/Unix setuid programs and root daemons, Windows services and installers (junction/symlink and oplock tricks), multi-user hosts, CI runners, containers sharing volumes with the host.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Open once, validate via `fstat` on the descriptor, act only via the descriptor | Prevent | P1 |
| Code | `O_NOFOLLOW`, `O_CREAT\|O_EXCL`, `openat2()` with `RESOLVE_NO_SYMLINKS` / `RESOLVE_BENEATH` | Prevent | P1 |
| Code | `mkstemp()` / `O_TMPFILE`, `renameat2(..., RENAME_NOREPLACE)` | Prevent | P2 |
| OS | `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_fifos=2`, `fs.protected_regular=2` | Prevent | P1 |
| Service | systemd `PrivateTmp=yes` | Prevent | P2 |
| Windows code | Operate on handles; `GetFileInformationByHandle`; never check-then-reopen | Prevent | P1 |
| Patch | Kernel updates for race CVEs | Prevent | P1 |
| CI | ThreadSanitizer, CodeQL `cpp/toctou-race-condition` | Prevent | P2 |
| Monitoring | auditd `ANOM_LINK`, file watch rules | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List setuid/setgid binaries and root-run services and identify which handle files in user-writable locations (`/tmp`, `/var/tmp`, home directories, shared volumes).
- Grep internal C/C++ code for check-then-use patterns: `access()` / `stat()` followed by `open()` on the same path, `chown`/`chmod` on paths instead of descriptors, predictable temp names.
- Check current values: `sysctl fs.protected_symlinks fs.protected_hardlinks fs.protected_regular fs.protected_fifos`.
- Map kernels to known race CVEs (Dirty COW CVE-2016-5195, Dirty Pipe CVE-2022-0847 and successors).
- On Windows, list services running as SYSTEM that write into user-writable directories (ProgramData subfolders, temp).

### Phase 2 — Implement

1. **Act on file descriptors, not path names.** Open once with `O_NOFOLLOW` (and `O_CREAT|O_EXCL` for new files), then use `fstat`/`fchmod`/`fchown` on the descriptor.

```c
int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
if (fd < 0) return -1;
struct stat st;
if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != expected_uid) {
    close(fd); return -1;          /* check the object we actually opened */
}
/* read/write via fd only; never re-open 'path' */
```

2. **Confine path resolution** with `openat2()` relative to a trusted directory descriptor:

```c
#include <linux/openat2.h>
#include <sys/syscall.h>
struct open_how how = {
    .flags   = O_RDONLY | O_CLOEXEC,
    .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
};
int fd = syscall(SYS_openat2, dirfd, relpath, &how, sizeof(how));
if (fd < 0) { /* EXDEV/ELOOP => path escaped or used a symlink: reject */ }
```

3. **Temporary files and atomic replace:** use `mkstemp()` or `O_TMPFILE` (then `linkat`) for temp files, and `renameat2(..., RENAME_NOREPLACE)` when a target must not already exist. In Python use `tempfile.mkstemp()` / `tempfile.NamedTemporaryFile()` and `os.open(path, os.O_NOFOLLOW | ...)`.
4. **Enable the kernel's link protections** and private temp directories:

```ini
# /etc/sysctl.d/60-fs-protections.conf
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
```

```ini
# service drop-in
[Service]
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/myapp
```

5. **Windows:** operate on handles — open with `CreateFile` (using `FILE_FLAG_OPEN_REPARSE_POINT` where appropriate to avoid following junctions), then validate with `GetFileInformationByHandle` / `GetFinalPathNameByHandle`. Never check a path and reopen it in a privileged service; write only to directories whose ACLs deny standard users.
6. **CI:** run ThreadSanitizer (`-fsanitize=thread`) on concurrent code, and enable static analysis that flags check-then-use, such as the CodeQL `cpp/toctou-race-condition` query.
7. **Patch kernels** promptly for race CVEs; use live patching where available.

### Phase 3 — Roll out

- **Pilot:** sysctl protections are default-on in most modern distros; verify on legacy images first, as a few old applications rely on following symlinks in sticky directories.
- **Broad:** push the sysctl drop-in fleet-wide; add `PrivateTmp=yes` service by service (it changes where the service sees `/tmp`).
- **Enforce:** make the CodeQL TOCTOU query blocking for new code in privileged components; require security review for any new setuid program or SYSTEM service.
- **Rollback:** revert the drop-in and `sysctl --system`; for `PrivateTmp`, remove the drop-in and restart the service.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Code audit of privileged programs | AppSec / component owners | L |
| fd-based refactor and openat2 adoption | Developers | M |
| sysctl and PrivateTmp rollout | SRE / OS engineering | S |
| TSan and CodeQL in CI | DevEx / AppSec | M |
| auditd ANOM_LINK alerting | Detection engineering | S |

## 7. Verification and testing

- `sysctl fs.protected_symlinks fs.protected_hardlinks fs.protected_regular fs.protected_fifos` returns `1 1 2 2`.
- CI shows TSan and CodeQL jobs passing with the TOCTOU query enabled.
- Unit tests for fixed code: create a fixture where the target path is a symlink (or is replaced between calls in a test harness) and assert the function refuses with `ELOOP`/`EXDEV` or a validation error rather than following it.
- `systemd-analyze security <unit>` confirms `PrivateTmp` for services.
- Confirm kernel patch level against race CVEs via your vulnerability scanner.
- Authorized, in-scope: a lab regression test that attempts the symlink swap against the fixed program and expects refusal.

## 8. Detection and monitoring

**Log sources:** auditd, EDR file telemetry, file-integrity monitoring (AIDE/Tripwire), Windows Sysmon (Event ID 11 file create).

**Key signals:** `ANOM_LINK` records (logged when the symlink/hardlink protections block a follow), unexpected writes to sensitive files by privileged processes, rapid repeated creation/deletion of links in `/tmp` by one user.

```text
# /etc/audit/rules.d/50-toctou.rules
-w /etc/shadow -p wa -k sensitive_write
-w /etc/passwd -p wa -k sensitive_write
-w /etc/sudoers -p wa -k sensitive_write
-w /etc/sudoers.d/ -p wa -k sensitive_write
# Alert condition (SIEM): any audit record type=ANOM_LINK
#   OR key=sensitive_write where exe not in approved admin tooling
```

**Expected false positives:** package managers and configuration management writing sensitive files; legacy applications that legitimately follow symlinks in sticky directories (each one should be fixed or excepted explicitly).

## 9. Incident response playbook

1. **Triage:** review the `ANOM_LINK` record (which user, which link, which privileged process); check whether the privileged write succeeded on any other attempt.
2. **Contain:** disable the affected setuid program (`chmod u-s`) or stop the vulnerable service; lock the offending user account.
3. **Eradicate:** compare sensitive files against FIM baselines and package manifests (`rpm -Va`, `debsums`); restore modified files; search for persistence (new users, sudoers entries, cron jobs).
4. **Recover:** deploy the fixed program or kernel patch; re-enable services; confirm sysctl protections.
5. **Lessons learned:** add a regression test for the race; add the code pattern to the CodeQL/semgrep ruleset; review similar programs.

## 10. Implementation checklist

- [ ] Inventory privileged programs that touch user-writable paths
- [ ] Refactor check-then-use code to fd/handle-based validation
- [ ] Use `O_NOFOLLOW` / `O_CREAT|O_EXCL` / `openat2()` RESOLVE flags
- [ ] Replace predictable temp files with `mkstemp()` / `O_TMPFILE`
- [ ] Deploy `fs.protected_*` sysctls fleet-wide
- [ ] Enable `PrivateTmp=yes` for services
- [ ] Windows services operate on handles and write only to admin-ACL'd paths
- [ ] TSan and CodeQL TOCTOU query running in CI
- [ ] Kernel patched for known race CVEs (Dirty COW, Dirty Pipe class)
- [ ] auditd watch rules and ANOM_LINK alerting live
- [ ] Regression tests for fixed races
- [ ] IR runbook for suspected privileged file tampering

## 11. References

- CWE-367 and CWE-59 entries (MITRE)
- Linux man pages: openat2(2), open(2), renameat2(2), mkstemp(3)
- Linux kernel documentation: `Documentation/admin-guide/sysctl/fs.rst` (protected_* settings)
- SEI CERT C Coding Standard rule FIO45-C (avoid TOCTOU race conditions while accessing files)
- CodeQL query help: `cpp/toctou-race-condition`
- CIS Linux Benchmarks (filesystem and sysctl sections)
