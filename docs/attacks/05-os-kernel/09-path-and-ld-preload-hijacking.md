# PATH and LD_PRELOAD hijacking

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [DLL search-order hijacking and side-loading](../05-os-kernel/08-dll-search-order-hijacking-and-side-loading.md), [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Scheduled task and cron abuse](../05-os-kernel/12-scheduled-task-and-cron-abuse.md), [Rootkit](../11-malware-endpoint/04-rootkit.md), [Runtime tampering and hooking](../20-mobile/09-runtime-tampering-and-hooking.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md)
> **Standards:** CWE-426 / CWE-427 / MITRE ATT&CK T1574.006, T1574.007 / CAPEC-13

## 1. Summary

PATH hijacking and dynamic-linker hijacking (`LD_PRELOAD`, `/etc/ld.so.preload`, `LD_LIBRARY_PATH`, and macOS `DYLD_INSERT_LIBRARIES`) abuse how Unix-like systems find programs and shared libraries. If a privileged script calls a command by bare name with an attacker-influenced `PATH`, or a process loads an attacker library through the dynamic linker, attacker code runs with that process's privileges; preload files are also a classic userland-rootkit persistence and hiding technique. The control that matters most is never letting untrusted users influence the search path of privileged code: absolute paths and a fixed `PATH` in scripts, `sudo` with `env_reset` and `secure_path`, no writable directories in root's `PATH`, and integrity monitoring of `/etc/ld.so.preload` and linker configuration.

## 2. How the attack works

The shell resolves a bare command name by walking `PATH` left to right. The dynamic linker (`ld.so`) loads libraries listed in `LD_PRELOAD` and `/etc/ld.so.preload` before all others, and searches `LD_LIBRARY_PATH`, `DT_RPATH`/`DT_RUNPATH`, the `ld.so.cache` and default directories for dependencies.

In depth:
- **PATH interception.** A root cron job or setuid wrapper runs `tar` or `service` by name. If its `PATH` includes a writable directory, the current directory (`.` or an empty entry), or a user-controlled value, a planted program with the same name runs as root.
- **LD_PRELOAD via environment.** Any process the attacker starts can be given a preload library. That is not escalation by itself, but it becomes one when privileged tools preserve the environment, for example `sudo` configured with `env_keep += LD_PRELOAD`, or wrappers that `exec` with the caller's environment.
- **Secure-execution mode.** For setuid/setgid binaries and file-capability binaries, glibc sets `AT_SECURE` and ignores `LD_LIBRARY_PATH` and preload entries containing slashes, and only preloads libraries from standard directories that are themselves setuid. This is why misconfiguration, not the default, is usually the root cause.
- **/etc/ld.so.preload persistence.** A root-level attacker writes a library path to this file so every dynamically linked process loads it. Userland rootkits use this to hook `readdir`, `open` or `pam` functions, hiding files and processes or capturing credentials.
- **Insecure RPATH/RUNPATH.** Binaries built with relative or world-writable `RPATH`/`RUNPATH` entries (for example `.` or `/tmp/build`) let anyone who can write there supply libraries.
- **macOS.** `DYLD_INSERT_LIBRARIES` is the counterpart; System Integrity Protection and the hardened runtime ignore it for protected and hardened binaries unless the `com.apple.security.cs.allow-dyld-environment-variables` entitlement is set.

Why it matters: these techniques turn small configuration mistakes in scripts and sudo rules into root execution, and preload-based rootkits can blind on-host investigation.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Local attacker with low privileges"] --> B["Plants binary in writable PATH dir or sets LD_PRELOAD"]
    B --> C["Privileged script, cron job or sudo rule runs"]
    C --> D["Bare command name or preserved env resolves to attacker code"]
    D --> E["Attacker code runs as root"]
    E --> F["Writes /etc/ld.so.preload for persistence and hiding"]
    W["No writable dirs or dot in privileged PATH"] -.blocks.-> B
    S["sudo env_reset and secure_path"] -.blocks.-> C
    P["Absolute paths and fixed PATH in scripts"] -.blocks.-> D
    G["glibc secure-execution for setuid"] -.blocks.-> D
    I["File integrity and auditd on linker config"] -.blocks.-> F
    E --> D1["EDR alert: process with LD_PRELOAD in env"]
    F --> D2["auditd ld_preload key fires"]
```

## 4. Threat model

- **Preconditions:** a privileged process that resolves commands or libraries through an attacker-influenced search path or environment; write access to a directory on that path, or the ability to set the environment of the privileged process.
- **Assets at risk / impact:** root or service-account execution, persistent system-wide code injection, credential capture (hooked PAM/SSH), concealment of malware from `ps`, `ls` and some agents.
- **Affected environments:** Linux and other glibc/musl systems, BSDs, macOS (`DYLD_*`); cron jobs, init scripts, CI runners, sudoers rules, setuid wrappers, container entrypoints, applications built with insecure `RPATH`.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code/scripts | Absolute paths and explicit `PATH=` in privileged scripts, cron and units | Prevent | P1 |
| sudo | `Defaults env_reset`, `secure_path`; never `env_keep` for `LD_*` | Prevent | P1 |
| OS | No `.`, empty entries or user-writable dirs in root and service `PATH` | Prevent | P1 |
| Build | No relative or writable `RPATH`/`RUNPATH`; use `$ORIGIN` only with protected dirs | Prevent | P2 |
| OS | Root-owned, `0644` `/etc/ld.so.preload` (ideally absent) and `/etc/ld.so.conf.d` | Prevent | P1 |
| macOS | SIP enabled; hardened runtime without DYLD env entitlement | Prevent | P2 |
| Monitoring | auditd/FIM on linker config; EDR on `LD_PRELOAD` in process env | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Review `sudo -l` output and `/etc/sudoers*` for `!env_reset`, `env_keep` containing `LD_` or `PATH`, `SETENV` tags, and missing `secure_path`.
- Inspect `PATH` for root, cron (`/etc/crontab`, `/etc/cron.d/*` `PATH=` lines), systemd units (`Environment=PATH=`) and CI runners.
- Find world-writable directories on those paths and any `.` or empty entry.
- Check `/etc/ld.so.preload` (should normally not exist) and `/etc/ld.so.conf.d/*` ownership and contents.
- Scan binaries for risky `RPATH`/`RUNPATH`.

```bash
sudo -i printenv PATH | tr ':' '\n' | while IFS= read -r d; do
  if [ -z "$d" ] || [ "$d" = "." ]; then echo "UNSAFE ENTRY: '$d'"; continue; fi
  find "$d" -maxdepth 0 -perm -o+w -print 2>/dev/null
done
ls -l /etc/ld.so.preload 2>/dev/null && cat /etc/ld.so.preload
find /usr /opt -type f -perm -u+x -exec readelf -d {} + 2>/dev/null \
  | grep -E 'R(UN)?PATH' | grep -vE '\[(/usr|/lib|\$ORIGIN)' | sort -u
```

### Phase 2 — Implement

1. **Harden sudo.**

```text
# /etc/sudoers.d/00-hardening  (edit with visudo -f)
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults !env_editor
# Never: Defaults env_keep += "LD_PRELOAD LD_LIBRARY_PATH PATH"
```

2. **Fix privileged scripts and jobs:** set a known `PATH` at the top, call binaries by absolute path, and unset dangerous variables.

```bash
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset LD_PRELOAD LD_LIBRARY_PATH
/usr/bin/tar -czf /var/backups/app.tgz /srv/app
```

3. **Cron and systemd.** Put `PATH=/usr/sbin:/usr/bin:/sbin:/bin` at the top of system crontabs; in units, use absolute `ExecStart=` paths and avoid inheriting user environments.
4. **Lock down linker configuration.**

```bash
chown root:root /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.cache
chmod 0644 /etc/ld.so.conf /etc/ld.so.cache
chmod 0755 /etc/ld.so.conf.d
[ -e /etc/ld.so.preload ] && chown root:root /etc/ld.so.preload && chmod 0644 /etc/ld.so.preload
```

5. **Build hygiene.** Remove relative or temporary `RPATH`s (CMake: set `CMAKE_SKIP_INSTALL_RPATH` or a controlled `INSTALL_RPATH`; `patchelf --remove-rpath` for third-party builds) and prefer `RUNPATH` with `$ORIGIN` only for root-owned install trees.
6. **Container entrypoints.** Use exec-form entrypoints with absolute paths, a read-only root filesystem and a non-root user so planted binaries cannot be written to `PATH`.
7. **macOS.** Keep SIP enabled (`csrutil status`), sign in-house apps with the hardened runtime, and do not grant `allow-dyld-environment-variables` or `disable-library-validation` unless strictly required.

### Phase 3 — Roll out

- **Pilot:** apply the sudoers baseline and script fixes on a set of non-production hosts; run regression of admin runbooks and backup jobs.
- **Broad:** push via configuration management (Ansible, Puppet, Chef); add the auditd rules fleet-wide.
- **Enforce:** CIS-style compliance scans fail hosts with unsafe root `PATH`, sudo `env_keep` of `LD_*`, or unexpected `/etc/ld.so.preload`.
- **Compatibility risks:** some legacy tools rely on `LD_LIBRARY_PATH` under sudo (for example vendor database clients); provide wrapper scripts with fixed paths instead. Removing `RPATH` can break applications that load bundled libraries. **Rollback:** sudoers drop-in files can be removed individually; keep previous script versions in version control.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| sudoers baseline and review | Linux platform team | S |
| Fix cron, systemd and admin scripts | System administrators / SRE | M |
| RPATH cleanup in builds | Build / DevOps | M |
| Linker config permissions and FIM | Platform security | S |
| Detections and EDR rules | SOC / detection engineering | S |

## 7. Verification and testing

- **sudo:** `sudo -V` (as root) lists `env_reset` and the sanitized variable list; `sudo env | grep -E '^(LD_|PATH=)'` shows only `secure_path`.
- **PATH audit:** the Phase 1 script reports no unsafe entries or writable directories.
- **Secure execution:** confirm that setuid binaries ignore `LD_LIBRARY_PATH` (glibc `AT_SECURE`) as part of an authorized baseline test with a benign library on a lab host.
- **Linker config:** `/etc/ld.so.preload` absent or contains only approved, documented entries; FIM baseline matches.
- **CI:** a build-check fails if `readelf -d` shows `RPATH`/`RUNPATH` outside approved prefixes.

## 8. Detection and monitoring

**Log sources:** auditd, file integrity monitoring (AIDE, Wazuh, Tripwire), EDR process telemetry with environment variables, sudo logs (`/var/log/secure`, `/var/log/auth.log`, sudo I/O logs).

**Key signals:** writes to `/etc/ld.so.preload` or `/etc/ld.so.conf.d`, processes started with `LD_PRELOAD` set (especially root processes or `sshd` children), executables created in directories on root's `PATH`, sudo invocations with `SETENV` or changed `PATH`.

```bash
# /etc/audit/rules.d/60-linker-hijack.rules
-w /etc/ld.so.preload -p wa -k ld_preload
-w /etc/ld.so.conf -p wa -k ld_config
-w /etc/ld.so.conf.d/ -p wa -k ld_config
-w /etc/sudoers -p wa -k sudoers_change
-w /etc/sudoers.d/ -p wa -k sudoers_change
-w /usr/local/bin/ -p wa -k path_dir_write
-w /usr/local/sbin/ -p wa -k path_dir_write
```

**Expected false positives:** package installs and updates touching linker config or `/usr/local/bin`; legitimate preload libraries (some memory allocators, profilers, monitoring agents). Maintain an allowlist of approved preload paths.

## 9. Incident response playbook

1. **Triage:** confirm the change (preload file content, planted binary, modified sudoers); record hashes, timestamps and the writing process from audit logs.
2. **Contain:** isolate the host; note that tools on the host may be hooked, so collect evidence with statically linked tools or from a mounted image.
3. **Scope:** check other hosts for the same preload entry, library hash or planted binary names; review sudo logs for the attacker's commands.
4. **Eradicate:** remove the preload entry and library, restore linker config and sudoers from a known-good baseline, fix the script or sudo rule that allowed it.
5. **Recover:** rebuild the host from a trusted image if a root-level preload rootkit was present; rotate credentials captured through hooked PAM or SSH.
6. **Lessons learned:** add the misconfiguration to compliance scans and expand FIM coverage.

## 10. Implementation checklist

- [ ] sudoers uses `env_reset` and `secure_path`; no `env_keep` of `LD_*` or `PATH`
- [ ] `SETENV` tags removed or justified
- [ ] Root, cron and service `PATH` contain no `.`, empty or writable entries
- [ ] Privileged scripts set `PATH` and use absolute command paths
- [ ] `/etc/ld.so.preload` absent or approved and root-owned `0644`
- [ ] `/etc/ld.so.conf.d` root-owned and monitored
- [ ] No relative or writable `RPATH`/`RUNPATH` in shipped binaries
- [ ] Containers run non-root with read-only root filesystem
- [ ] macOS SIP enabled; hardened runtime without DYLD env entitlement
- [ ] auditd/FIM rules for linker config, sudoers and `PATH` directories
- [ ] EDR alert for root processes with `LD_PRELOAD` set
- [ ] IR playbook uses trusted tools when preload hooking is suspected

## 11. References

- Linux man pages — `ld.so(8)`, `sudoers(5)`, `execve(2)` (secure-execution mode, `AT_SECURE`)
- CIS Benchmarks for Linux distributions — sudo and root `PATH` integrity sections
- MITRE ATT&CK T1574.006 Dynamic Linker Hijacking and T1574.007 Path Interception by PATH Environment Variable
- MITRE CWE-426 Untrusted Search Path and CWE-427 Uncontrolled Search Path Element
- Apple Developer documentation — Hardened Runtime and System Integrity Protection
- Red Hat and Ubuntu security guides — Linux audit (auditd) configuration
