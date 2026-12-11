# OS command injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Server-side template injection (SSTI)](../08-web-application/16-server-side-template-injection-ssti.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Container escape](../14-cloud-container/05-container-escape.md)
> **Standards:** CWE-78 / CAPEC-88 / MITRE ATT&CK T1190, T1059 / OWASP Top 10 2021 A03 Injection

## 1. Summary

OS command injection happens when user input reaches a shell command, so shell metacharacters let an attacker run arbitrary commands with the web process's privileges. It usually means immediate remote code execution and is often the first step to full server compromise. The most important control is never invoking a shell with user input. Use native library APIs, or pass a fixed argv array with no shell, and back that with allowlist validation and a sandboxed, unprivileged runtime.

## 2. How the attack works

User input is passed into a shell command, so shell metacharacters (`;`, `|`, backticks) let the attacker run arbitrary commands on the host.

For example, a field used to build a `ping <host>` command can carry a command separator followed by a second command. That gives code execution with the web process's privileges, often the first step to a reverse shell and full server compromise.

Risky APIs include those that go through `/bin/sh -c` or `cmd.exe /c`: Python `os.system`, `subprocess.*(shell=True)`, PHP `exec`/`system`/`shell_exec`/`passthru`/backticks, Node `child_process.exec`, Ruby backticks/`system(string)`, Java `Runtime.exec(String)` when it wraps a shell, and Perl `open` with pipes. Argument injection is a related risk: even without a shell, a user value that starts with `-` can be read as an option by the target program.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends crafted input field"] --> B["App builds command string"]
    B --> C["Shell parses metacharacters"]
    C --> D["Extra command runs as web user"]
    D --> E["Recon, reverse shell, persistence"]
    E --> F["Privilege escalation and lateral movement"]
    S1["Strict allowlist validation of input"] -.blocks.-> B
    S2["Native library or argv array with no shell, -- separator"] -.blocks.-> C
    S3["Unprivileged user, NoNewPrivileges, read-only FS, dropped caps"] -.blocks.-> D
    S4["Egress filtering from app tier"] -.blocks.-> E
    S5["Patching and minimal SUID and sudo"] -.blocks.-> F
    D --> L1["Web server spawned shell alert, Sysmon 1, 4688, auditd execve"]
```

## 4. Threat model

- **Preconditions:** the application runs OS commands built from user-influenced data through a shell, or passes user data as arguments without an option terminator; input validation is missing or uses a denylist.
- **Assets at risk / impact:** full confidentiality, integrity and availability of the host; secrets in environment variables and config files; cloud credentials; a foothold for lateral movement and ransomware.
- **Affected environments:** any web stack that shells out (image/video conversion, PDF tools, network diagnostics, archive handling, Git operations), embedded device web UIs, CI systems, serverless functions, both Linux and Windows hosts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Replace shell-outs with native libraries | Prevent | P1 |
| Code | argv array with `shell=False`/`execFile`/`ProcessBuilder(List)`, `--` before user arguments | Prevent | P1 |
| Code | Strict allowlist validation (type parsing such as `ipaddress.ip_address()`, regex) | Prevent | P1 |
| Runtime | Unprivileged user, systemd sandboxing or hardened container | Prevent | P1 |
| Tool config | Restrictive ImageMagick `policy.xml` and similar tool policies | Prevent | P2 |
| Network | Egress filtering from web/app tier | Prevent | P2 |
| Build | SAST: Bandit B602/B605, CodeQL `py/command-line-injection`, `js/command-line-injection` | Detect | P1 |
| Endpoint | Process-creation monitoring, EDR "web server spawned shell" | Detect | P1 |
| Response | Isolation runbook for compromised web host | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for shell-capable APIs: `os.system`, `shell=True`, `os.popen`, `child_process.exec`, `Runtime.getRuntime().exec`, PHP `exec|system|shell_exec|passthru|popen|proc_open`, Ruby backticks, `Process.Start` with `cmd.exe`.
- For each call, record whether any argument comes from a request, file name, header, database field or message queue.
- Run SAST across repos to baseline findings.
- Audit runtime identity: which user the web process runs as, its capabilities, writable paths and outbound network access.

### Phase 2 — Implement

1. Replace shell-outs with native libraries: an ICMP/HTTP library instead of `ping`, ImageMagick bindings with a restrictive `policy.xml` instead of `convert` via the shell.
2. If a process is unavoidable, pass an argv array with no shell: Python `subprocess.run([...], shell=False)`, Java `ProcessBuilder(List)`, Node `child_process.execFile`/`spawn` (not `exec`), Go `exec.Command(name, args...)`. Put `--` before user-supplied arguments.
3. Validate arguments against strict allowlists (for example a hostname regex or `ipaddress.ip_address()`).
4. Run the web process as an unprivileged user with systemd sandboxing (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`), or in a container with a read-only root FS and dropped capabilities.
5. Enable SAST: Bandit B602/B605, CodeQL `py/command-line-injection`, `js/command-line-injection`.

Python:

```python
import ipaddress, subprocess
host = str(ipaddress.ip_address(user_input))  # raises on anything else
subprocess.run(["/usr/bin/ping", "-c", "1", "--", host],
               shell=False, timeout=5, check=False)
```

Node.js:

```javascript
const { execFile } = require("node:child_process");
const net = require("node:net");

function ping(host, cb) {
  if (net.isIP(host) === 0) return cb(new Error("invalid host"));
  execFile("/usr/bin/ping", ["-c", "1", "--", host], { timeout: 5000 }, cb);
}
```

Java:

```java
if (!host.matches("^[A-Za-z0-9.-]{1,253}$")) throw new IllegalArgumentException();
Process p = new ProcessBuilder(List.of("/usr/bin/ping", "-c", "1", "--", host))
        .redirectErrorStream(true)
        .start();
```

systemd unit hardening:

```ini
[Service]
User=webapp
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/webapp
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
```

Kubernetes container security context:

```yaml
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
```

### Phase 3 — Roll out

- **Pilot:** fix the highest-risk endpoints first (anything reachable without authentication) and deploy sandboxing to one service to find any writable paths it needs.
- **Broad:** migrate all shell-outs, apply systemd/container hardening fleet-wide, and turn on process-creation monitoring.
- **Enforce:** make SAST findings for shell use build-blocking and require security review for any new `subprocess`/`exec` call.
- **Compatibility risks:** tools that rely on shell features (globs, pipes, environment expansion) need explicit reimplementation. `ProtectSystem=strict` breaks services that write outside `ReadWritePaths`. A read-only root FS needs `emptyDir` mounts for temp files.
- **Rollback:** revert sandbox directives one at a time, guided by `journalctl` denials. Code fixes should not be rolled back.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Shell-out inventory and SAST baseline | AppSec engineer | M |
| Replace shell-outs, argv refactor | Application developers | M |
| systemd/container hardening | Platform/SRE | M |
| ImageMagick and tool policies | Platform engineering | S |
| Egress filtering | Network engineering | M |
| EDR/Sysmon/auditd detections | Security operations | S |

## 7. Verification and testing

- SAST in CI is clean.
- `systemd-analyze security <unit>` shows a low exposure score for the app service.
- Unit tests pass metacharacter-bearing and option-like input (values starting with `-`) to validators and assert rejection. A mocked `subprocess.run` asserts it was called with a list and `shell=False`.
- Container checks: `kubectl get pod <pod> -o jsonpath='{.spec.containers[*].securityContext}'` shows `runAsNonRoot`, dropped caps and a read-only root FS.
- Authorized, in-scope DAST in staging against endpoints that wrap system tools.

```python
from unittest import mock
import pytest

@pytest.mark.parametrize("bad", ["1.1.1.1;id", "-f", "$(x)", "a|b", ""])
def test_ping_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        do_ping(bad)

def test_ping_uses_argv_without_shell():
    with mock.patch("subprocess.run") as run:
        do_ping("192.0.2.1")
        args, kwargs = run.call_args
        assert isinstance(args[0], list) and kwargs.get("shell") is False
```

## 8. Detection and monitoring

- **Log sources:** Sysmon Event ID 1 and Windows Security 4688 (process creation with command line), Linux auditd `execve`, EDR telemetry, WAF logs, egress firewall logs.
- **Key signals:** web worker processes (`w3wp.exe`, `php-fpm`, `java`, `node`) spawning shells or recon tools; new outbound connections from web hosts; WAF command-injection rule hits.

auditd rule (uid 33 is the web user on Debian/Ubuntu `www-data`; adjust per host):

```text
-a always,exit -F arch=b64 -S execve -F euid=33 -k web_exec
```

Sigma-style rule (Windows):

```yaml
title: Web Server Process Spawning Shell
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: ['\w3wp.exe', '\php-cgi.exe', '\java.exe', '\node.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\whoami.exe']
  condition: selection
level: high
```

- **Expected false positives:** application features that legitimately call helpers (report generators, deploy hooks), health-check scripts, and admin maintenance tasks running under the web identity. Allowlist these by exact command line.

## 9. Incident response playbook

1. **Triage:** confirm the parent/child process chain and command lines, identify the entry endpoint from web logs by timestamp, and decide whether code ran as the web user or higher.
2. **Contain:** isolate the host or pod using EDR network containment or a `NetworkPolicy` deny. Block the source IPs and the vulnerable route at the WAF. Snapshot disk and memory before rebuilding.
3. **Eradicate:** remove persistence (cron, systemd units, web shells, SSH keys, new users), deploy the code fix, and rebuild from a known-good image rather than cleaning in place.
4. **Recover:** rotate every secret on the host (env vars, DB credentials, cloud role sessions, TLS keys), redeploy with sandboxing on, and watch for re-entry.
5. **Lessons learned:** add the vulnerable pattern to SAST/lint rules, review similar call sites, and tighten runtime privileges and egress.

## 10. Implementation checklist

- [ ] Inventory all shell-capable API calls and their input sources
- [ ] Shell-outs replaced with native libraries where possible
- [ ] Remaining processes use an argv array, no shell, and `--` before user arguments
- [ ] Allowlist validation on every argument from user input
- [ ] ImageMagick (and similar tools) restricted with policy files
- [ ] Web process runs as unprivileged user with systemd sandboxing or a hardened `securityContext`
- [ ] Egress from app tier restricted
- [ ] Bandit/CodeQL command-injection rules block the build
- [ ] Unit tests for metacharacter and option-like input
- [ ] Sysmon/4688/auditd process-creation logging enabled and shipped to the SIEM
- [ ] "Web server spawned shell" alert tuned and tested
- [ ] IR runbook covers host isolation, rebuild and secret rotation

## 11. References

- OWASP OS Command Injection Defense Cheat Sheet
- OWASP Top 10 2021 A03: Injection
- Python documentation: `subprocess` security considerations
- Node.js documentation: `child_process.execFile` and `spawn`
- systemd documentation: `systemd.exec` sandboxing options and `systemd-analyze security`
- Kubernetes documentation: Configure a Security Context for a Pod or Container
- ImageMagick security policy documentation
- Microsoft Sysinternals Sysmon documentation, Linux Audit (`auditctl`) manual
- MITRE CWE-78, CWE-88, MITRE ATT&CK T1190 and T1059
