# Linux capabilities misconfiguration

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [SUID/sudo privilege escalation misconfiguration](../05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md), [Container escape](../05-os-kernel/07-container-escape.md), [Writable service binaries and unquoted service paths](../05-os-kernel/14-writable-service-binaries-and-unquoted-service-paths.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
> **Standards:** CWE-250 Execution with Unnecessary Privileges / CWE-732 Incorrect Permission Assignment for Critical Resource / MITRE ATT&CK T1548 Abuse Elevation Control Mechanism / CAPEC-69

## 1. Summary

Linux capabilities split the historically all-or-nothing root privilege into distinct units (for example `CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`). Misconfiguration — granting a dangerous capability to a file, process, or container that does not need it — lets a non-root process perform privileged operations and, for several capabilities, trivially become full root. The control that matters most is least privilege: grant only the specific capability required, prefer no file capabilities at all, and in containers drop all capabilities and add back the minimum. Several capabilities (notably `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`) are effectively root-equivalent and must be treated as such.

## 2. How the attack works

A capability allows a bounded privileged action without full root. Capabilities can be attached to executables as *file capabilities* (an extended attribute), or held by a running process or container. The problem is that many capabilities are far more powerful than they appear, and a single over-granted capability is enough to escalate.

In depth:
- **Root-equivalent capabilities.** `CAP_SYS_ADMIN` is a catch-all for a huge range of privileged operations and is widely regarded as root-equivalent. `CAP_SYS_MODULE` loads kernel modules (arbitrary kernel code). `CAP_DAC_READ_SEARCH` / `CAP_DAC_OVERRIDE` bypass file permission checks, enabling reading or writing any file. `CAP_SETUID` lets a process assume any UID, including 0.
- **File capabilities on binaries.** A binary with a dangerous capability set in its effective/permitted set behaves like a targeted SUID program: anyone who can run it inherits that privilege. A capability on a scriptable or writable binary is especially dangerous.
- **Containers.** Running with `--privileged`, adding `CAP_SYS_ADMIN`, or keeping the default capability set wider than needed gives container processes a path to affect the host, mount filesystems, or access devices — a common container-escape enabler.
- **Why it matters.** Capabilities are often added "to make something work" (for example to bind a low port or run a profiler) and then forgotten, or copied wholesale into container images. Because the unsafe set is not obvious, misconfigurations persist. This is a frequent local-privilege-escalation and container-escape root cause.

Common root causes: file capabilities set broadly instead of the one needed; containers run privileged or with unnecessary `--cap-add`; service managers not dropping capabilities; and no inventory of what holds which capability.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Non-root process or container"] --> B["Holds dangerous capability it does not need"]
    B --> C["Invoke privileged operation the capability allows"]
    C --> D["Read or write any file, load module, change UID"]
    D --> E["Full root on host or container escape"]
    P1["Grant only minimal capability needed"] -.blocks.-> B
    P2["Drop all caps and add back minimum in containers"] -.blocks.-> B
    P3["systemd CapabilityBoundingSet and NoNewPrivileges"] -.blocks.-> C
    D1["Audit file capabilities inventory"] -.detects.-> B
    D2["Runtime alert on capability use"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** a non-root process, user, or container can invoke or already holds a capability more powerful than its task requires; for file capabilities, the user can execute the file.
- **Assets at risk / impact:** full root on the host, arbitrary file read/write bypassing permissions, kernel-module loading, and container escape to the host — leading to total compromise of the node and any tenant on it.
- **Affected environments:** Linux servers, container hosts (Docker, containerd, CRI-O), Kubernetes nodes, and embedded Linux; anywhere file capabilities or container capability sets are used.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| File system | Grant only the single required capability; prefer none | Prevent | P1 |
| Containers | `--cap-drop=ALL` then add only needed; never `--privileged` | Prevent | P1 |
| Service | `systemd` `CapabilityBoundingSet` + `NoNewPrivileges` | Prevent | P1 |
| Kernel | Avoid `CAP_SYS_ADMIN`/`CAP_SYS_MODULE` in workloads | Prevent | P1 |
| Policy | Pod Security / admission control blocking privileged pods | Prevent | P2 |
| Monitoring | Inventory file capabilities; alert on changes | Detect | P2 |
| Response | Remove capability and rebuild on confirmed abuse | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory file capabilities across each host: `getcap -r / 2>/dev/null`. Flag any binary with `cap_sys_admin`, `cap_sys_module`, `cap_sys_ptrace`, `cap_dac_read_search`, `cap_dac_override`, `cap_setuid`, or `+ep` on an unexpected file.
- For services, review `systemd` units for `AmbientCapabilities` and missing `CapabilityBoundingSet`.
- For containers, audit run specs and images for `--privileged`, `--cap-add`, and the default capability set; in Kubernetes review `securityContext.capabilities` and Pod Security admission level.

### Phase 2 — Implement

1. **Remove or minimize file capabilities.** Drop capabilities not needed; where a low-port bind is the only need, grant exactly `cap_net_bind_service`.

```bash
# Remove all file capabilities from a binary
setcap -r /usr/local/bin/tool
# Grant only the minimum (bind to ports < 1024) if genuinely required
setcap 'cap_net_bind_service=+ep' /usr/local/bin/webserver
getcap /usr/local/bin/webserver
```

2. **Constrain services with systemd.** Set a tight bounding set and refuse privilege gain.

```ini
# /etc/systemd/system/web.service
[Service]
ExecStart=/usr/local/bin/webserver
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectKernelModules=true
```

3. **Drop all container capabilities, add minimum.** Never run privileged unless unavoidable and isolated.

```yaml
# Kubernetes pod securityContext
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
    add: ["NET_BIND_SERVICE"]   # only if required
```

```bash
# Docker equivalent
docker run --cap-drop=ALL --cap-add=NET_BIND_SERVICE --security-opt=no-new-privileges myimg
```

4. **Enforce with admission control.** Apply the Kubernetes Pod Security Admission `restricted` profile (or an OPA/Kyverno policy) so privileged pods and dangerous `add` lists are rejected at deploy time.

5. **Harden the kernel surface.** Where workloads never load modules, set `ProtectKernelModules=true` for services and consider disabling module loading at runtime on locked-down hosts.

### Phase 3 — Roll out

- **Pilot:** apply dropped capabilities and bounding sets to a canary host / namespace; confirm the workloads still function (watch for operations that silently needed a capability).
- **Broad:** push `systemd` hardening and container capability policies fleet-wide; enable admission control in warn/audit mode, then enforce.
- **Enforce:** reject privileged pods and unexpected file capabilities; audit `getcap` output periodically. **Compatibility risks:** some tools genuinely need a capability (for example `ping` historically needed `cap_net_raw`, profilers need `cap_sys_ptrace`) — grant that one capability narrowly rather than reverting to root/privileged. **Rollback:** keep the prior capability set and unit files under version control.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| File-capability inventory and cleanup | System administrators | M |
| `systemd` unit hardening | Platform engineering | M |
| Container/K8s capability policy | Platform / DevOps | M |
| Admission control (PSA/Kyverno) | Platform security | M |
| Detection and periodic audit | Security operations | S |

## 7. Verification and testing

- Confirm `getcap -r /` returns only expected, minimal capabilities and no root-equivalent capability on unintended binaries.
- Verify `systemd-analyze security <unit>` reflects the tightened `CapabilityBoundingSet` and `NoNewPrivileges`.
- Confirm containers report the dropped set (`capsh --print` inside the container shows only the intended capabilities).
- Validate admission control rejects a test pod requesting `--privileged` or `CAP_SYS_ADMIN`.
- In an authorized test only, confirm a non-root process can no longer escalate via the previously over-granted capability.

## 8. Detection and monitoring

**Log sources:** file-integrity monitoring on binaries' extended attributes, `auditd` (capset / execve), container runtime logs, Kubernetes admission/audit logs.

**Key signals:**
- A binary gaining a capability extended attribute outside package management.
- Processes exercising high-risk capabilities (`CAP_SYS_MODULE` module loads, `CAP_SYS_PTRACE` attaches to other processes) unexpectedly.
- Deployment of privileged containers or pods adding `SYS_ADMIN`.

```
# auditd: watch for capability-setting on files and module loads
-a always,exit -F arch=b64 -S capset -k cap_change
-w /sbin/insmod -p x -k module_load
-w /sbin/modprobe -p x -k module_load
# correlate execve of binaries flagged by the getcap inventory
```

**Expected false positives:** legitimate installs set capabilities (for example `ping`, browsers' sandbox helpers); baseline the known-good `getcap` inventory and alert on deltas.

## 9. Incident response playbook

1. **Triage:** identify the over-granted capability, the binary/process/container holding it, and whether it was exercised.
2. **Contain:** isolate the host or cordon the node; stop the offending container/service; preserve `auditd` logs and the binary.
3. **Eradicate:** remove the capability (`setcap -r`), tighten the unit or pod spec, and remove any attacker persistence created while escalated.
4. **Recover:** rebuild the host or redeploy the image if root/escape was achieved; restore hardened specs from version control.
5. **Rotate secrets:** reset credentials and tokens accessible from the host or container (including node kubelet and service-account tokens).
6. **Lessons learned:** add the binary to the capability inventory baseline, enforce admission control if a privileged pod slipped through, and document why the capability was added.

## 10. Implementation checklist

- [ ] `getcap -r /` inventory captured and reviewed on every host
- [ ] No root-equivalent capability on unintended binaries
- [ ] File capabilities reduced to the single minimum needed (or removed)
- [ ] `systemd` units set `CapabilityBoundingSet` and `NoNewPrivileges`
- [ ] Containers run with `--cap-drop=ALL` and minimal `--cap-add`
- [ ] No `--privileged` containers outside explicitly isolated exceptions
- [ ] Kubernetes Pod Security Admission `restricted` (or Kyverno/OPA) enforced
- [ ] `ProtectKernelModules` / module-load restrictions where applicable
- [ ] FIM/auditd alerts on capability changes and module loads
- [ ] Periodic audit of file-capability and container capability baselines
- [ ] IR playbook includes capability removal and credential rotation

## 11. References

- man pages — capabilities(7), setcap(8), getcap(8), capsh(1)
- Linux kernel documentation — Capabilities
- systemd.exec(5) — CapabilityBoundingSet, AmbientCapabilities, NoNewPrivileges
- Kubernetes documentation — Pod Security Standards and Security Contexts
- Docker documentation — Runtime privilege and Linux capabilities
- MITRE ATT&CK — T1548 Abuse Elevation Control Mechanism
- NIST SP 800-190 — Application Container Security Guide
