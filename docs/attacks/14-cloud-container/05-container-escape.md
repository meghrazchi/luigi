# Container escape

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Container escape (kernel mechanics)](../05-os-kernel/07-container-escape.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Kernel buffer overflows and use-after-free](../05-os-kernel/01-kernel-buffer-overflows-and-use-after-free.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md)
> **Standards:** CWE-250 / MITRE ATT&CK T1611 (Escape to Host)

## 1. Summary
Containers share the host kernel, so isolation depends on namespaces, cgroups, capabilities and LSM/seccomp filters being applied correctly. A privileged container, a mounted runtime socket or sensitive host path, dangerous capabilities, or an unpatched kernel bug lets a process inside a container take control of the host and every co-located workload. The most important control is enforcing a restricted pod/container security profile by admission policy (non-root, no privilege escalation, all capabilities dropped, RuntimeDefault seccomp, no host namespaces or socket mounts), plus sandboxed runtimes for untrusted code.

## 2. How the attack works
A kernel bug or an over-privileged container breaks isolation to reach the host.

Mounted host paths, an exposed runtime socket, dangerous capabilities (CAP_SYS_ADMIN), or a kernel vulnerability let a container process gain host control and reach all co-tenants (see Part I for the kernel mechanics). Conceptually the escape routes fall into three groups: (1) **configuration** — `privileged: true`, host PID/network/IPC namespaces, writable mounts of `/`, `/proc`, `/sys`, or `/var/run/docker.sock`, where the runtime socket effectively grants root on the host; (2) **capabilities and missing filters** — CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_SYS_MODULE, or disabled seccomp/AppArmor widen the kernel attack surface; (3) **kernel or runtime vulnerabilities** — bugs in the shared kernel or in runc/containerd that cross the boundary even from a well-configured container. Running as root inside the container without user namespaces makes every one of these worse.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker gains code execution in container"] --> A2["Looks for privileged mode, host mounts, socket, capabilities"]
    A2 --> A3["Abuses misconfiguration or kernel/runtime bug"]
    A3 --> A4["Process runs on host as root"]
    A4 --> A5["Access to all co-tenant containers, node credentials"]
    C1["Pod Security Admission restricted / Kyverno / Gatekeeper"] -.blocks.-> A2
    C2["Drop ALL caps, no-new-privileges, seccomp, AppArmor/SELinux"] -.blocks.-> A3
    C3["User namespaces / rootless runtime"] -.blocks.-> A4
    C4["gVisor / Kata / microVM for untrusted code"] -.blocks.-> A4
    C5["Patched kernel and runtime"] -.blocks.-> A3
    D1["Falco / EDR container sensor"] -.detects.-> A3
    D2["auditd watch on runtime socket"] -.detects.-> A2
```

## 4. Threat model
- **Preconditions:** code execution inside a container (vulnerable app, malicious image, CI job); plus a privileged configuration, dangerous mount/capability, or unpatched kernel/runtime vulnerability.
- **Assets at risk / impact:** the node, all containers on it, kubelet and node cloud credentials, cluster secrets reachable from the node, lateral movement across the cluster.
- **Affected environments:** Docker, containerd, CRI-O, Kubernetes (self-managed, EKS, AKS, GKE), CI runners executing containers, Podman.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Pod Security Admission `restricted` / Kyverno / Gatekeeper | Prevent | P1 |
| Workload | Restrictive `securityContext` (non-root, drop ALL, no escalation, RO rootfs) | Prevent | P1 |
| Kernel filters | seccomp `RuntimeDefault`, AppArmor / SELinux profiles | Prevent | P1 |
| Host | No runtime socket or sensitive hostPath mounts; no host namespaces | Prevent | P1 |
| Runtime | User namespace remapping / rootless; gVisor or Kata for untrusted | Prevent | P2 |
| Patching | Kernel and runtime auto-upgrade (managed node groups) | Prevent | P1 |
| Monitoring | Falco / EDR runtime rules; auditd on socket | Detect | P1 |
| Response | Node cordon/drain and rebuild runbook | Respond | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Find privileged pods, host namespaces and socket mounts:
```bash
kubectl get pods -A -o json | jq -r '.items[] | select(
  any(.spec.containers[]; .securityContext.privileged==true)
  or .spec.hostPID==true or .spec.hostNetwork==true or .spec.hostIPC==true
  or any(.spec.volumes[]?; .hostPath.path? | test("docker.sock|containerd.sock|^/$|^/proc")))
  | "\(.metadata.namespace)/\(.metadata.name)"'
```
- Run `kube-bench` on nodes, `docker-bench-security` on Docker hosts, and Kubescape/Polaris on the cluster.
- Record kernel and runc/containerd versions per node pool; compare against vendor advisories.

### Phase 2 — Implement
1. Set a restrictive `securityContext` on every pod: `privileged: false`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`.
```yaml
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: ["ALL"] }
  seccompProfile: { type: RuntimeDefault }
```
2. Enforce with Pod Security Admission on every namespace:
```bash
kubectl label ns app pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest --overwrite
```
3. Forbid `hostPath` mounts of `/`, `/proc`, `/var/run/docker.sock`, `/run/containerd/containerd.sock`, plus `hostPID`/`hostNetwork`/`hostIPC`, via PSA `restricted` or Kyverno/Gatekeeper policies (for namespaces that need exceptions, use a narrower policy):
```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: disallow-host-path }
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-hostpath
      match: { any: [ { resources: { kinds: ["Pod"] } } ] }
      validate:
        message: "hostPath volumes are not allowed"
        pattern:
          spec:
            =(volumes):
              - X(hostPath): "null"
```
4. Docker hosts: `--cap-drop=ALL --security-opt no-new-privileges`, enable user namespace remapping, consider rootless mode.
```json
{ "userns-remap": "default", "no-new-privileges": true, "icc": false, "live-restore": true }
```
   (`/etc/docker/daemon.json`; restart dockerd and re-pull images after enabling userns-remap.)
5. Run untrusted workloads with `runtimeClassName: gvisor` or Kata Containers:
```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: { name: gvisor }
handler: runsc
```
6. Keep host kernels and container runtimes patched (managed node auto-upgrade, minimal container-optimized OS such as Bottlerocket, Container-Optimized OS, or Flatcar).
7. Use AppArmor (`runtime/default`) or SELinux (`container_t`) confinement and do not disable them per pod.
8. Separate untrusted and sensitive workloads onto different node pools with taints/tolerations.

### Phase 3 — Roll out
- **Pilot:** label namespaces with `pod-security.kubernetes.io/warn` and `audit` set to `restricted` first; collect violations.
- **Broad:** fix workload manifests/Helm charts; move legitimate privileged agents (CNI, CSI, monitoring) into dedicated, tightly controlled system namespaces.
- **Enforce:** switch to `enforce=restricted`; Kyverno policies to `Enforce`.
- **Compatibility risks:** images that need root or write to rootfs, agents needing host access, userns-remap breaking volume permissions. **Rollback:** revert namespace label to `baseline` temporarily; record exceptions with owner and expiry.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Audit and benchmark scans | Container security engineer | S |
| Manifest/securityContext fixes | Application teams | M |
| PSA/Kyverno enforcement | Kubernetes platform team | M |
| Sandboxed runtime classes | Kubernetes platform team | M |
| Node patching automation | SRE | S |
| Falco deployment and tuning | Security operations | M |

## 7. Verification and testing
- Run `docker-bench-security` / `kube-bench` and a Kubescape or Polaris scan; no high-severity failures.
- `kubectl get pods -A -o jsonpath` / the Phase 1 `jq` audit shows no privileged pods or socket mounts.
- `kubectl get ns --show-labels` shows `enforce=restricted` on application namespaces.
- Admission test in CI: applying a manifest with `privileged: true` or a docker.sock hostPath is rejected (`kubectl apply --dry-run=server`).
- Inside a running pod, `/proc/self/status` shows `CapEff: 0000000000000000` and `Seccomp: 2`.
- Authorized, in-scope red-team exercise validates that a compromised pod cannot reach the host.

## 8. Detection and monitoring
- **Log sources:** Falco or EDR container sensors, Kubernetes audit logs, auditd on nodes, GuardDuty EKS Runtime Monitoring / Defender for Containers.
- **Signals:** Falco rules "Launch Privileged Container", "Container Drift Detected", writes under `/proc/sys`, access to the runtime socket from a container, unexpected `nsenter`/`mount` executions, kernel module loads from containers.

```bash
# auditd: watch runtime sockets for any access
-w /var/run/docker.sock -p rwa -k container_socket
-w /run/containerd/containerd.sock -p rwa -k container_socket
```
```yaml
- rule: Container Accesses Runtime Socket
  desc: A process in a container opened a container runtime socket
  condition: >
    open_read and container and
    (fd.name in (/var/run/docker.sock, /run/containerd/containerd.sock))
  output: "Runtime socket opened in container (cmd=%proc.cmdline container=%container.name)"
  priority: CRITICAL
```
- **Expected false positives:** monitoring/CI agents that legitimately use the socket — scope by image and namespace.

## 9. Incident response playbook
1. **Triage:** confirm the alert, identify pod, image, node and the escape vector (configuration vs. vulnerability).
2. **Contain:** cordon the node (`kubectl cordon`), isolate it at network level, revoke the node's cloud role sessions; scale down the compromised workload.
3. **Eradicate:** treat the node as fully compromised — terminate and replace it rather than clean it; rotate secrets mounted on that node and kubelet credentials; remove the misconfiguration from source manifests.
4. **Recover:** redeploy from trusted images on patched nodes with restricted policies enforced; verify other nodes for the same indicators.
5. **Lessons learned:** add admission rules for the vector used; update patch SLAs; add Falco rules for observed behavior.

## 10. Implementation checklist
- [ ] Inventory of privileged pods, host namespaces and socket mounts completed
- [ ] kube-bench / docker-bench / Kubescape baseline captured
- [ ] Restricted `securityContext` in all workload manifests
- [ ] PSA `enforce=restricted` on all application namespaces
- [ ] Kyverno/Gatekeeper blocks hostPath, host namespaces and runtime sockets
- [ ] Docker daemon uses userns-remap / rootless and no-new-privileges
- [ ] gVisor or Kata RuntimeClass for untrusted workloads
- [ ] Node kernel and runtime auto-patching enabled
- [ ] AppArmor/SELinux confinement not disabled anywhere
- [ ] Falco or EDR container rules deployed and tuned
- [ ] auditd watch on runtime sockets
- [ ] Node compromise runbook (cordon, replace, rotate) documented

## 11. References
- Kubernetes documentation — "Pod Security Standards" and "Pod Security Admission"
- NSA/CISA Kubernetes Hardening Guide
- CIS Docker Benchmark and CIS Kubernetes Benchmark
- NIST SP 800-190 Application Container Security Guide
- OWASP Docker Security Cheat Sheet and Kubernetes Security Cheat Sheet
- Falco default rules documentation
- MITRE ATT&CK T1611 Escape to Host
