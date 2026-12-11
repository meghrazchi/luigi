# Container escape

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** Critical · **Related:** [Container escape (cloud/container view)](../14-cloud-container/05-container-escape.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md), [eBPF abuse](05-ebpf-abuse.md), [SUID / sudo privilege-escalation misconfiguration](06-suid-sudo-privilege-escalation-misconfiguration.md)
> **Standards:** CWE-250 (Execution with Unnecessary Privileges) / MITRE ATT&CK T1611 (Escape to Host)

## 1. Summary

Containers share the host kernel and rely on namespaces, cgroups, capabilities and LSM profiles for isolation. An over-privileged container (privileged mode, `CAP_SYS_ADMIN`, host mounts, the runtime socket), a runtime bug or a reachable kernel bug lets a process break out and control the host and every co-tenant workload. The control that matters most is **enforcing restricted pod/container security by admission policy** (non-root, all capabilities dropped, `RuntimeDefault` seccomp, no host namespaces, mounts or runtime sockets), with sandboxed runtimes for untrusted workloads and a patched host kernel and runtime.

## 2. How the attack works

Containers share the host kernel and rely on namespaces, cgroups and capabilities for isolation. A kernel bug, an over-privileged container (extra capabilities, host mounts), or a leaked file descriptor lets a process break out to the host and its other tenants.

Escapes have come from:

- writable host paths mounted into the container;
- the container runtime socket (`/var/run/docker.sock`, `/run/containerd/containerd.sock`) exposed inside a container, which is equivalent to root on the host;
- dangerous capabilities such as `CAP_SYS_ADMIN`, or fully privileged containers;
- runtime bugs such as runc CVE-2019-5736 and the leaked file descriptor issue CVE-2024-21626;
- kernel vulnerabilities reachable from within the container.

Once out, the attacker controls every co-tenant on the host and usually the node's credentials (kubelet, cloud instance role). The shared kernel is the fundamental weakness compared with full virtual machines.

## 3. Attack and defense diagram

```mermaid
flowchart LR
  A1["Code execution inside container"] --> A2["Discover privileges, mounts, sockets"]
  A2 --> A3["Abuse privileged mode, CAP_SYS_ADMIN or host mount"]
  A2 --> A4["Abuse runtime socket to start host-level container"]
  A2 --> A5["Exploit kernel or runtime bug"]
  A3 --> A6["Host root - all co-tenants and node creds"]
  A4 --> A6
  A5 --> A6

  C1["PSA restricted, Kyverno or Gatekeeper"] -.blocks.-> A3
  C2["No runtime socket or hostPath mounts"] -.blocks.-> A4
  C3["Drop ALL caps, non-root, no-new-privileges"] -.blocks.-> A3
  C4["Seccomp RuntimeDefault, AppArmor or SELinux"] -.blocks.-> A5
  C5["Userns remap or rootless runtime"] -.blocks.-> A6
  C6["gVisor, Kata, microVM for untrusted code"] -.blocks.-> A5
  C7["Patch kernel, runc, containerd"] -.blocks.-> A5

  D1["Detect: K8s audit - privileged or hostPath pods"] -.observes.-> A3
  D2["Detect: Falco or Tetragon - setns, mount, socket open"] -.observes.-> A6
```

## 4. Threat model

- **Preconditions:** Code execution inside a container (compromised application, malicious image, CI job); plus at least one of: privileged/over-capable container, host namespace sharing, sensitive host mount or runtime socket, vulnerable runtime or kernel.
- **Assets at risk / impact:** Host root; all containers and secrets on the node; kubelet and node credentials (often enabling cluster-wide escalation); cloud instance metadata credentials; persistent access to the cluster.
- **Affected environments:** Docker, containerd and CRI-O hosts, Kubernetes clusters (self-managed and managed), CI/CD runners executing untrusted builds, multi-tenant PaaS.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Pod Security Admission `restricted` on workload namespaces | Prevent | P1 |
| Admission | Kyverno/Gatekeeper deny privileged, host namespaces, hostPath, runtime-socket mounts | Prevent | P1 |
| Workload | `runAsNonRoot`, drop ALL caps, `RuntimeDefault` seccomp, read-only root FS, `allowPrivilegeEscalation: false` | Prevent | P1 |
| Runtime | Docker rootless or `userns-remap`; `no-new-privileges`; default AppArmor/SELinux profiles | Prevent | P2 |
| Isolation | Sandboxed RuntimeClass (gVisor `runsc`, Kata Containers, Firecracker) for untrusted workloads | Prevent | P1 |
| Patch | Host kernel, runc, containerd kept current (CVE-2019-5736, CVE-2024-21626) | Prevent | P1 |
| Node | Restrict node credentials (kubelet NodeRestriction, IMDSv2 hop limit) | Prevent | P2 |
| Monitoring | Kubernetes audit logs; Falco/Tetragon/EDR runtime detections | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List risky pods across the cluster:

```bash
kubectl get pods -A -o json | jq -r '
  .items[] | select(
    any(.spec.containers[]; .securityContext.privileged == true) or
    .spec.hostPID == true or .spec.hostIPC == true or .spec.hostNetwork == true or
    any(.spec.volumes[]?; .hostPath != null)
  ) | "\(.metadata.namespace)/\(.metadata.name)"'
```

- Find runtime-socket mounts (`hostPath` paths containing `docker.sock` or `containerd.sock`) and containers adding capabilities.
- Check namespace Pod Security labels: `kubectl get ns --show-labels`.
- Record versions of runc, containerd and host kernels and map them to advisories.
- Run kube-bench (CIS Kubernetes Benchmark) and Kubescape/Polaris for a baseline.
- Identify workloads running untrusted code (CI builds, customer code, plugins) for sandboxed runtimes.

### Phase 2 — Implement

1. **Enforce Pod Security Admission** `restricted` on workload namespaces:

```bash
kubectl label ns payments \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted --overwrite
```

2. **Set a strict `securityContext`** on every container:

```yaml
securityContext:            # container-level
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
```

3. **Policy-as-code** for what PSA does not cover (runtime sockets, approved exceptions):

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-runtime-socket
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-runtime-socket-hostpath
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Mounting the container runtime socket is not allowed."
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.volumes[].hostPath.path || `[]` }}"
                operator: AnyIn
                value: ["/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock"]
```

4. **Docker hosts:** use rootless mode or user-namespace remapping, plus `--cap-drop ALL --security-opt no-new-privileges`; keep the default AppArmor/SELinux profiles.

```json
{
  "userns-remap": "default",
  "no-new-privileges": true,
  "live-restore": true,
  "icc": false
}
```

5. **Sandboxed runtimes** for untrusted or multi-tenant workloads:

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
---
# In the pod spec of untrusted workloads:
# spec:
#   runtimeClassName: gvisor
```

6. **Patch** runc/containerd and the host kernel promptly (for example runc CVE-2019-5736 and CVE-2024-21626); prefer minimal, auto-updating node OS images.
7. **Limit node blast radius:** enable the `NodeRestriction` admission plugin, block pod access to cloud metadata or enforce IMDSv2 with hop limit 1, and avoid mounting service account tokens where not needed (`automountServiceAccountToken: false`).

### Phase 3 — Roll out

- **Pilot:** label namespaces with `warn` and `audit` modes first; review warnings and audit annotations for a sprint.
- **Broad:** fix workloads (most need only non-root and dropped capabilities); grant documented exceptions to system namespaces (CNI, CSI, monitoring agents) via policy exclusions, not by disabling enforcement.
- **Enforce:** switch `enforce=restricted`; Kyverno/Gatekeeper to Enforce; CI rejects manifests that fail policy (`kyverno apply` / `gator test`).
- **Compatibility risks:** images that write to their filesystem need `emptyDir` volumes when root FS is read-only; images that bind ports below 1024 as root need changes; `userns-remap` affects volume file ownership; gVisor has syscall compatibility and performance limits.
- **Rollback:** relax namespace label to `baseline` temporarily; policy exceptions scoped to a single workload with expiry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| PSA labels and admission policies | Kubernetes platform team | M |
| Workload securityContext fixes | Application teams | M |
| Docker daemon hardening | Platform / OS engineering | S |
| Sandboxed RuntimeClass | Platform team | M |
| Runtime and kernel patching | SRE / vulnerability management | S |
| Runtime detection (Falco/Tetragon) and audit alerting | Detection engineering | M |

## 7. Verification and testing

- `kubectl get ns --show-labels` shows `enforce=restricted` on workload namespaces.
- CI admission tests: applying a privileged pod, a `hostPath` pod and a pod mounting the runtime socket to a test namespace must be rejected (`kubectl apply --dry-run=server`).
- kube-bench (CIS Kubernetes Benchmark) and Kubescape/Polaris scans show no critical findings.
- `docker info` shows `rootless` or `userns` under Security Options.
- Inside a sample pod: `grep -E 'CapEff|Seccomp|NoNewPrivs' /proc/1/status` shows `CapEff: 0000000000000000`, `Seccomp: 2`, `NoNewPrivs: 1`.
- Version checks confirm runc/containerd and kernel are patched against listed CVEs.
- Authorized, in-scope: run a container breakout assessment tool in a dedicated test cluster and confirm the policies block each technique.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit logs, Falco/Tetragon/EDR runtime events, node auditd, container runtime logs.

```yaml
# Falco rule: container process touches the runtime socket or escape-related paths
- rule: Container Accesses Host Escape Paths
  desc: Container process opens runtime socket or writes cgroup/proc sys escape paths
  condition: >
    container and open_write and
    (fd.name in (/var/run/docker.sock, /run/containerd/containerd.sock)
     or fd.name endswith release_agent
     or fd.name startswith /proc/sys/)
  output: "Possible escape attempt (proc=%proc.name file=%fd.name container=%container.name image=%container.image.repository)"
  priority: CRITICAL
  tags: [container, escape]
```

**Key signals:** pods created with privileged/hostPath/hostPID settings (audit log `requestObject`), `pods/exec` into sensitive pods, container processes calling `setns`/`mount`/`unshare`, writes to `/proc/sys`, cgroup `release_agent` or host paths, opening the runtime socket, new processes on the host whose parent is a container shim.

**Expected false positives:** CNI, CSI and monitoring DaemonSets that legitimately run privileged (exclude by namespace and image digest); break-glass admin debugging (`kubectl debug`).

## 9. Incident response playbook

1. **Triage:** identify pod, image digest, node and service account; confirm whether host-level activity occurred (host processes, files written outside container rootfs).
2. **Contain:** cordon the node (`kubectl cordon`), isolate it at the network level, scale down or delete the offending workload, revoke its service account tokens; preserve container filesystem and node logs.
3. **Eradicate:** treat the node as compromised — drain and replace it; rotate kubelet credentials, cloud instance role credentials and any secrets mounted on the node; check the cluster for new RBAC bindings, DaemonSets or admission webhooks.
4. **Recover:** redeploy workloads on patched nodes with enforced policies; scan and rebuild the compromised image.
5. **Lessons learned:** close the specific privilege used (policy, exception removal); move the workload class to a sandboxed runtime if it processes untrusted input.

## 10. Implementation checklist

- [ ] Inventory privileged, host-namespace, hostPath and runtime-socket pods
- [ ] PSA `restricted` enforced on all workload namespaces
- [ ] Kyverno/Gatekeeper policies block privileged, host namespaces, hostPath, runtime sockets
- [ ] Every container has non-root, drop ALL, RuntimeDefault seccomp, read-only root FS, no privilege escalation
- [ ] Docker hosts rootless or `userns-remap` with `no-new-privileges`
- [ ] Default AppArmor/SELinux profiles enabled
- [ ] Sandboxed RuntimeClass for untrusted workloads
- [ ] runc, containerd and host kernels patched within SLA
- [ ] NodeRestriction and metadata access restrictions in place
- [ ] Admission rejection tests in CI
- [ ] kube-bench and Kubescape scheduled
- [ ] Kubernetes audit and Falco/Tetragon alerts live
- [ ] Node-compromise IR runbook tested

## 11. References

- Kubernetes documentation: "Pod Security Standards" and "Pod Security Admission"
- CIS Kubernetes Benchmark and CIS Docker Benchmark
- NSA/CISA "Kubernetes Hardening Guide"
- NIST SP 800-190, Application Container Security Guide
- Docker documentation: "Rootless mode" and "Isolate containers with a user namespace"
- gVisor and Kata Containers project documentation
- Falco and Tetragon rule documentation
- MITRE ATT&CK T1611
