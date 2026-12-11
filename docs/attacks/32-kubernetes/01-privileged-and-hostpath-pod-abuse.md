# Privileged and hostPath pod abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Container escape (cloud/container view)](../14-cloud-container/05-container-escape.md), [Container escape (kernel mechanics)](../05-os-kernel/07-container-escape.md), [Container runtime socket exposure](../32-kubernetes/02-container-runtime-socket-exposure.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md), [Linux capabilities misconfiguration](../05-os-kernel/13-linux-capabilities-misconfiguration.md), [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md)
> **Standards:** CWE-250 Execution with Unnecessary Privileges / CWE-732 Incorrect Permission Assignment / MITRE ATT&CK T1611 Escape to Host, T1610 Deploy Container / OWASP Kubernetes Top 10 K01 Insecure Workload Configurations

## 1. Summary

A Kubernetes pod that is allowed `privileged: true`, host namespaces, or a `hostPath` volume mounting a sensitive host directory has, in practice, root on its node. Privileged mode disables most container isolation; a `hostPath` mount of `/`, `/var/lib/kubelet`, the container socket directory, or `/etc/kubernetes` lets a workload read node credentials and write files that execute as root. The control that matters most is enforcing a restricted Pod Security Standard by admission (no privileged containers, no host namespaces, no `hostPath`, drop all capabilities, non-root, `RuntimeDefault` seccomp) so these specs are rejected at creation rather than relied on during review. This page covers the pod-spec security context and the admission policy that governs it; the kernel mechanics of the resulting escape are in [container escape](../05-os-kernel/07-container-escape.md).

## 2. How the attack works

A pod spec declares what privileges its containers get. Several fields hand the workload authority over the node:

- **`securityContext.privileged: true`.** Grants nearly all capabilities, removes device cgroup restrictions, and disables the default seccomp and AppArmor profiles. The container can access every host device under `/dev`, mount filesystems, and load kernel modules — equivalent to root on the host.
- **`hostPath` volumes.** Mount any host directory into the container. Mounting `/` or `/host` gives full read/write to the node filesystem; mounting `/var/lib/kubelet/pods` exposes every other pod's projected service-account tokens and secrets; mounting `/etc/kubernetes` or `/var/lib/kubelet/pki` exposes kubelet client certificates and kubeconfigs (see [node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md)); mounting the directory holding the container runtime socket leads straight to [runtime socket exposure](../32-kubernetes/02-container-runtime-socket-exposure.md).
- **Host namespaces.** `hostPID: true` lets the container see and manipulate every process on the node (including reading `/proc/<pid>/environ` and `/proc/<pid>/root`); `hostNetwork: true` puts the pod on the node's network stack, exposing loopback-bound services and the cloud metadata endpoint; `hostIPC: true` shares the host IPC namespace.
- **Dangerous capabilities and disabled filters.** `securityContext.capabilities.add` of `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN`, or `DAC_READ_SEARCH`, or `allowPrivilegeEscalation: true` combined with a SUID binary, widen the kernel attack surface even without full privileged mode (see [Linux capabilities misconfiguration](../05-os-kernel/13-linux-capabilities-misconfiguration.md)).

Why it matters: the attacker usually does not need a kernel exploit. A benign-looking "node debugging" or "monitoring" pod with `privileged: true` is a single `kubectl apply` away from host root and, from there, the node's kubelet credentials and every co-located tenant. Root causes are legacy workloads (CNI agents, CSI drivers, log shippers) that genuinely need elevated access being used as a template, operators that create privileged helper pods, and clusters that never enabled Pod Security Admission so nothing rejects the spec.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker can create or modify a pod spec"] --> B["Pod requests privileged, hostPath or host namespaces"]
    B --> C["Scheduler places pod on a node"]
    C --> D["Container has node-level access"]
    D --> E["Read node credentials or write to host filesystem"]
    E --> F["Root on node and reach co-tenant workloads"]
    PSA["Pod Security Admission restricted profile"] -.blocks.-> B
    POL["Policy engine Kyverno or Gatekeeper rules"] -.blocks.-> B
    RBAC["Least-privilege RBAC on pod create or update"] -.blocks.-> A
    RT["Runtime drop of extra capabilities"] -.blocks.-> D
    AUD["Audit alert on privileged pod created"] -.detects.-> B
    RUN["Runtime sensor on unexpected host mount"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** a subject (compromised workload service account, developer credential, CI identity, or operator) can create or update pods, Deployments, DaemonSets or pod-templated resources in a namespace; the namespace is not governed by a restricted admission policy; nodes run workloads of differing trust levels.
- **Assets at risk / impact:** full compromise of the node and every pod on it, theft of the kubelet's credentials and all mounted service-account tokens and secrets, lateral movement to the control plane, tampering with other tenants' workloads, and persistence via host filesystem writes (cron, systemd units, SSH keys).
- **Affected environments:** upstream Kubernetes and all managed distributions (EKS, AKS, GKE). Default node pools run privileged add-ons, so "privileged exists already" is normal and makes rogue privileged pods blend in. GKE Autopilot blocks privileged pods and most `hostPath` mounts by design; EKS and AKS do not unless Pod Security Admission or a policy engine is configured.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Pod Security Admission `restricted` enforced per namespace | Prevent | P1 |
| Admission | Policy engine (Kyverno, Gatekeeper/OPA) blocking privileged, hostPath, host namespaces | Prevent | P1 |
| RBAC | Least-privilege on pod/Deployment/DaemonSet create and update | Prevent | P1 |
| Workload | Explicit `securityContext`: non-root, drop ALL capabilities, no privilege escalation, RuntimeDefault seccomp | Prevent | P1 |
| Node | Dedicated, tainted node pools for the few workloads that must be privileged | Prevent | P2 |
| Runtime | Runtime security sensor (Falco, Tetragon) on host mounts and namespace entry | Detect | P2 |
| Audit | Alert on creation of privileged / hostPath pods | Detect | P2 |
| Response | Quarantine and credential-rotation playbook for the node | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory privileged and host-access workloads cluster-wide:

```bash
kubectl get pods -A -o json | jq -r '.items[] |
  select(any(.spec.containers[]; .securityContext.privileged==true)
    or (.spec.volumes // [])[].hostPath
    or .spec.hostPID==true or .spec.hostNetwork==true or .spec.hostIPC==true)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

- Record each one's business justification; most "needs privileged" cases need one or two specific capabilities instead.
- Check which namespaces already have Pod Security Admission labels (`kubectl get ns -o json | jq '.items[].metadata.labels'`).
- Review RBAC for who can `create`/`update`/`patch` pods, deployments, daemonsets, statefulsets, jobs, cronjobs, replicasets and replicationcontrollers (all pod-templated).
- On managed clusters, note the baseline: GKE Autopilot already restricts this; EKS/AKS do not by default.

### Phase 2 — Implement

1. **Enable Pod Security Admission.** Label namespaces to enforce the `restricted` standard; keep `warn`/`audit` one level stricter to surface future drift.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/audit: restricted
```

2. **Set an explicit hardened securityContext** on every workload so it passes `restricted`.

```yaml
securityContext:            # pod-level
  runAsNonRoot: true
  seccompProfile: { type: RuntimeDefault }
containers:
- name: app
  securityContext:         # container-level
    allowPrivilegeEscalation: false
    privileged: false
    readOnlyRootFilesystem: true
    capabilities: { drop: ["ALL"] }
```

3. **Backstop with a policy engine** for rules PSA does not cover (specific `hostPath` prefixes, allowed capability exceptions per team). Kyverno example rejecting hostPath:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: disallow-host-path }
spec:
  validationFailureAction: Enforce
  rules:
  - name: no-host-path
    match: { any: [{ resources: { kinds: ["Pod"] } }] }
    validate:
      message: "hostPath volumes are not allowed"
      pattern:
        spec:
          =(volumes):
          - X(hostPath): "null"
```

4. **Scope RBAC** so application identities cannot create pods directly; deploy through controllers and a reviewed GitOps path. Never grant `create pods` with privileged rights to workload service accounts.
5. **Isolate the legitimate exceptions.** Put CNI/CSI/monitoring DaemonSets that truly need elevation on dedicated node pools with a taint, and label those namespaces `privileged` in PSA. Use a policy exception scoped to the exact service account and namespace, not a cluster-wide carve-out.
6. **Prefer a capability grant over `privileged`.** A workload that only needs to bind low ports should add `NET_BIND_SERVICE`, not run privileged; one that needs raw packets, `NET_RAW` only.

### Phase 3 — Roll out

- **Pilot:** set `warn`/`audit` labels cluster-wide and the policy engine to `Audit`; collect violations for one to two weeks and work with teams to fix specs.
- **Broad:** enforce `restricted` and the policy engine in `Enforce` mode namespace by namespace, starting with new and low-risk namespaces.
- **Enforce:** make the restricted label the default for every new namespace (admission policy or GitOps template); quarterly audit of exceptions.
- **Compatibility risks:** enforcing `restricted` breaks images that run as root or write to the root filesystem; host-access add-ons must be excepted explicitly or they fail to schedule. **Rollback:** relax a single namespace's enforce label to `baseline` or `privileged` as a one-line change while the owning team fixes the workload; keep the policy engine in `Audit` for that namespace.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Enable Pod Security Admission across namespaces | Platform / cluster admins | M |
| Policy engine rules and exceptions | Platform security | M |
| Harden workload securityContexts | Application teams | L |
| RBAC tightening on pod create/update | Platform security | M |
| Dedicated node pools for privileged add-ons | Platform / infra | M |
| Runtime and audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- Attempt to create a privileged pod in an enforced namespace and confirm admission rejects it:

```bash
kubectl run t --image=busybox --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"t","image":"busybox","securityContext":{"privileged":true}}]}}' \
  -n payments   # expect: forbidden by PodSecurity "restricted"
```

- Confirm a `hostPath` pod and a `hostPID: true` pod are both rejected in the same way.
- Verify every production namespace carries the `enforce: restricted` label (CI check over the cluster or GitOps repo).
- Confirm the policy engine reports `Enforce` mode: `kubectl get clusterpolicy` shows the rules and `Ready` status.
- Run a configuration scan (`kube-bench` for CIS node checks, `kubescape`/`Polaris` for workload posture) and confirm no new privileged/hostPath findings.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (pod create/update), admission webhook decision logs, runtime sensor events (Falco, Tetragon, cloud GuardDuty/Defender for Containers).

**Key signals:** a pod created with `privileged: true`, `hostPath`, or host namespaces; a container that mounts a sensitive host path at runtime; process namespace entry into another container.

Falco includes rules such as "Launch Privileged Container" and "Launch Sensitive Mount Container". An audit-log alert (placeholder table name `kube_audit`):

```kql
kube_audit
| where verb in ("create","update","patch") and objectRef_resource == "pods"
| where requestObject has "privileged\":true" or requestObject has "hostPath"
| project TimeGenerated, user_username, objectRef_namespace, objectRef_name
```

**Expected false positives:** legitimate privileged system DaemonSets (CNI, CSI, node-exporter, log agents) on every node and node-pool scale-up — baseline these by service account and namespace so only unexpected creators alert.

## 9. Incident response playbook

1. **Triage:** from the audit log, identify the pod spec, the creating identity, and the node it landed on; confirm whether it actually requested host access.
2. **Contain:** cordon the node (`kubectl cordon`), delete the rogue pod, and isolate the node at the network layer; revoke the creating credential/token.
3. **Scope:** treat the node as compromised — enumerate other pods on it, their mounted tokens and secrets, and whether the kubelet credential may have been read (see [node compromise](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md)).
4. **Eradicate:** drain and reimage the node rather than cleaning it; remove any host persistence (cron, systemd, SSH keys) found on the node image.
5. **Recover:** rotate every service-account token and secret that was reachable on that node, and the kubelet/node credentials; restore workloads to clean nodes.
6. **Lessons learned:** close the admission gap that allowed the spec, tighten RBAC on pod creation, and add the pattern to policy-engine enforce rules.

## 10. Implementation checklist

- [ ] Inventory of all privileged, hostPath and host-namespace workloads with justification
- [ ] Pod Security Admission `enforce: restricted` on all application namespaces
- [ ] `warn`/`audit` labels set to surface future drift
- [ ] Policy engine rules blocking privileged, hostPath and host namespaces in Enforce mode
- [ ] Workloads set runAsNonRoot, drop ALL capabilities, no privilege escalation, RuntimeDefault seccomp
- [ ] RBAC prevents workload identities creating pods directly
- [ ] Privileged add-ons isolated to tainted, labelled node pools with scoped exceptions
- [ ] Runtime sensor alerts on host mounts and namespace entry
- [ ] Audit alert on privileged/hostPath pod creation
- [ ] CI/config scan (kube-bench, kubescape/Polaris) gates workload posture
- [ ] Node quarantine and credential-rotation playbook documented

## 11. References

- Kubernetes Pod Security Standards (Privileged, Baseline, Restricted) and Pod Security Admission documentation
- OWASP Kubernetes Top 10 — K01 Insecure Workload Configurations
- CIS Kubernetes Benchmark — sections on Pod Security Standards and host namespaces/volumes
- NSA/CISA Kubernetes Hardening Guide — Pod Security
- Kyverno and OPA Gatekeeper policy libraries (pod security policies)
- MITRE ATT&CK for Containers — T1611 Escape to Host, T1610 Deploy Container
