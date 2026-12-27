# Volume subPath and symlink escapes to the node

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Container escape](../14-cloud-container/05-container-escape.md), [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md), [Outdated clusters and unpatched Kubernetes components](../32-kubernetes/23-outdated-clusters-and-unpatched-kubernetes-components.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md), [Race conditions (TOCTOU)](../05-os-kernel/02-race-conditions-toctou.md)
> **Standards:** CWE-59 Improper Link Resolution Before File Access / CWE-367 Time-of-check Time-of-use (TOCTOU) Race Condition / CWE-22 / MITRE ATT&CK T1611 Escape to Host / OWASP Kubernetes Top 10 K01 Insecure Workload Configurations, K10 Outdated and Vulnerable Components

## 1. Summary

Pods mount volumes, and the kubelet resolves paths inside those volumes on the node before handing them to the container runtime. When a container can create symbolic links inside a volume that the kubelet later follows, for example through a `subPath` mount, the kubelet can be tricked into mounting a host directory into the container. Kubernetes has fixed this class several times (CVE-2017-1002101 and CVE-2021-25741 for `subPath`, and CVE-2024-10220 for the deprecated `gitRepo` volume), and the same pattern appears in CSI drivers and node agents. The control that matters most is keeping kubelets patched and restricting pods to safe volume types through Pod Security Standards, so a compromised container cannot reach node files even if a new variant appears.

## 2. How the attack works

A container normally sees only the directories mounted into it. Node-side components, however, operate on the host filesystem with root privileges and sometimes resolve paths that the container can influence.

In depth:
- **`subPath` symlink following.** A `volumeMount` with `subPath` mounts a sub-directory of a volume. If a container writes a symlink at that sub-path (for example in a shared `emptyDir`) and a second container or a restart triggers the kubelet to prepare the mount, older kubelets followed the link on the host and mounted the target host path. CVE-2017-1002101 was the original; CVE-2021-25741 showed a symlink-exchange race that bypassed the first fix. Both are fixed in current releases, but clusters running old versions remain exposed, and `subPathExpr` uses the same code path.
- **`gitRepo` volume.** The deprecated in-tree `gitRepo` volume runs `git` on the node to clone a repository into the pod directory. CVE-2024-10220 showed this could run commands on the node through repository content. The volume type is deprecated and should be blocked.
- **Writable `hostPath` and host-path PersistentVolumes.** Even without a bug, a pod that can mount a writable host directory can plant symlinks that node services later follow. Users who may create `PersistentVolume` objects can create a host-path PV and bind it through a claim, bypassing pod-level `hostPath` checks.
- **CSI drivers and node agents.** Storage drivers, log collectors and backup agents that run privileged on the node and read or write paths inside pod volumes can follow symlinks created by the pod.

Why it matters: these are container escapes that need no privileged flag, so pods that look compliant with basic policies can still reach node credentials, other pods' volumes and the kubelet's own files.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls a container"] --> B["Creates symlink inside shared or subPath volume"]
    B --> C["Kubelet or node agent follows link on the host"]
    C --> D["Host path mounted or written inside the pod"]
    D --> E["Node credentials and other pods exposed"]
    P1["Patched kubelet and CSI drivers"] -.blocks.-> C
    P2["Pod Security Standards restricted volume types"] -.blocks.-> B
    P3["Block gitRepo and host-path PVs"] -.blocks.-> C
    P4["readOnlyRootFilesystem and non-root containers"] -.blocks.-> B
    D1["Runtime detection of host path access from containers"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** code execution in a container; a kubelet or node agent version vulnerable to a symlink-following bug, or a pod allowed to use `hostPath`, `gitRepo` or host-path PVs; containers that can write into the relevant volume.
- **Assets at risk / impact:** node root filesystem, kubelet credentials, service-account tokens and Secrets of other pods on the node, container runtime socket; pivot to cluster compromise (see [node compromise](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md)).
- **Affected environments:** all Kubernetes distributions on Linux nodes; especially self-managed clusters on old minor versions, clusters that allow the baseline profile only, and multi-tenant clusters.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patching | Supported Kubernetes minor version with current patch on kubelets | Prevent | P1 |
| Admission | Pod Security Standards `restricted` (or `baseline` minimum) enforced per namespace | Prevent | P1 |
| Admission | Block `gitRepo` volumes and `hostPath` everywhere except named system namespaces | Prevent | P1 |
| RBAC | Only cluster admins may create PersistentVolumes; deny host-path PVs | Prevent | P2 |
| Workload | Non-root, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false` | Prevent | P2 |
| Node | Keep CSI drivers and node agents patched; review which follow pod paths | Prevent | P2 |
| Runtime | Detect containers accessing host-sensitive paths | Detect | P2 |
| Response | Cordon, drain and rebuild affected nodes | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Record kubelet versions per node pool (`kubectl get nodes -o wide`) and compare with the fixed versions in the Kubernetes security announcements for CVE-2017-1002101, CVE-2021-25741 and CVE-2024-10220.
- List pods using `hostPath`, `gitRepo` or `subPath` mounts, and PersistentVolumes of type `hostPath` or `local`:

```bash
kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.volumes[]?; .hostPath or .gitRepo))
  | "\(.metadata.namespace)/\(.metadata.name)"'
kubectl get pv -o json | jq -r '.items[] | select(.spec.hostPath) | .metadata.name'
```

- Check namespace labels for `pod-security.kubernetes.io/enforce` and which profile is applied.

### Phase 2 — Implement

1. **Patch.** Upgrade to a supported minor version and keep node images current; managed services do this through node pool upgrades.
2. **Enforce Pod Security Standards.** The `restricted` profile allows only safe volume types (configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, secret):

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/warn: restricted
```

3. **Block `gitRepo` cluster-wide**, including system namespaces, with a ValidatingAdmissionPolicy:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: deny-gitrepo-volumes }
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  validations:
  - expression: "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.gitRepo))"
    message: "gitRepo volumes are deprecated and not allowed; use an init container to clone"
```

   Add a ValidatingAdmissionPolicyBinding for it.
4. **Restrict PersistentVolume creation** to cluster administrators and deny `hostPath` PVs through admission unless labelled as approved.
5. **Harden containers:** run as non-root with a read-only root filesystem so creating symlinks in shared paths is harder.
6. **Review node agents** (CSI drivers, log and backup agents) for path handling and keep them on current versions.

### Phase 3 — Roll out

- **Pilot:** apply `warn` and `audit` modes for the restricted profile and fix reported workloads.
- **Broad:** enforce `restricted` on application namespaces and `baseline` plus targeted exceptions on system namespaces.
- **Enforce:** admission denies `gitRepo` and unapproved host paths; kubelet version drift is a tracked finding.
- **Compatibility risks:** monitoring agents and storage drivers need `hostPath`; keep them in dedicated namespaces with narrow exceptions. **Rollback:** switch a namespace label to `warn` while fixing a workload.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Version and volume inventory | Platform team | S |
| Kubelet and node image upgrades | Platform team | M |
| Pod Security Standards rollout | Platform security / app teams | M |
| gitRepo and host-path PV admission policies | Platform security | S |
| Node agent review | Platform team | S |
| Runtime detection | SOC / detection engineering | S |

## 7. Verification and testing

- In a staging cluster, attempt to create a pod with a `gitRepo` volume and a pod with `hostPath` in an application namespace; both are rejected by admission.
- A non-admin identity cannot create a PersistentVolume (`kubectl auth can-i create persistentvolumes --as=...` returns `no`).
- All nodes report a kubelet version at or above the fixed versions for known subPath issues.
- Run a CIS Kubernetes Benchmark scan (for example kube-bench) and a policy scan (for example Kubescape) and confirm no volume-related findings remain open.

## 8. Detection and monitoring

**Log sources:** Kubernetes audit log (pod create with volume specs, PV create), admission controller denials, runtime security sensors (Falco, Tetragon or cloud equivalents), node audit logs.

**Key signals:** admission denials for `gitRepo` or `hostPath` from unexpected namespaces; creation of host-path PVs; a container process reading kubelet or other pods' directories under `/var/lib/kubelet`.

```yaml
- rule: Container reads kubelet pod directories
  desc: A containerized process opened files under the kubelet pods directory
  condition: >
    open_read and container and fd.name startswith /var/lib/kubelet/pods
    and not k8s.ns.name in (kube-system, monitoring)
  output: "Kubelet path read from container (proc=%proc.name file=%fd.name ns=%k8s.ns.name pod=%k8s.pod.name)"
  priority: CRITICAL
  tags: [k8s, escape]
```

**Expected false positives:** log collectors and storage drivers that legitimately read kubelet paths; keep them in excluded namespaces.

## 9. Incident response playbook

1. **Triage:** identify the pod, its volumes and what host paths it accessed, using runtime and audit logs.
2. **Contain:** delete the pod, cordon and drain the node, and block the namespace from scheduling until reviewed.
3. **Eradicate:** rebuild the node from a clean image; patch kubelet and drivers; apply the missing admission policy.
4. **Recover:** rotate credentials present on the node (kubelet certificate, service-account tokens and Secrets of pods that ran there, cloud instance credentials).
5. **Lessons learned:** add the volume pattern to admission policy tests and track kubelet patch levels.

## 10. Implementation checklist

- [ ] Kubelets on a supported, patched version
- [ ] Pod Security Standards enforced (`restricted` for applications)
- [ ] `gitRepo` volumes blocked cluster-wide
- [ ] `hostPath` limited to named system namespaces with exceptions documented
- [ ] PersistentVolume creation limited to admins; host-path PVs denied
- [ ] Containers run non-root with read-only root filesystem
- [ ] CSI drivers and node agents patched and reviewed
- [ ] Runtime detection of kubelet path access from containers
- [ ] Node rebuild and credential rotation playbook

## 11. References

- Kubernetes security announcements — CVE-2017-1002101 (subPath volume mount handling), CVE-2021-25741 (symlink exchange with subPath), CVE-2024-10220 (gitRepo volume)
- Kubernetes documentation — Volumes (`subPath`, deprecated `gitRepo`)
- Kubernetes documentation — Pod Security Standards and Pod Security Admission
- Kubernetes documentation — Validating Admission Policy
- CIS Kubernetes Benchmark — Pod Security Standards section
- NSA/CISA Kubernetes Hardening Guide — Pod security
