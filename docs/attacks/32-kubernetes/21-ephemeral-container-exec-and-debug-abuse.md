# Ephemeral container, exec and debug abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md), [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md), [Living off the land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md)
> **Standards:** MITRE ATT&CK T1609 (Container Administration Command) / T1611 (Escape to Host) / T1059.004 (Command and Scripting Interpreter: Unix Shell) / OWASP Kubernetes Top 10 K03 Overly Permissive RBAC

## 1. Summary

Kubernetes ships first-class remote-access features: `kubectl exec`, `attach`, `port-forward`, `cp`, ephemeral debug containers (`kubectl debug`) and node debugging (`kubectl debug node/...`). Anyone with these permissions can run arbitrary commands inside production containers, read their mounted Secrets and tokens, tunnel into internal services, or, through node debugging, get a host-namespace shell on a worker node. Because these are legitimate admin tools, their use rarely triggers alarms and command content is mostly invisible in audit logs. The control that matters most is removing standing exec/attach/port-forward/ephemeral-container rights from everyone, granting them just-in-time with approval and session recording, and blocking them outright in the most sensitive namespaces.

## 2. How the attack works

Each feature maps to a pod subresource that RBAC authorizes separately from the pod itself, which is why read-only-looking roles sometimes carry it.

In depth:
- **Exec and attach.** `pods/exec` starts a new process in a running container; `pods/attach` connects to the main process's stdio. Either gives the caller the container's filesystem, environment variables, mounted Secrets, projected SA token and workload-identity credentials. `kubectl cp` is implemented on top of exec (it streams a `tar` process), so it shares the same permission and the same risk.
- **Port-forward.** `pods/portforward` tunnels a local port to the pod, reaching admin interfaces, databases and debug endpoints that network policy hides from the rest of the cluster, without creating any Service.
- **Ephemeral containers.** The `pods/ephemeralcontainers` subresource (GA in Kubernetes 1.25) adds a new container, with an image of the caller's choosing, to a running pod. It shares the pod's network and, with `--target`, the target container's process namespace, so it can inspect a distroless container that has no shell. Admission policies written only for pod `CREATE` miss it because it arrives as an update to the subresource.
- **Node debugging.** `kubectl debug node/<name>` creates a pod pinned to that node that shares host namespaces and mounts the host root filesystem at `/host`; with the `sysadmin` debug profile it is privileged. This is a sanctioned path to a node shell and from there to kubelet credentials and every pod on the node (see [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md)).
- **Kubelet path.** `nodes/proxy` permission lets a caller reach the kubelet API through the API server, including its exec and run endpoints, and these requests appear in audit logs as `nodes/proxy`, not `pods/exec`. Direct kubelet access is covered in [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md).
- **RBAC subtleties.** Exec is authorized as `create` on `pods/exec`; older API servers also accepted `get` for WebSocket-based exec, so roles granting `get` on `pods/*` or `*` subresources may silently include exec. Wildcard roles like `edit`-style custom roles routinely grant all of these.
- **Visibility gap.** The API audit log records who opened an exec session and the requested command (in the request URI), but not what was typed inside an interactive shell.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Stolen kubeconfig or over-broad role"] --> B["Exec, attach or port-forward into pod"]
    A --> C["Inject ephemeral debug container"]
    A --> D["Node debug pod with host namespaces"]
    B --> E["Read Secrets, tokens and workload identity"]
    C --> E
    D --> F["Host shell and kubelet credentials"]
    E --> G["Lateral movement and data access"]
    F --> G
    J["JIT access with approval, no standing exec"] -.blocks.-> A
    P["Admission deny exec and debug in sensitive namespaces"] -.blocks.-> B
    P -.blocks.-> C
    S["PSA baseline or restricted blocks host-namespace pods"] -.blocks.-> D
    M["Minimal images, short-lived tokens"] -.blocks.-> E
    B --> D1["Audit alert: exec, attach, portforward subresource"]
    C --> D2["Audit alert: ephemeralcontainers update"]
    D --> D3["Runtime alert: shell in container or on host"]
```

## 4. Threat model

- **Preconditions:** a human, CI or service account identity holds `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers` or `nodes/proxy`, or pod-create rights in a namespace without Pod Security enforcement; the credential is stolen, shared, or abused by an insider.
- **Assets at risk / impact:** every Secret and credential available to the target pod; internal services reachable through port-forward; the node and all co-located workloads via node debugging; integrity of running applications (live tampering that never touches Git).
- **Affected environments:** all clusters. Ephemeral containers require 1.25+ for GA. On EKS, access entries and Kubernetes RBAC govern these rights; on AKS with Azure RBAC for Kubernetes, the built-in "Azure Kubernetes Service RBAC Writer"-style roles should be checked for exec; on GKE, IAM roles such as `roles/container.developer` include broad pod permissions, so review IAM as well as Kubernetes RBAC.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | No standing `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers`, `nodes/proxy` for humans or apps | Prevent | P1 |
| Access | Just-in-time elevation with approval and expiry (Entra PIM groups, time-bound EKS access entries, GCP Privileged Access Manager) | Prevent | P1 |
| Admission | Deny exec/attach/ephemeral containers in regulated namespaces; restrict debug images | Prevent | P1 |
| Admission | PSA `baseline` or `restricted` everywhere except a dedicated, locked-down debug namespace | Prevent | P1 |
| Session | Access proxy with session recording for interactive shells | Detect | P2 |
| Workload | Distroless images, no secrets in env vars, short-lived tokens | Prevent | P2 |
| Monitoring | Audit alerts on these subresources; runtime "shell in container" rules | Detect | P1 |
| Response | Treat unapproved exec as credential compromise | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate who holds each subresource. `kubectl auth can-i create pods/exec -n <ns> --as=<subject>` per subject, or an RBAC analysis tool, across all Roles, ClusterRoles and aggregated roles; include wildcard resources and verbs.
- On managed clusters, also review cloud IAM: EKS access policies associated with access entries, AKS Azure RBAC role assignments on the cluster and namespaces, GKE IAM roles granting `container.pods.exec` and related permissions.
- Pull 30–90 days of audit events with subresource `exec`, `attach`, `portforward` or `ephemeralcontainers` to learn real usage: who, which namespaces, how often.
- Check Pod Security labels on every namespace (`kubectl get ns -L pod-security.kubernetes.io/enforce`); unlabelled namespaces allow node debug pods.

### Phase 2 — Implement

1. **Strip standing rights.** Remove the subresources from all application and developer roles; keep read-only `pods/log` where needed. Explicitly list resources instead of `pods/*` or `*`.
2. **Create a JIT role** that is bound only through time-limited elevation.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: jit-debug
rules:
- apiGroups: [""]
  resources: ["pods/exec", "pods/attach", "pods/portforward"]
  verbs: ["create", "get"]
- apiGroups: [""]
  resources: ["pods/ephemeralcontainers"]
  verbs: ["patch", "update"]
- apiGroups: [""]
  resources: ["pods", "pods/log"]
  verbs: ["get", "list"]
```

Bind it with a RoleBinding to a group that is only populated through approval: an Entra ID PIM-for-groups group on AKS, an IAM role assumable through a ticketed workflow mapped by an EKS access entry, or a GCP Privileged Access Manager entitlement on GKE.

3. **Hard-deny in sensitive namespaces** regardless of RBAC, so a mis-granted role still cannot reach them.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: deny-exec-sensitive-namespaces
spec:
  validationFailureAction: Enforce
  background: false
  rules:
  - name: deny-exec
    match:
      any:
      - resources:
          kinds: ["Pod/exec", "Pod/attach", "Pod/portforward"]
          namespaceSelector:
            matchLabels: { data-classification: restricted }
    preconditions:
      all:
      - key: "{{ request.operation || 'BACKGROUND' }}"
        operator: Equals
        value: CONNECT
    validate:
      message: "Interactive access is disabled in restricted namespaces"
      deny: {}
```

4. **Govern ephemeral containers.** Add a policy on `Pod/ephemeralcontainers` that only allows debug images from the internal registry, forbids `privileged` and added capabilities, and requires the requester to be in the JIT group. Ensure every admission policy that inspects containers also evaluates `spec.ephemeralContainers` (Pod Security Admission does).
5. **Contain node debugging.** Enforce PSA `baseline` or `restricted` on every namespace; create a single `node-debug` namespace labelled `privileged`, with pod-create granted only through JIT. Remove `nodes/proxy` from all non-system roles.
6. **Session recording.** Route interactive access through an access proxy that records sessions (for example Teleport or a cloud bastion), and disable direct API access from user networks where possible.
7. **Reduce what a shell yields.** Distroless images, Secrets as mounted files with tight permissions rather than env vars, projected tokens with short expiry.

### Phase 3 — Roll out

- **Pilot:** remove standing exec from one team with the JIT flow in place; measure elevation volume and approval latency; keep the Kyverno policy in `Audit` for a week.
- **Broad:** apply RBAC reductions cluster by cluster; enforce PSA labels on all namespaces; publish a runbook for on-call engineers on requesting JIT access.
- **Enforce:** switch policies to `Enforce` in restricted namespaces. Risks: incident response slowed by approval latency, automation that relies on exec (backup hooks, some operators, CI test steps). Mitigations: pre-approved break-glass group with alerting, refactor automation to Jobs or APIs. Rollback: re-bind the previous role temporarily and set the policy to `Audit`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RBAC and IAM exec-rights inventory | Platform security | S |
| JIT elevation workflow | IAM / platform team | M |
| Admission policies for exec and ephemeral containers | Platform security | S |
| PSA labelling and node-debug namespace | Kubernetes platform team | S |
| Session recording proxy | Platform / security engineering | M |
| Audit and runtime detections | Detection engineering | S |

## 7. Verification and testing

- **RBAC:** for each application SA and developer group, `kubectl auth can-i create pods/exec`, `create pods/portforward`, `patch pods/ephemeralcontainers` and `get nodes/proxy` return `no` outside an active JIT window, and `yes` during one.
- **Admission:** with a test identity holding the JIT role, `kubectl exec` into a pod in a `data-classification: restricted` namespace is denied with the policy message.
- **PSA:** `kubectl debug node/<test-node> -it --image=<internal-debug-image>` targeting an application namespace is rejected by Pod Security; it succeeds only in the `node-debug` namespace under JIT.
- **Ephemeral images:** adding an ephemeral container with a public image is denied.
- **Audit:** each successful test appears in the audit log with user, subresource and request URI within the expected ingestion delay.
- **CI:** policy unit tests (`kyverno test`) cover exec, attach, port-forward and ephemeral container cases.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs (EKS CloudWatch `audit` stream, AKS `kube-audit` — note that `kube-audit-admin` drops `get`/`list` events, GKE Admin Activity logs, where exec appears as method `io.k8s.core.v1.pods.exec.create`), access proxy session logs, runtime sensors, GuardDuty EKS Protection and Defender for Containers alerts.
- **Signals:** any exec/attach/port-forward/ephemeral container outside an approved JIT window; activity in restricted namespaces; exec by a service account (automation rarely needs it); node-debug pods or pods with `hostPID`/`hostNetwork` created outside `node-debug`; `nodes/proxy` requests from non-system identities; shells spawned in containers whose images have no reason to run them. Match on subresource regardless of verb, because WebSocket exec has been logged as `get` on some versions.

```text
# CloudWatch Logs Insights - EKS audit log group /aws/eks/<cluster>/cluster
fields @timestamp, user.username, verb, objectRef.namespace, objectRef.name,
       objectRef.subresource, requestURI, sourceIPs.0
| filter objectRef.subresource in ["exec", "attach", "portforward", "ephemeralcontainers"]
    or (objectRef.resource = "nodes" and objectRef.subresource = "proxy")
| filter user.username not like /^system:serviceaccount:kube-system:/
| stats count(*) as sessions by user.username, objectRef.namespace, objectRef.subresource
| sort sessions desc
```

- **Expected false positives:** approved on-call sessions (correlate with the JIT system), backup tools using exec hooks, CI smoke tests; suppress by identity and namespace with an expiry, not permanently.

## 9. Incident response playbook

1. **Triage:** from audit logs, list every exec/attach/port-forward/ephemeral/node-debug event for the identity, with request URIs and source IPs; check whether it maps to an approved JIT request; pull runtime sensor process trees for the affected pods.
2. **Contain:** remove the identity's bindings or revoke its cloud session; delete any ephemeral-container-bearing pods (ephemeral containers cannot be removed from a pod, so the pod must be replaced) and node-debug pods; cordon nodes touched by node debugging.
3. **Eradicate:** rotate every Secret, SA token and workload-identity credential mounted in pods that were accessed; replace nodes where a host shell was obtained; review changes made to running containers and redeploy from Git.
4. **Recover:** restore standing access to the minimum, confirm JIT and admission controls, and validate that applications run from known-good images.
5. **Lessons learned:** close the RBAC or IAM path that granted access, add any missed subresource to detections, and shorten JIT durations if needed.

## 10. Implementation checklist

- [ ] Inventory of every subject with exec, attach, port-forward, ephemeral container or `nodes/proxy` rights, in RBAC and cloud IAM
- [ ] Standing rights removed; `pods/*` and wildcard subresources eliminated from custom roles
- [ ] JIT role bound only through approved, time-limited elevation
- [ ] Admission denies interactive access in restricted namespaces
- [ ] Ephemeral containers limited to internal debug images, non-privileged
- [ ] PSA enforced on every namespace; node debugging confined to one JIT-only namespace
- [ ] Interactive sessions recorded through an access proxy
- [ ] Audit alerts on the four subresources and `nodes/proxy`, correlated with JIT approvals
- [ ] Runtime "shell in container" detection enabled
- [ ] Incident runbook replaces pods with ephemeral containers and rotates exposed credentials

## 11. References

- Kubernetes documentation — "Ephemeral Containers", "Debug Running Pods", "Debugging Kubernetes Nodes With Kubectl", "Using RBAC Authorization", "RBAC Good Practices", "Pod Security Admission", "Auditing"
- Kyverno policy library — "Block Pod Exec by Namespace" sample policies
- Amazon EKS User Guide — access entries and access policies; Amazon EKS Best Practices Guide — Security
- Microsoft Learn — "Use Azure RBAC for Kubernetes Authorization", "Use Microsoft Entra Privileged Identity Management with AKS"
- Google Cloud documentation — "GKE audit logging", "Privileged Access Manager overview"
- MITRE ATT&CK Containers matrix (T1609, T1611); OWASP Kubernetes Top 10; CIS Kubernetes Benchmark (RBAC section)
