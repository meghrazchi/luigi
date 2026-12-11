# Kubernetes RBAC escalation

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Container escape](../14-cloud-container/05-container-escape.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Shadow admin and orphaned accounts](../17-other/11-shadow-admin-and-orphaned-accounts.md)
> **Standards:** CWE-269 / MITRE ATT&CK T1098.006 / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Kubernetes RBAC escalation is gaining more cluster privilege than intended by abusing permissions that look harmless but are equivalent to admin: creating pods, reading secrets, binding roles, impersonating users or minting service account tokens. A compromised workload or developer credential with one of these rights can usually reach `cluster-admin` and the underlying nodes and cloud account. The control that matters most is least-privilege RBAC that never grants the escalation-capable verbs (`escalate`, `bind`, `impersonate`, pod creation in privileged namespaces, secret read) outside platform administrators, enforced by admission policy and audited continuously.

## 2. How the attack works

Kubernetes RBAC grants verbs on resources. Several combinations let a subject grant itself, or act as, a more privileged identity, and RBAC does not flag them as dangerous.

In depth:
- **Workload creation.** `create` on pods (or on deployments, jobs, daemonsets, cronjobs) in a namespace lets a subject run a pod that mounts any service account in that namespace, and, without Pod Security admission, a privileged pod with host access that escapes to the node.
- **Secret access.** `get`/`list`/`watch` on secrets exposes service account tokens, cloud credentials and TLS keys; `list` returns full secret contents.
- **RBAC self-modification.** The `escalate` verb on roles/clusterroles and the `bind` verb on rolebindings allow granting permissions the subject does not hold; wildcard `*` verbs or resources include them implicitly.
- **Impersonation.** The `impersonate` verb on users, groups or service accounts lets a subject act as `system:masters` members or other admins.
- **Token minting.** `create` on `serviceaccounts/token` issues tokens for any service account in scope.
- **Node-level paths.** `nodes/proxy` reaches the kubelet API; `update` on nodes or `patch` on node status can manipulate scheduling; approving `certificatesigningrequests` can mint client certificates.
- **Admission and webhook control.** Rights to create or modify `mutatingwebhookconfigurations` let a subject inject containers into every new pod.

Common root causes are copy-pasted `cluster-admin` bindings for CI systems and operators, Helm charts shipping broad ClusterRoles, default service account tokens auto-mounted into every pod, and no review of RBAC drift.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker holds a low-privilege pod or user credential"] --> B["Enumerates own RBAC permissions"]
    B --> C["Uses escalation-capable verb such as create pods, bind, impersonate"]
    C --> D["Obtains privileged service account or cluster-admin"]
    D --> E["Escapes to node or reaches cloud IAM"]
    T["No auto-mounted SA tokens"] -.blocks.-> A
    R["Least-privilege RBAC without escalate bind impersonate"] -.blocks.-> C
    P["Pod Security Admission restricted"] -.blocks.-> E
    K["Kyverno or Gatekeeper RBAC policies"] -.blocks.-> C
    W["Workload identity with scoped cloud roles"] -.blocks.-> E
    C --> D1["Audit log alerts on bindings and impersonation"]
    D --> D2["Alert on new cluster-admin binding"]
```

## 4. Threat model

- **Preconditions:** attacker controls a Kubernetes identity (compromised pod with a mounted token, leaked kubeconfig, CI credential, OIDC user) that holds at least one escalation-capable permission; cluster lacks admission policy blocking privileged pods or dangerous bindings.
- **Assets at risk / impact:** full cluster control, every secret in the cluster, all workloads and their data, the nodes, and often the cloud account through node instance roles or workload identity bindings.
- **Affected environments:** all Kubernetes distributions (EKS, AKS, GKE, OpenShift, Rancher, kubeadm), plus operators and Helm charts that create their own RBAC.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | Remove wildcard and escalation-capable verbs from non-admin roles | Prevent | P1 |
| RBAC | Limit `cluster-admin` bindings to a break-glass group | Prevent | P1 |
| Workload | `automountServiceAccountToken: false` by default; dedicated SA per workload | Prevent | P1 |
| Admission | Pod Security Admission `restricted` on application namespaces | Prevent | P1 |
| Admission | Kyverno / Gatekeeper / ValidatingAdmissionPolicy blocking dangerous bindings | Prevent | P2 |
| Identity | Cloud IAM / OIDC for humans; no long-lived static kubeconfigs | Prevent | P2 |
| Cloud | Workload identity (IRSA, EKS Pod Identity, AKS / GKE Workload Identity) scoped per SA | Prevent | P2 |
| Posture | Periodic RBAC analysis for escalation paths | Detect | P2 |
| Monitoring | API server audit logging with alerts on RBAC changes | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export all bindings: `kubectl get clusterrolebindings,rolebindings -A -o yaml` and list every subject bound to `cluster-admin`, `admin`, `edit` or custom roles with `*`.
- Search roles for `escalate`, `bind`, `impersonate`, `serviceaccounts/token`, `nodes/proxy`, `certificatesigningrequests/approval`, secrets read, and workload `create`.
- Use `kubectl auth can-i --list --as=system:serviceaccount:NS:SA` for each workload service account.
- Run an RBAC analysis tool (for example rbac-tool, KubiScan or the CSPM's Kubernetes module) to map escalation paths.
- Check Pod Security Admission labels on every namespace and whether default service accounts auto-mount tokens.
- Confirm API server audit logging is enabled (managed: EKS control plane `audit` log type, AKS `kube-audit` diagnostic category, GKE Cloud Audit Logs).

### Phase 2 — Implement

1. **Write least-privilege roles.** Grant exact verbs on named resources; no wildcards.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-config-reader
  namespace: payments
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["payments-config"]
  verbs: ["get", "watch"]
```

2. **Disable token auto-mount** on default service accounts and give each workload its own SA.

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: default
  namespace: payments
automountServiceAccountToken: false
```

3. **Enforce Pod Security Admission** so pod-creation rights cannot become node access.

```bash
kubectl label namespace payments \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest
```

4. **Block dangerous bindings with admission policy.** A ValidatingAdmissionPolicy (GA in Kubernetes 1.30) can deny bindings to `cluster-admin` except for an approved group.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: deny-cluster-admin-binding
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ["rbac.authorization.k8s.io"]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["clusterrolebindings"]
  validations:
  - expression: >-
      object.roleRef.name != 'cluster-admin' ||
      object.subjects.all(s, s.kind == 'Group' && s.name == 'platform-breakglass')
    message: "cluster-admin may only be bound to platform-breakglass"
```

   Bind the policy with a `ValidatingAdmissionPolicyBinding`. Kyverno and OPA Gatekeeper offer equivalent library policies (for example restricting `escalate`, `bind` and `impersonate`).
5. **Humans through SSO.** Use cloud IAM / OIDC authentication (EKS access entries, AKS Entra ID integration with local accounts disabled, GKE Google groups for RBAC); remove static tokens and shared kubeconfigs; on AKS set `--disable-local-accounts`.
6. **Scope CI and operators.** Give CI deploy identities namespace-scoped roles; review Helm charts' ClusterRoles before install; never bind CI to `cluster-admin`.
7. **Limit cloud blast radius.** Use workload identity per service account with minimal cloud permissions; block pod access to node instance metadata (IMDSv2 hop limit 1 on EKS nodes, or network policy).

### Phase 3 — Roll out

- **Pilot:** apply PSA in `warn` and `audit` modes and admission policies with `validationActions: [Audit]` on one cluster; review violations.
- **Broad:** remediate roles per team; migrate CI to scoped roles; disable token auto-mount namespace by namespace.
- **Enforce:** switch PSA to `enforce` and admission policies to `Deny`; run RBAC analysis in CI for manifests and Helm charts.
- **Compatibility risks:** operators and system add-ons may legitimately need broad rights or privileged pods; workloads that call the API break when tokens stop mounting. **Rollback:** revert namespace labels or set the policy binding back to Audit; keep exemptions for named system namespaces documented.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RBAC inventory and escalation path analysis | Platform security | M |
| Role refactoring and SA separation | Platform team with app teams | L |
| Pod Security Admission rollout | Platform team | M |
| Admission policies for RBAC | Platform security | S |
| SSO-based cluster access | IAM / platform team | M |
| Audit log alerting | Detection engineering | S |

## 7. Verification and testing

- **Permission checks:** `kubectl auth can-i create pods --as=system:serviceaccount:payments:app -n payments` returns `no` where not needed; `kubectl auth can-i impersonate users --as=dev-user` returns `no`.
- **Binding audit:** list `cluster-admin` subjects and confirm only the break-glass group remains.

```bash
kubectl get clusterrolebindings -o json | jq -r '.items[]
  | select(.roleRef.name=="cluster-admin")
  | "\(.metadata.name): \([.subjects[]? | .kind+"/"+.name] | join(","))"'
```

- **Admission tests:** in a test namespace, attempts to create a privileged pod or a `cluster-admin` binding are rejected.
- **CI:** policy tests (Kyverno CLI or `conftest`) run against manifests and fail on wildcard verbs.
- **Benchmark:** kube-bench and the CIS Kubernetes Benchmark RBAC section (5.1.x) pass; authorized, in-scope assessment confirms no escalation path from application service accounts.

## 8. Detection and monitoring

**Log sources:** Kubernetes API server audit logs (via CloudWatch, Azure Monitor, Cloud Logging or a log shipper), runtime security (Falco), CSPM / KSPM findings.

**Key signals:**
- Create or update of clusterrolebindings / rolebindings referencing `cluster-admin` or `admin`.
- Requests with `impersonatedUser` set, from non-admin subjects.
- `create` on `serviceaccounts/token` or `certificatesigningrequests/approval` by unexpected subjects.
- Service accounts listing secrets across namespaces, or `selfsubjectrulesreviews` bursts followed by RBAC changes.

```yaml
title: Kubernetes ClusterRoleBinding Created or Modified by Non-System User
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    objectRef.resource: clusterrolebindings
    verb:
      - create
      - update
      - patch
  filter_admins:
    user.username|startswith: 'system:'
  condition: selection and not filter_admins
level: high
```

**Expected false positives:** cluster bootstrapping, operator and Helm installs, GitOps controllers applying approved RBAC, and platform-team break-glass use.

## 9. Incident response playbook

1. **Triage:** identify the subject, the permission used and the resulting privilege from audit logs; check whether the cluster-admin path was reached.
2. **Contain:** delete the malicious bindings, roles, pods and webhooks; revoke the identity (delete the SA token secret, remove the user from groups, rotate the kubeconfig credentials); cordon affected nodes.
3. **Scope:** review audit logs for secrets read, workloads created, and cloud API calls made with node or workload identities.
4. **Eradicate:** remove persistence (DaemonSets, CronJobs, mutating webhooks, new CSRs); rotate all secrets read; rotate service account signing keys if cluster-admin was reached.
5. **Recover:** rebuild affected nodes from clean images; re-apply RBAC from Git; for severe compromise, rebuild the cluster.
6. **Lessons learned:** add the abused verb to admission policy and RBAC lint rules.

## 10. Implementation checklist

- [ ] RBAC inventory with escalation paths mapped
- [ ] No wildcard verbs or resources in non-admin roles
- [ ] `escalate`, `bind`, `impersonate`, `serviceaccounts/token` limited to platform admins
- [ ] `cluster-admin` bound only to a break-glass group
- [ ] Default service accounts do not auto-mount tokens
- [ ] Pod Security Admission `restricted` enforced on app namespaces
- [ ] Admission policy denies dangerous bindings and privileged pods
- [ ] Human access via SSO; local accounts disabled
- [ ] CI and operators use namespace-scoped roles
- [ ] Workload identity scoped per service account; node metadata blocked
- [ ] API server audit logging enabled with RBAC-change alerts
- [ ] Periodic RBAC review and kube-bench run

## 11. References

- Kubernetes documentation — Using RBAC Authorization
- Kubernetes documentation — RBAC Good Practices (privilege escalation risks)
- Kubernetes documentation — Pod Security Admission and Pod Security Standards
- Kubernetes documentation — Validating Admission Policy
- CIS Kubernetes Benchmark — Section 5.1 RBAC and Service Accounts
- NSA/CISA Kubernetes Hardening Guide
- OWASP Kubernetes Security Cheat Sheet
- MITRE ATT&CK Containers Matrix — T1098.006 Additional Container Cluster Roles
