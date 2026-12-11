# Kubernetes persistence mechanisms

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Cloud persistence mechanisms](../14-cloud-container/23-cloud-persistence-mechanisms.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md), [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md), [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md), [Backdoor](../11-malware-endpoint/10-backdoor.md)
> **Standards:** MITRE ATT&CK T1053.007 (Scheduled Task/Job: Container Orchestration Job) / T1098.006 (Account Manipulation: Additional Container Cluster Roles) / T1610 (Deploy Container) / T1525 (Implant Internal Image) / OWASP Kubernetes Top 10 K03 Overly Permissive RBAC

## 1. Summary

Once an attacker has cluster-admin-like access, even briefly, they can plant footholds inside the cluster itself: hidden DaemonSets and CronJobs, static pods on nodes, extra service accounts and tokens, client certificates issued through the CSR API, mutating webhooks, and cloud-side access mappings such as the EKS `aws-auth` ConfigMap. Many of these outlive the stolen credential, and some (client certificates) cannot be revoked short of rotating the cluster CA. The cloud-account side of this problem (IAM keys, trust policies, scheduled functions) is covered in [Cloud persistence mechanisms](../14-cloud-container/23-cloud-persistence-mechanisms.md); this plan covers the Kubernetes objects and node artifacts. The control that matters most is treating Git (GitOps) as the only source of truth and continuously diffing the live cluster against it, backed by tight write RBAC on the persistence-capable object types and audit alerts on each one.

## 2. How the attack works

Kubernetes is a reconciliation engine: anything written to the API server is re-created by controllers until someone deletes it. That makes it an ideal persistence substrate, because the backdoor is just another object, often in a busy system namespace nobody reviews.

In depth:
- **Self-healing workloads.** A DaemonSet places a pod on every current and future node; a Deployment with a plausible name (for example mimicking a metrics or CNI component) in `kube-system` restarts forever; a CronJob re-runs a payload on schedule and can re-create objects defenders delete. Pods with `hostPID`, `hostNetwork` or `hostPath` give these node-level reach (see [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md)).
- **Static pods.** The kubelet runs any manifest found in its static pod directory (the `staticPodPath` kubelet setting, commonly `/etc/kubernetes/manifests`) without consulting the API server or admission control. The API server only sees a read-only "mirror pod", and deleting the mirror pod does not stop it. Anyone who once had root on a node can leave one behind.
- **Identity footholds.** New ServiceAccounts bound to powerful roles; legacy long-lived token Secrets (type `kubernetes.io/service-account-token`); long-expiry tokens from the TokenRequest API; RoleBindings to broad groups such as `system:authenticated`; ClusterRoleBindings with lookalike names. See [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md).
- **Client certificates.** A CSR approved through the `certificates.k8s.io` API (or signed offline with a stolen CA key) yields a certificate with a chosen user and group, valid until expiry. Kubernetes has no certificate revocation list, so the only clean fix is CA rotation. See [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md).
- **Admission-layer backdoors.** A MutatingWebhookConfiguration that injects a sidecar, env var or volume into every new pod persists through redeployments of "clean" workloads. See [Malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md).
- **Controller and CRD footholds.** A custom operator, or a GitOps Application/Kustomization pointing at an attacker repository, keeps re-applying malicious state. See [GitOps controller compromise](../32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md).
- **Managed-cluster access mappings.** EKS: an extra entry in the `aws-auth` ConfigMap or an EKS access entry with an `AmazonEKSClusterAdminPolicy` association. AKS: re-enabled local accounts (the static `clusterAdmin` kubeconfig) or a new Azure RBAC role assignment on the cluster. GKE: an IAM binding granting `roles/container.admin`, or a Kubernetes binding to a Google group or external identity.
- **Image and node implants.** A backdoored tag pushed to the trusted registry (see [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md)), or modified kubelet config, systemd units or node bootstrap scripts on long-lived self-managed nodes.

Responders commonly delete the obvious malicious pod and rotate one token, then watch the cluster re-infect itself. Public incident reports on cryptomining and extortion campaigns against Kubernetes repeatedly describe DaemonSets, CronJobs and extra bindings left behind for re-entry.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains temporary admin access"] --> B["Creates persistence objects via API"]
    A --> C["Writes static pod manifest on node"]
    A --> D["Mints identity: SA token, CSR cert, access entry"]
    B --> E["Controllers re-create workloads forever"]
    C --> E
    D --> F["Re-entry after original credential is revoked"]
    E --> F
    R["Least-privilege write RBAC and JIT admin"] -.blocks.-> A
    P["Admission policy on system namespaces"] -.blocks.-> B
    I["Immutable nodes and short node lifetime"] -.blocks.-> C
    T["Short-lived tokens, no CSR approve rights"] -.blocks.-> D
    G["GitOps drift diff against Git"] -.blocks.-> E
    B --> D1["Audit alert: create in kube-system, webhooks, bindings"]
    C --> D2["Alert: unknown mirror pod"]
    D --> D3["Alert: CSR approval, aws-auth or access entry change"]
```

## 4. Threat model

- **Preconditions:** the attacker held write access to workloads, RBAC, webhooks or CSRs, or root on a node, at some point; the cluster has no authoritative baseline to diff against; audit alerts on these object types are missing.
- **Assets at risk / impact:** long-term control of the cluster and every Secret and cloud identity reachable from it; repeated re-compromise after incident response; workloads and data integrity; resource hijacking cost.
- **Affected environments:** any Kubernetes distribution. Static pods matter most on self-managed and kubeadm control planes and on self-managed node pools; managed control planes (EKS, AKS, GKE) hide control-plane nodes but not worker nodes. EKS `aws-auth`/access entries, AKS local accounts and Azure RBAC, and GKE IAM add cloud-side mappings that live outside Kubernetes RBAC.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | JIT, SSO-backed cluster-admin; no standing human admin; break-glass only | Prevent | P1 |
| RBAC | Restrict create/update on DaemonSets, CronJobs, webhooks, bindings, CSR `approve`, `serviceaccounts/token` | Prevent | P1 |
| Admission | ValidatingAdmissionPolicy or Kyverno limiting who may write to `kube-system` and cluster-scoped objects | Prevent | P1 |
| Managed access | EKS access entries (API mode) instead of `aws-auth`; AKS `--disable-local-accounts`; GKE no legacy ABAC | Prevent | P1 |
| Tokens | Bound short-lived SA tokens only; legacy token Secrets cleaned up | Prevent | P2 |
| Nodes | Immutable node images, auto-replacement, file integrity on static pod path | Prevent/Detect | P2 |
| Config | GitOps as source of truth with drift reporting and pruning | Detect | P1 |
| Monitoring | Audit alerts on persistence-capable object types | Detect | P1 |
| Response | Full-sweep eviction runbook, including CA rotation or rebuild | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Export a baseline of every persistence-capable object and compare it with Git: DaemonSets, Deployments, CronJobs, Jobs in all namespaces (especially `kube-system`, `kube-public`, `default`), Mutating/ValidatingWebhookConfigurations, ClusterRoleBindings, RoleBindings, ServiceAccounts, Secrets of type `kubernetes.io/service-account-token`, CSRs, CRDs and their controllers, GitOps Applications.
- List mirror pods: pods with the annotation `kubernetes.io/config.mirror`. Each should match a known static pod (on self-managed control planes: etcd, kube-apiserver, kube-controller-manager, kube-scheduler).
- Review who can create the objects above using `kubectl auth can-i --list --as=<subject>` or an RBAC analysis tool, including the `approve` verb on `certificatesigningrequests/approval` and `create` on `serviceaccounts/token`.
- Managed clusters: EKS `aws eks list-access-entries` and the `aws-auth` ConfigMap; AKS `az aks show --query disableLocalAccounts` and role assignments on the cluster resource; GKE IAM policy for `container.*` roles and whether legacy authorization is on.

```bash
# Baseline objects that commonly hide persistence
kubectl get ds,deploy,cronjob -A -o wide
kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations
kubectl get clusterrolebindings -o json | jq -r '.items[] |
  select(.roleRef.name=="cluster-admin") | .metadata.name + " -> " +
  ([.subjects[]? | .kind + ":" + .name] | join(","))'
kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token
kubectl get pods -A -o json | jq -r '.items[] |
  select(.metadata.annotations["kubernetes.io/config.mirror"]) |
  .metadata.namespace + "/" + .metadata.name'
kubectl get csr
```

### Phase 2 — Implement

1. **Make Git authoritative.** Deploy cluster add-ons and system namespaces through Argo CD or Flux with pruning enabled, and report any live object without a GitOps owner label or annotation.
2. **Lock down writes to system namespaces.** Use a ValidatingAdmissionPolicy (GA in Kubernetes 1.30) so only the GitOps controller and platform add-on managers can write workloads in `kube-system`. Add managed-service identities (for example EKS add-on manager, AKS add-on manager, GKE system components) to the allowlist after observing them in audit logs.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: kube-system-writers
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ["apps", "batch"]
      apiVersions: ["*"]
      operations: ["CREATE", "UPDATE"]
      resources: ["daemonsets", "deployments", "cronjobs"]
  validations:
  - expression: >-
      request.userInfo.username in [
        'system:serviceaccount:argocd:argocd-application-controller'] ||
      request.userInfo.groups.exists(g, g == 'system:masters')
    message: "Only the platform pipeline may write workloads in kube-system"
```

Top-level resources only are matched, so status and scale updates by built-in controllers are unaffected. Bind it with a ValidatingAdmissionPolicyBinding using `validationActions: [Deny]` and a `namespaceSelector` on `kubernetes.io/metadata.name: kube-system`; start with `[Audit]` to collect the allowlist.

3. **Tighten RBAC on persistence verbs.** Remove `create`/`update`/`patch` on `mutatingwebhookconfigurations`, `clusterrolebindings`, `daemonsets` and `cronjobs` from every non-platform role; grant `approve` on `certificatesigningrequests/approval` only to the controllers that need it. Admission webhooks are not called for webhook configuration objects, so RBAC plus detection is the control there.
4. **Short-lived identity only.** Rely on projected, bound SA tokens; confirm the `LegacyServiceAccountTokenCleanUp` behavior (GA in 1.30) is active on your version, and delete remaining token Secrets after confirming they are unused.
5. **Managed access mappings.**

```bash
# EKS: move to access entries, then retire aws-auth
aws eks update-cluster-config --name prod \
  --access-config authenticationMode=API
# AKS: remove static local admin kubeconfig
az aks update -g rg-prod -n aks-prod --disable-local-accounts
# GKE: ensure legacy ABAC is off
gcloud container clusters update prod --no-enable-legacy-authorization
```

Switching EKS to `API` mode is one-way from `CONFIG_MAP`; migrate entries through `API_AND_CONFIG_MAP` first.

6. **Immutable nodes.** Use managed node groups or node pools with node auto-upgrade or periodic replacement so node-level implants (static pods, systemd units) do not survive; on self-managed nodes, watch the static pod directory with file integrity monitoring.
7. **Restrict where images come from.** Admission policy that only allows signed images from approved registries (see [Malicious workload execution and runtime drift](../32-kubernetes/20-malicious-workload-execution-and-runtime-drift.md)).

### Phase 3 — Roll out

- **Pilot:** run the admission policy in `Audit` mode on one non-production cluster for two weeks; record every legitimate writer to `kube-system` (cloud add-on managers, CNI upgrades, autoscalers).
- **Broad:** apply RBAC reductions and GitOps drift reporting to all clusters; migrate EKS clusters to access entries; disable AKS local accounts after confirming Entra ID access works for every operator and pipeline.
- **Enforce:** switch the policy binding to `Deny`. Risks: managed add-on upgrades failing if their identity is not allowlisted, and break-glass access lost if AKS local accounts are disabled before Entra access is tested. Rollback: change `validationActions` back to `Audit`; AKS local accounts can be re-enabled with `--enable-local-accounts`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Persistence baseline and Git diff | Kubernetes platform team | M |
| Admission policy for system namespaces | Platform security | M |
| RBAC reduction on persistence verbs | Platform security with app teams | M |
| EKS access entries, AKS local accounts, GKE ABAC | Cloud platform / identity | S |
| Node immutability and FIM | SRE | M |
| Audit detections | Detection engineering | S |
| Eviction runbook and exercise | Incident response | S |

## 7. Verification and testing

- **Admission:** with a non-allowlisted identity, a server-side dry run (`kubectl create ... -n kube-system --dry-run=server --as=<user>`) must be rejected with the policy message.
- **RBAC:** `kubectl auth can-i create mutatingwebhookconfigurations --as=system:serviceaccount:<ns>:<sa>` returns `no` for every application SA; repeat for `clusterrolebindings`, `daemonsets`, `certificatesigningrequests/approval` (verb `approve`).
- **Managed access:** `aws eks describe-cluster --query cluster.accessConfig` shows `API`; `az aks show --query disableLocalAccounts` is `true`; `gcloud container clusters describe --format="value(legacyAbac.enabled)"` is empty or `False`.
- **Drift:** create a harmless labelled ConfigMap by hand in a test cluster and confirm the GitOps drift report or prune catches it within the expected interval.
- **Detection:** in a test cluster, create a dummy DaemonSet in `kube-system` with an allowlisted break-glass identity and confirm the alert below fires.
- **Tokens:** `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token` returns only documented exceptions.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs (EKS control-plane `audit` log type in CloudWatch, AKS `kube-audit`/`kube-audit-admin` diagnostic categories, GKE Admin Activity audit logs), CloudTrail for EKS access entry APIs, Azure Activity Log for AKS role assignments, GCP Admin Activity for IAM changes; managed threat detection (GuardDuty EKS Protection, Defender for Containers, GKE Security Command Center findings).
- **Signals:** create/update of DaemonSets, CronJobs or Deployments in `kube-system` by a non-pipeline identity; any write to webhook configurations; ClusterRoleBinding create/patch; CSR approvals; `serviceaccounts/token` requests with long `expirationSeconds`; `aws-auth` ConfigMap updates; CloudTrail `CreateAccessEntry` / `AssociateAccessPolicy`; mirror pods not in the baseline.

```kql
// AKS kube-audit-admin in a Log Analytics workspace (resource-specific table)
AKSAuditAdmin
| where ObjectRef.namespace == "kube-system" or isempty(ObjectRef.namespace)
| where Verb in ("create", "update", "patch")
| extend res = tostring(ObjectRef.resource), user = tostring(User.username)
| where res in ("daemonsets", "cronjobs", "deployments", "mutatingwebhookconfigurations",
                "validatingwebhookconfigurations", "clusterrolebindings",
                "certificatesigningrequests", "configmaps")
| where user !startswith "system:serviceaccount:kube-system:"
    and user !in ("aksService", "masterclient")   // tune to observed managed identities
| project TimeGenerated, user, Verb, res, name = tostring(ObjectRef.name), SourceIps
```

- **Expected false positives:** managed add-on upgrades, CNI and CSI driver updates, autoscalers and cert-manager approving CSRs; allowlist by identity after observation rather than by resource name.

## 9. Incident response playbook

1. **Triage:** establish the window of admin-level access from audit logs and list every write the attacker identity made; diff the live cluster (all object types in Phase 1) against Git and the last known-good baseline.
2. **Contain:** restrict API endpoint access to responders; revoke the entry point (access entry, role assignment, binding, token); scale suspected workloads to zero rather than deleting them until evidence is captured; cordon nodes that ran attacker pods.
3. **Eradicate:** remove every attacker object across all classes in one change window (workloads, CronJobs, webhooks, bindings, SAs and token Secrets, CRDs and controllers, GitOps sources, access mappings), otherwise CronJobs or controllers re-create the rest. Replace affected nodes rather than cleaning them. If CSR approvals, CA key access or certificate signing occurred, rotate the cluster CA (GKE `--start-credential-rotation`, AKS `az aks rotate-certs`; on EKS, where customers cannot rotate the CA, rebuild the cluster).
4. **Recover:** redeploy from Git into a clean or rebuilt cluster; rotate every Secret and cloud credential reachable from the compromised identities; re-verify RBAC and admission controls.
5. **Lessons learned:** add the observed persistence class to the baseline diff and detections; shorten admin access duration; close the initial access vector.

## 10. Implementation checklist

- [ ] Baseline of DaemonSets, CronJobs, webhooks, bindings, SAs, CSRs and mirror pods exported and diffed with Git
- [ ] GitOps drift reporting enabled for system namespaces and cluster-scoped objects
- [ ] Admission policy restricts writes in `kube-system` to the pipeline and managed add-ons
- [ ] Non-platform roles cannot write webhooks, ClusterRoleBindings, DaemonSets or approve CSRs
- [ ] Legacy SA token Secrets removed; only bound short-lived tokens in use
- [ ] EKS clusters use access entries; `aws-auth` retired
- [ ] AKS local accounts disabled; GKE legacy ABAC off
- [ ] Nodes immutable and replaced regularly; static pod path monitored on self-managed nodes
- [ ] Audit alerts on all persistence-capable object types and access-mapping APIs
- [ ] Eviction runbook covers every class, including CA rotation or rebuild

## 11. References

- Kubernetes documentation — "Auditing", "Using RBAC Authorization", "RBAC Good Practices", "Create static Pods", "Validating Admission Policy", "Certificates and Certificate Signing Requests", "Managing Service Accounts"
- Amazon EKS User Guide — "Grant IAM users access to Kubernetes with EKS access entries"; Amazon EKS Best Practices Guide — Security
- Microsoft Learn — "Manage local accounts with AKS-managed Microsoft Entra integration", "Certificate rotation in Azure Kubernetes Service"
- Google Cloud documentation — "Rotate your cluster credentials", "Harden your cluster's security" (GKE)
- MITRE ATT&CK Containers matrix (T1053.007, T1098.006, T1610, T1525)
- OWASP Kubernetes Top 10; CIS Kubernetes Benchmark; NSA/CISA Kubernetes Hardening Guide
