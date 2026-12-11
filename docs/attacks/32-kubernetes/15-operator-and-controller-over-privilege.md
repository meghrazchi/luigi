# Operator and controller over-privilege

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [Kubernetes workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md), [GitOps controller compromise (Argo CD, Flux)](../32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md), [Helm chart and manifest supply chain risks](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md), [Malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md)
> **Standards:** CWE-250 / CWE-441 / MITRE ATT&CK T1552.007 (Unsecured Credentials: Container API), T1610 (Deploy Container)

## 1. Summary

Operators and controllers are long-running pods that call the Kubernetes API, and often cloud APIs, on behalf of everyone else. To work "out of the box" across every namespace, many ship with ClusterRoles that read all Secrets, create pods and RBAC objects, or use wildcard rules, plus cloud identities with broad rights. Compromising one operator, through a software flaw, a stolen token or a crafted custom resource, then gives the attacker the operator's full privileges. Those privileges are often equal to cluster-admin and can reach into the cloud account. What matters most is to give each controller only the namespaces, resources and cloud actions it needs, and to treat controller pods and their identities as Tier-0 assets.

## 2. How the attack works

The operator pattern pairs a custom resource definition (CRD) with a controller that reconciles it. The controller's service account holds whatever RBAC the chart or Operator Lifecycle Manager (OLM) bundle requested. The controller runs with those rights continuously, whoever submitted the custom resource.

In depth:
- **Broad default RBAC.** Charts commonly grant cluster-wide `get/list/watch` on Secrets, `create` on pods, deployments or jobs, `*` on the operator's own API group, and sometimes `escalate`, `bind` or `impersonate` so they can create RBAC for the workloads they manage. Any of these is admin-equivalent (see [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), which covers the RBAC verbs themselves).
- **Controller compromise.** A remote code execution in the controller, or in a component it parses input with, hands over its token. The 2025 ingress-nginx admission controller vulnerabilities ("IngressNightmare", CVE-2025-1974) showed this pattern. The controller could read Secrets cluster-wide, so code execution in it exposed every Secret in the cluster.
- **Confused deputy through custom resources.** A user allowed only to create a custom resource can make the operator do things the user cannot. Examples: reference a Secret or ConfigMap in another namespace, set a pod template field such as `privileged` or `hostPath` that the operator copies into a workload, or name a service account to run as. Unless the operator checks the requester's own rights, it becomes an escalation proxy (CWE-441).
- **Privileged DaemonSets on every node.** Agents such as CNI plugins, CSI drivers, monitoring and security agents run on every node with powerful tokens. Unit 42's 2022 research on "trampoline pods" showed that node compromise in many popular platforms could become cluster-admin by borrowing these tokens.
- **Aggregated ClusterRoles.** Operators often label their ClusterRoles with `rbac.authorization.k8s.io/aggregate-to-admin` or `aggregate-to-edit`. That silently gives every namespace admin or editor new rights over the operator's resources, which may themselves be powerful.
- **Cloud-bridging controllers.** Infrastructure controllers hold cloud identities: AWS Load Balancer Controller, Karpenter, ExternalDNS, AWS Controllers for Kubernetes (ACK), Crossplane providers, GKE Config Connector, Azure Service Operator and AKS add-on identities. A Config Connector or Crossplane identity with project Owner or subscription Contributor rights, or a Karpenter role with broad `iam:PassRole`, turns "can create a custom resource" into "can change the cloud account".
- **Shared namespaces.** Controllers deployed into `kube-system` or a shared tools namespace sit beside other privileged identities. Anyone who can create pods there can mount the controller's service account.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker reaches operator - RCE, stolen token, or crafted custom resource"] --> A2["Acts with operator service account rights"]
    A2 --> A3["Reads all Secrets or creates privileged pods"]
    A2 --> A4["Uses operator cloud identity"]
    A3 --> A5["Cluster-admin equivalent control"]
    A4 --> A6["Cloud account changes"]
    C1["Namespace-scoped operators and resourceNames-scoped RBAC"] -.blocks.-> A3
    C2["CRD CEL validation and admission policy on custom resources"] -.blocks.-> A1
    C3["Operator checks requester rights - SubjectAccessReview, ReferenceGrant"] -.blocks.-> A2
    C4["Least-privilege cloud roles with conditions and PassRole limits"] -.blocks.-> A6
    C5["Dedicated namespace and nodes, PSA restricted, pinned images"] -.blocks.-> A1
    D1["Audit alert on operator SA acting outside baseline or from non-pod source"] -.detects.-> A2
```

## 4. Threat model

- **Preconditions:** an operator or controller with broad cluster or cloud privileges, and one of: an exploitable flaw in it, access to its token (node, namespace or etcd access), or rights to create the custom resources it reconciles without validation.
- **Assets at risk / impact:** all Secrets the operator can read; ability to create workloads and RBAC; resources managed in the cloud account (load balancers, DNS, IAM, databases); cluster integrity, since compromised operators can quietly maintain attacker objects.
- **Affected environments:** any cluster running third-party or in-house operators, through Helm, OLM (OpenShift OperatorHub), EKS add-ons, AKS extensions and add-ons, GKE managed components, or Config Connector and Crossplane control planes.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Inventory | Register of every controller: RBAC, cloud identity, namespaces watched, owner | Prevent | P1 |
| RBAC | Namespace-scoped install (`watchNamespace`, OLM OperatorGroup `targetNamespaces`); no wildcards | Prevent | P1 |
| RBAC | `resourceNames` on Secrets; no `escalate`, `bind`, `impersonate` unless reviewed | Prevent | P1 |
| RBAC | Review and restrict `aggregate-to-*` labels on operator ClusterRoles | Prevent | P2 |
| Input | CRD `x-kubernetes-validations` and admission policies on custom resource fields | Prevent | P1 |
| Design | Operators verify requester rights for cross-namespace refs (SubjectAccessReview, ReferenceGrant) | Prevent | P2 |
| Cloud | Least-privilege IRSA/Pod Identity, Workload Identity and managed identity roles with conditions | Prevent | P1 |
| Runtime | Dedicated namespace, PSA `restricted`, read-only root FS, digest-pinned images, dedicated nodes for Tier-0 controllers | Prevent | P2 |
| Monitoring | Baseline operator API usage; alert on new verbs, resources or source IPs | Detect | P1 |
| Patch | Track controller CVEs and upgrade on a defined SLA | Prevent | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every service account bound to a ClusterRole, with the role's rules, and mark those with Secret read, pod or workload create, RBAC write, webhook write or wildcards.

```bash
kubectl get clusterrolebindings -o json | jq -r '.items[]
  | select(.subjects[]?.kind=="ServiceAccount")
  | "\(.roleRef.name)\t\([.subjects[] | select(.kind=="ServiceAccount")
      | "\(.namespace)/\(.name)"] | join(","))"' | sort
kubectl get clusterroles -o json | jq -r '.items[]
  | select(any(.rules[]?; ((.resources // []) | index("secrets"))
      and ((.verbs // []) | (index("list") or index("*")))))
  | .metadata.name'
```

- Find ClusterRoles carrying `aggregate-to-admin`, `aggregate-to-edit` or `aggregate-to-view` labels, and the rules they add.
- For each controller with a cloud identity, list the attached policies or roles: EKS IRSA role annotations and Pod Identity associations (`aws eks list-pod-identity-associations`), AKS add-on and workload identities, GKE Workload Identity bindings, and the Config Connector service account.
- For each CRD, check whether the operator copies user-supplied pod template fields, Secret references or service account names into the objects it creates.
- Use RBAC analysis tools (rbac-tool, KubiScan, Kubescape) to rank risky identities.

### Phase 2 — Implement

1. **Prefer namespace-scoped installs.** Set chart values such as `watchNamespace`, `rbac.namespaced` or `clusterScoped: false` where offered. In OLM, use an `OperatorGroup` with explicit `targetNamespaces`. Run one instance per tenant if needed instead of one cluster-wide instance.
2. **Rewrite over-broad RBAC.** Fork or override chart RBAC so Secret access is limited to named Secrets, and so the operator can create only the resource kinds it actually manages.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: db-operator, namespace: team-a }
rules:
  - apiGroups: ["db.example.com"]
    resources: ["postgresclusters", "postgresclusters/status"]
    verbs: ["get", "list", "watch", "update", "patch"]
  - apiGroups: ["apps"]
    resources: ["statefulsets"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["team-a-db-credentials"]
    verbs: ["get", "update"]
```

3. **Validate custom resource input.** Add CEL rules to CRDs you own, and admission policies for third-party CRDs, that reject dangerous fields and cross-namespace references.

```yaml
# Fragment of a CRD openAPIV3Schema
spec:
  type: object
  x-kubernetes-validations:
    - rule: "!has(self.podTemplate) || !has(self.podTemplate.hostNetwork) || !self.podTemplate.hostNetwork"
      message: "hostNetwork is not allowed"
    - rule: "!has(self.secretRef) || !has(self.secretRef.namespace)"
      message: "secretRef must refer to the same namespace"
```

4. **Make in-house operators check the requester.** Before acting on a cross-namespace reference or a sensitive field, an operator should check whether the submitting user could do the action directly. It can use a `SubjectAccessReview` against the user recorded by an admission webhook, or require a target-side grant object, as Gateway API `ReferenceGrant` does. Pods the operator creates should still go through Pod Security Admission.
5. **Least-privilege cloud identities.**

```bash
# EKS Pod Identity: bind a narrowly scoped role to the controller's SA only
aws eks create-pod-identity-association --cluster-name prod \
  --namespace kube-system --service-account aws-load-balancer-controller \
  --role-arn arn:aws:iam::111122223333:role/prod-alb-controller
# GKE Config Connector: grant per-namespace GSAs narrow roles, not project Owner
gcloud projects add-iam-policy-binding my-proj \
  --member "serviceAccount:cnrm-team-a@my-proj.iam.gserviceaccount.com" \
  --role roles/pubsub.admin
```

   For Karpenter, restrict `iam:PassRole` to the node role only. For Crossplane and Azure Service Operator, use one provider config per namespace or tenant, each with a scoped identity. On AKS, review the role assignments of add-on managed identities, such as the AGIC and monitoring identities, and scope them to the node or application resource group.
6. **Isolate controller pods.** Run each Tier-0 controller in its own namespace, with PSA `restricted` where possible, digest-pinned images, and no other workloads that could mount its service account. For the most privileged controllers, use a dedicated tainted node pool. Split webhook and controller service accounts so a webhook RCE does not carry reconcile rights.
7. **Control aggregation.** Remove or narrow `aggregate-to-admin` and `aggregate-to-edit` labels on ClusterRoles that grant powerful custom resources, and grant them explicitly to the teams that need them.
8. **Patch on an SLA.** Subscribe to security advisories for every controller, and track versions in the controller register. Use managed add-ons (EKS add-ons, AKS extensions, GKE managed components) where they exist, so the provider patches them.

### Phase 3 — Roll out

- **Pilot:** re-scope one well-understood operator (for example a database operator) in staging; run its end-to-end tests and watch for `forbidden` errors in its logs.
- **Broad:** work through the register from most to least privileged; ship RBAC overrides in GitOps; add CRD validation for in-house operators.
- **Enforce:** CI rejects new charts with ClusterRoles containing wildcards, cluster-wide Secret read, or `escalate`/`bind`/`impersonate` unless an exception is recorded.
- **Compatibility risks:** operators that expect cluster scope may fail silently when restricted; upgrades may reintroduce chart RBAC; some vendor operators do not support namespace mode. **Rollback:** reapply the chart's default RBAC from Git for the affected operator; keep the narrower version in a branch; document any remaining exception with its owner.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Controller register and RBAC analysis | Platform security | M |
| Namespace-scoped installs and RBAC overrides | Kubernetes platform team | L |
| CRD validation and requester checks for in-house operators | Operator developers | M |
| Cloud identity right-sizing | Cloud security + platform team | M |
| Controller isolation and patch SLA | Platform team | M |

## 7. Verification and testing

- `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<operator-sa>` and `-n <unrelated-ns>` show only the intended verbs; `kubectl auth can-i list secrets -A --as=...` returns `no` for re-scoped operators.
- In staging, submit custom resources with a cross-namespace `secretRef`, `hostNetwork: true` or a foreign service account; the API server or operator must reject them.
- For cloud identities, use IAM Access Analyzer policy validation (AWS), Azure role assignment reviews, or GCP IAM Recommender to confirm no unused broad rights remain.
- CI test: render each chart and fail on risky ClusterRole rules (Kubescape, Checkov, or a Conftest policy).
- Re-run the RBAC risk ranking after each change; the count of admin-equivalent service accounts should fall.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs (EKS CloudWatch, AKS `kube-audit`, GKE Cloud Audit Logs), cloud control-plane logs for controller identities (CloudTrail, Azure Activity Log, GCP Admin Activity), runtime sensors (Falco, GuardDuty Runtime Monitoring, Defender for Containers).
- **Key signals:** an operator service account using verbs or resources outside its baseline; operator tokens used from a source IP that is not a pod IP, or with a `kubectl` user agent; operator identities creating RoleBindings, `pods/exec` or webhooks; cloud identities of controllers calling IAM or creating resources outside their usual services.

```spl
index=k8s_audit sourcetype=kube:apiserver:audit  ``` index name is a placeholder ```
| spath user.username
| search user.username="system:serviceaccount:*"
| lookup operator_baseline.csv username AS user.username OUTPUT allowed_resources
| where isnotnull(allowed_resources)
| eval res='objectRef.resource'
| where NOT like(allowed_resources, "%".res."%")
   OR like(userAgent, "kubectl%")
| stats count values(verb) values(res) values(sourceIPs{}) by user.username
```

- **Expected false positives:** operator upgrades that add new resource kinds; first-time reconciliation after install; vendor support sessions. Refresh the baseline lookup during change windows.

## 9. Incident response playbook

1. **Triage:** confirm which controller identity was abused and how (RCE, token use from outside, crafted custom resource); pull audit and cloud logs for that identity over the exposure window.
2. **Contain:** scale the controller to zero, or remove its ClusterRoleBinding; revoke its cloud role association or credentials; delete suspicious custom resources; block egress from the controller namespace.
3. **Eradicate:** remove objects the identity created (pods, RoleBindings, webhooks, cloud resources); patch or replace the controller image; recreate the service account to invalidate tokens.
4. **Recover:** rotate every Secret the controller could read, starting with cloud and database credentials; redeploy the controller with reduced RBAC and validated custom resources; reconcile from GitOps.
5. **Lessons learned:** update the controller register and RBAC baseline; add CRD validation or requester checks for the abused path; add a detection for the observed behaviour.

## 10. Implementation checklist

- [ ] Register of all operators and controllers with RBAC, cloud identity and owner
- [ ] No controller with wildcard rules or cluster-wide Secret list/watch without an exception
- [ ] Namespace-scoped installs used where the operator supports them
- [ ] `escalate`, `bind` and `impersonate` grants to controllers reviewed and minimized
- [ ] Aggregated ClusterRole labels reviewed
- [ ] CRD CEL validation and admission policies on risky custom resource fields
- [ ] In-house operators check requester rights for cross-namespace references
- [ ] Controller cloud identities least-privilege, with PassRole and Owner-level grants removed
- [ ] Tier-0 controllers isolated in their own namespaces and, if needed, nodes
- [ ] Controller CVE tracking and patch SLA in place
- [ ] Audit detections for controller behaviour outside baseline
- [ ] Secret rotation runbook for controller compromise tested

## 11. References

- Kubernetes documentation — "Operator pattern", "RBAC Good Practices", "Using RBAC Authorization" (aggregated ClusterRoles), "Validation rules" for CustomResourceDefinitions
- Operator Lifecycle Manager documentation — OperatorGroups and target namespaces
- Kubernetes security advisories for ingress-nginx (CVE-2025-1974 and related)
- Palo Alto Networks Unit 42 — research on privileged DaemonSets ("trampoline pods") in managed Kubernetes platforms
- Amazon EKS documentation — EKS Pod Identity, IAM roles for service accounts, Karpenter security guidance
- Microsoft Learn — AKS managed identities and add-on identities; Azure Service Operator documentation
- Google Cloud — Config Connector security and namespaced mode; Workload Identity Federation for GKE
- OWASP Kubernetes Top 10 — K03 Overly Permissive RBAC Configurations
