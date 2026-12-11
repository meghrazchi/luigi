# Weak namespace multi-tenancy isolation

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Resource exhaustion and missing quotas](../32-kubernetes/14-resource-exhaustion-and-missing-quotas.md), [Service exposure via NodePort, LoadBalancer and externalIPs](../32-kubernetes/11-service-exposure-via-nodeport-loadbalancer-and-externalips.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md)
> **Standards:** CWE-653 / CWE-284 / MITRE ATT&CK T1613 (Container and Resource Discovery), T1611 (Escape to Host)

## 1. Summary

A Kubernetes namespace is a naming and policy scope, not a security boundary. Teams or customers that share a cluster also share the nodes and their kernels, the control plane, cluster DNS, cluster-scoped resources, and often ingress hostnames and storage. Any of these shared layers can let one tenant observe, disrupt or take over another. What matters most is to decide on purpose whether tenants are trusted ("soft" multi-tenancy). Then build each isolation layer to match that trust level, and give each tenant a separate cluster, or at least separate nodes and a sandboxed runtime, when tenants do not trust each other.

## 2. How the attack works

Namespaces scope object names, RBAC Roles, ResourceQuotas, NetworkPolicies and Pod Security Admission labels. Clusters often treat a namespace per team or per customer as if it were a hard wall. Isolation fails in the layers the namespace does not cover.

In depth:
- **Shared nodes and kernel.** By default, pods from different namespaces are scheduled onto the same nodes. One container escape, kernel bug or privileged pod in any tenant reaches every co-located tenant's processes, mounted secrets and memory. Taints and tolerations alone do not separate tenants: a tenant can add a matching toleration to its own pod spec unless admission control stops it.
- **Self-service weakening of isolation.** Namespaces are cluster-scoped objects. If a tenant can `update` or `patch` its own namespace, it can change the `pod-security.kubernetes.io/enforce` label to `privileged`, or add the labels that another team's NetworkPolicy `namespaceSelector` trusts.
- **Cluster-scoped resources.** CRDs, ClusterRoles, StorageClasses, IngressClasses, PriorityClasses, PersistentVolumes and admission webhooks are global. A tenant who can create any of these affects every other tenant. Operators installed for one team often watch every namespace (see [Operator and controller over-privilege](../32-kubernetes/15-operator-and-controller-over-privilege.md)).
- **Cluster-wide DNS and Service networking.** Cluster DNS resolves every Service in every namespace, so tenants can enumerate each other. Without cluster-wide deny rules, pods reach other tenants' Services directly. Flat networking itself is covered in the east-west segmentation plan.
- **Shared ingress and hostnames.** With a shared ingress controller, any tenant that can create an Ingress or HTTPRoute can claim a hostname or path that belongs to another tenant. Conflicting rules can capture another tenant's traffic or TLS certificate.
- **Cross-namespace references.** `Service` type `ExternalName`, Gateway API routes, operator custom resources and Ingress annotations can point at objects in other namespaces. Unless the target namespace explicitly allows it, for example with a Gateway API `ReferenceGrant`, these references cross the tenant boundary.
- **Storage reuse.** PersistentVolumes with a `Retain` reclaim policy, or hostPath and local volumes on shared nodes, can expose one tenant's data to the next claimant.
- **Shared control plane.** One tenant flooding the API server, or filling etcd with objects, degrades everyone (see [Resource exhaustion and missing quotas](../32-kubernetes/14-resource-exhaustion-and-missing-quotas.md)).

The Kubernetes multi-tenancy guidance describes a range of models: namespace-per-tenant with policy layers, virtual control planes such as vcluster or hosted control planes, and cluster-per-tenant. Isolation gets stronger along that range, and so does cost. Real incidents in shared platforms (CI runners, notebook services, managed PaaS on Kubernetes) usually combine a weak runtime boundary with an assumed namespace wall.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Tenant A identity or compromised tenant A pod"] --> A2["Discovers other tenants via DNS and API"]
    A2 --> A3["Weakens own namespace - PSA label, tolerations, cluster-scoped objects"]
    A3 --> A4["Schedules onto shared node or claims shared hostname"]
    A4 --> A5["Reads or disrupts tenant B workloads, data and traffic"]
    C1["Tenant RBAC scoped to namespace, no namespace patch"] -.blocks.-> A3
    C2["Admission policy protects namespace labels, tolerations and hostnames"] -.blocks.-> A3
    C3["Dedicated node pools per tenant plus sandboxed runtime"] -.blocks.-> A4
    C4["Cluster-wide deny between tenants and ReferenceGrant for cross-namespace refs"] -.blocks.-> A5
    C5["Separate clusters or virtual control planes for untrusted tenants"] -.blocks.-> A1
    D1["Audit alert on namespace label changes and cross-tenant access"] -.detects.-> A3
    D2["Admission denials for foreign hostnames or tolerations"] -.detects.-> A4
```

## 4. Threat model

- **Preconditions:** several teams, customers or trust levels share one cluster; tenant identities can create workloads; at least one isolation layer (RBAC, admission, nodes, network, ingress, storage) is missing or under tenant control.
- **Assets at risk / impact:** other tenants' secrets, data volumes and traffic; ingress hostnames and TLS certificates; availability of shared nodes and control plane; in SaaS platforms, breach of customer-data segregation obligations.
- **Affected environments:** upstream Kubernetes, EKS, AKS, GKE and OpenShift clusters used as shared internal platforms, CI/build farms, ML/notebook platforms, and SaaS products that run customer workloads.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Documented tenancy model; untrusted tenants get separate clusters or virtual control planes | Prevent | P1 |
| Identity | Namespace-scoped RoleBindings via EKS access entries, Azure RBAC for Kubernetes, GKE Google Groups for RBAC | Prevent | P1 |
| Identity | No tenant rights on namespaces or cluster-scoped resources | Prevent | P1 |
| Admission | Protect PSA and tenant labels; deny tenant-set tolerations and node selectors outside their pool | Prevent | P1 |
| Compute | Dedicated node pools per tenant or trust tier; gVisor, Kata or Fargate for untrusted code | Prevent | P1 |
| Network | Cluster-wide tenant-to-tenant deny keyed on immutable `kubernetes.io/metadata.name` | Prevent | P1 |
| Ingress | Hostname ownership enforced per tenant; Gateway API `ReferenceGrant` for cross-namespace refs | Prevent | P2 |
| Storage | `Delete` reclaim policy for tenant volumes; no hostPath/local volumes for tenants | Prevent | P2 |
| Fairness | ResourceQuota, LimitRange and API Priority and Fairness per tenant | Prevent | P2 |
| Monitoring | Audit alerts on namespace label changes, cluster-scoped creates, cross-tenant reads | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Write down which namespaces belong to which tenant and the trust level of each tenant: same company and same team, same company with different data classification, or external customers or untrusted code.
- For each tenant identity, check namespace and cluster-scope rights: `kubectl auth can-i --list --as=<user> --as-group=<group> -n <other-tenant-ns>` and `kubectl auth can-i patch namespaces --as=...`.
- List namespaces whose PSA labels or tenant labels could be changed by non-platform identities; list NetworkPolicies whose `namespaceSelector` matches on mutable custom labels instead of `kubernetes.io/metadata.name`.
- Check scheduling: which node pools host which tenants (`kubectl get pods -A -o wide`), and whether tenants set their own `tolerations`, `nodeSelector` or `runtimeClassName`.
- Inventory shared ingress controllers and Gateways; find duplicate hostnames across namespaces; list `ExternalName` Services and cross-namespace route references.
- List PersistentVolumes with `Retain` and any tenant pods using hostPath or local volumes.

### Phase 2 — Implement

1. **Choose the model per trust level.** Trusted internal teams can use namespace-per-tenant with the controls below. External customers, and anyone running arbitrary code, get a cluster per tenant, a virtual control plane, or at least dedicated nodes plus a sandboxed runtime.
2. **Scope human and CI access to namespaces using the managed-service bindings.**

```bash
# EKS: namespace-scoped access policy for a team role
aws eks associate-access-policy --cluster-name prod \
  --principal-arn arn:aws:iam::111122223333:role/team-a-dev \
  --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy \
  --access-scope type=namespace,namespaces=team-a
# AKS with Azure RBAC for Kubernetes: assignment scoped to one namespace
az role assignment create --role "Azure Kubernetes Service RBAC Writer" \
  --assignee "<team-a-group-object-id>" --scope "${AKS_ID}/namespaces/team-a"
# GKE: bind Google Groups (Google Groups for RBAC) in namespace RoleBindings only
```

3. **Protect namespace security labels.** Tenants should have no `update`/`patch` on namespaces. As a backstop, deny label changes from anyone outside the platform group.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: protect-namespace-labels }
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["UPDATE"]
        resources: ["namespaces"]
  matchConditions:
    - name: not-platform
      expression: "!('platform-admins' in request.userInfo.groups)"
  validations:
    - expression: >-
        ['tenant', 'pod-security.kubernetes.io/enforce'].all(k,
          object.metadata.?labels[?k].orValue('') ==
          oldObject.metadata.?labels[?k].orValue(''))
      message: "Tenant and Pod Security labels are managed by the platform team."
```

   Bind it with a `ValidatingAdmissionPolicyBinding` using `validationActions: [Deny]`. Optional-field CEL syntax needs Kubernetes 1.29 or later.

4. **Pin tenants to their node pool.** Taint each tenant's pool (`tenant=team-a:NoSchedule`) and admit pods only if their `nodeSelector` matches the tenant label of their namespace. A Kyverno mutate rule can inject the selector and toleration instead, so tenants do not set them.

```yaml
# ValidatingAdmissionPolicy validation fragment on pods/CREATE in tenant namespaces
validations:
  - expression: >-
      has(object.spec.nodeSelector) && 'tenant' in object.spec.nodeSelector &&
      object.spec.nodeSelector['tenant'] == namespaceObject.metadata.labels['tenant']
    message: "Pods must run on their own tenant node pool."
  - expression: "!has(object.spec.runtimeClassName) || object.spec.runtimeClassName == 'gvisor'"
    message: "Only the sandboxed runtime class is allowed for tenant workloads."
```

5. **Sandbox untrusted code.** GKE: create a pool with `gcloud container node-pools create sandbox --cluster prod --sandbox type=gvisor` and set `runtimeClassName: gvisor`. AKS: use Pod Sandboxing, which is Kata-based and gives VM isolation per pod. EKS: run untrusted tenants on Fargate profiles for per-pod VM isolation, or on dedicated managed node groups.
6. **Cluster-wide tenant network walls.** Use an AdminNetworkPolicy, Calico `GlobalNetworkPolicy` or Cilium `CiliumClusterwideNetworkPolicy` that tenants cannot override. Match namespaces on the immutable `kubernetes.io/metadata.name` label, or on labels the step 3 policy protects. Per-namespace rules are described in the east-west segmentation plan.
7. **Enforce hostname ownership.** Allow each tenant only hostnames under its own domain, and require a `ReferenceGrant` for cross-namespace Gateway API references.

```yaml
# VAP validation fragment for networking.k8s.io/v1 Ingress CREATE/UPDATE
validations:
  - expression: >-
      object.spec.rules.all(r, has(r.host) &&
        r.host.endsWith('.' + namespaceObject.metadata.labels['tenant'] + '.apps.example.com'))
    message: "Ingress hosts must be under the tenant's own subdomain."
```

8. **Block cross-tenant shortcuts.** Deny `ExternalName` Services, hostPath and local volumes, and tenant-created PriorityClasses, StorageClasses, CRDs and webhooks. Set `reclaimPolicy: Delete` on tenant StorageClasses.
9. **Apply fairness per tenant** with ResourceQuota, LimitRange and an API Priority and Fairness FlowSchema per tenant group (see [Resource exhaustion and missing quotas](../32-kubernetes/14-resource-exhaustion-and-missing-quotas.md)).
10. **Automate tenant onboarding.** Create namespaces, labels, quotas, RoleBindings and network policies from a single template (GitOps, Capsule tenants, or a platform API), so no tenant gets an incomplete set.

### Phase 3 — Roll out

- **Pilot:** apply the admission policies with `validationActions: [Audit, Warn]` and onboard one tenant to its own node pool; review audit annotations for a week.
- **Broad:** migrate tenants namespace by namespace. Move untrusted workloads to sandboxed or dedicated pools first, then switch policies to `Deny`.
- **Enforce:** tenant onboarding happens only through the template; any namespace without the tenant label is rejected by policy.
- **Compatibility risks:** shared add-ons (logging DaemonSets, mesh sidecars) need tolerations on every pool. gVisor does not support some syscalls and host features. Moving tenants to dedicated pools raises cost. Ingress host rules may break existing vanity domains. **Rollback:** switch the binding back to `Audit`; remove a tenant taint temporarily; keep exemptions in a reviewed list.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tenancy model and trust classification | Security architecture + platform lead | S |
| Namespace-scoped access via EKS/AKS/GKE bindings | Kubernetes platform team | M |
| Admission policies for labels, scheduling, hostnames | Platform team | M |
| Dedicated and sandboxed node pools | Platform team + FinOps | L |
| Cluster-wide network walls | Network/platform team | M |
| Automated tenant onboarding template | Platform engineering | M |

## 7. Verification and testing

- Impersonate each tenant group: `kubectl auth can-i --list -n <other-tenant-ns> --as=<u> --as-group=<g>` returns nothing useful; `kubectl auth can-i patch namespace/<own-ns>` returns `no`.
- In a test cluster, try to relabel a tenant namespace to `privileged`, schedule a pod with a foreign tenant toleration, and create an Ingress for another tenant's host; each must be rejected with the policy message.
- Run a connectivity test pod in tenant A; connections to tenant B Services must fail, while DNS resolution may still succeed. Treat Service names as non-secret.
- Confirm sandboxing: `kubectl get pod <p> -o jsonpath='{.spec.runtimeClassName}'` and node pool labels show the expected runtime for untrusted tenants.
- CI: unit-test the admission policies with `kubectl apply --dry-run=server` against fixture manifests, or with the Kyverno CLI `kyverno test`.
- Periodically list PVs in `Released` state with `Retain` and confirm none hold tenant data.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs (CloudWatch Logs for EKS, Azure Monitor `AKSAudit`/`kube-audit` for AKS, Cloud Logging for GKE), admission policy audit annotations, ingress controller logs.
- **Key signals:** updates to namespace labels; tenant identities creating cluster-scoped objects; tenant identities reading in other tenants' namespaces; new Ingress hosts that already exist elsewhere; pods with tenant tolerations in the wrong namespace.

```sql
-- CloudWatch Logs Insights over the EKS audit log group
fields @timestamp, user.username, verb, objectRef.resource, objectRef.namespace, objectRef.name
| filter objectRef.resource = "namespaces" and verb in ["update", "patch"]
| filter user.username not like /^(system:serviceaccount:kube-system|eks:)/
| sort @timestamp desc
| limit 200
```

- **Expected false positives:** platform automation and GitOps controllers that manage namespaces; tenant onboarding jobs; break-glass admins. Allowlist these by identity and alert on everything else.

## 9. Incident response playbook

1. **Triage:** identify the tenant identity or pod, which other namespaces it touched, and which nodes it shared with other tenants (`kubectl get pods -A -o wide --field-selector spec.nodeName=<node>`).
2. **Contain:** remove the tenant's RoleBindings or access entry; cordon and drain shared nodes the tenant used; apply a deny-all network policy to the tenant namespace; revert any relabelled namespace.
3. **Eradicate:** delete unauthorized cluster-scoped objects, Ingresses and cross-namespace references; replace nodes that ran the tenant's workloads if a node compromise is suspected.
4. **Recover:** rotate secrets of co-located tenants whose pods ran on affected nodes; restore tenant routes and certificates; notify affected tenants under contractual or regulatory obligations.
5. **Lessons learned:** move the affected tenant class to a stronger isolation tier if needed; add the bypass to admission tests and onboarding templates.

## 10. Implementation checklist

- [ ] Tenancy model documented with trust tiers and the isolation required for each
- [ ] Untrusted tenants on separate clusters, virtual control planes or sandboxed node pools
- [ ] Tenant access bound to namespaces only (EKS access entries, Azure RBAC, GKE Groups)
- [ ] Tenants have no rights on namespaces or cluster-scoped resources
- [ ] Admission policy protects tenant and PSA namespace labels
- [ ] Tenant pods pinned to their node pool; tolerations and runtimeClass enforced
- [ ] Cluster-wide tenant-to-tenant network deny using immutable namespace labels
- [ ] Ingress and Gateway hostnames restricted per tenant; ReferenceGrant required
- [ ] ExternalName Services, hostPath and Retain volumes blocked for tenants
- [ ] Per-tenant ResourceQuota, LimitRange and API priority levels
- [ ] Tenant onboarding fully templated
- [ ] Audit alerts on namespace label changes and cross-tenant access

## 11. References

- Kubernetes documentation — "Multi-tenancy", "Namespaces", "Pod Security Admission", "Validating Admission Policy", "Runtime Class"
- Gateway API documentation — "ReferenceGrant"
- Amazon EKS Best Practices Guide — Multi-tenancy; Amazon EKS documentation — access entries and access policies
- Microsoft Learn — "Best practices for cluster isolation in AKS", "Pod Sandboxing with AKS", "Azure RBAC for Kubernetes authorization"
- Google Cloud — "GKE enterprise multi-tenancy best practices", "GKE Sandbox", "Google Groups for RBAC"
- NSA/CISA Kubernetes Hardening Guide; CIS Kubernetes Benchmark
- Kubernetes SIG Multi-tenancy — Network Policy API (AdminNetworkPolicy)
