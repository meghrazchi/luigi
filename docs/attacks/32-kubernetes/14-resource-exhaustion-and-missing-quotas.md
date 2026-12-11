# Resource exhaustion and missing quotas

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [Cryptojacking](../11-malware-endpoint/11-cryptojacking.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Weak namespace multi-tenancy isolation](../32-kubernetes/13-weak-namespace-multi-tenancy-isolation.md), [etcd compromise and backup exposure](../32-kubernetes/07-etcd-compromise-and-backup-exposure.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
> **Standards:** CWE-400 / CWE-770 / MITRE ATT&CK T1496 (Resource Hijacking), T1499 (Endpoint Denial of Service)

## 1. Summary

Kubernetes applies no resource limits by default. A pod with no requests or limits can use all of a node's CPU, memory, process IDs and disk. A namespace with no quota can create unlimited pods, volumes, load balancers and API objects. An autoscaler with no ceiling will turn either one into an unbounded cloud bill. A compromised or buggy workload, a cryptominer, or a careless tenant can starve neighbours, evict system pods, fill etcd or slow the API server for the whole cluster. The control that matters most is layered limits: per-container defaults and maximums (LimitRange), per-namespace ceilings (ResourceQuota), node reservations and PID limits in the kubelet, and hard caps on autoscaling.

## 2. How the attack works

The Kubernetes scheduler places pods by their *requests* and the kernel enforces their *limits*. Workloads without either are `BestEffort`. They compete freely for node resources and are evicted first, but only after they have already caused pressure. Exhaustion shows up at several layers:

- **Node compute and memory.** Containers without memory limits can drive a node into memory pressure. The kubelet then evicts pods, and in the worst case the kernel OOM killer kills critical processes. Without `kubeReserved` and `systemReserved`, the kubelet and container runtime themselves can be starved, and the node goes `NotReady`.
- **Process IDs.** A fork bomb or runaway thread pool in one container can use up the node's PID space and break every pod on the node, unless the kubelet sets `podPidsLimit`.
- **Ephemeral storage.** Logs, `emptyDir` volumes and writable container layers fill the node disk and trigger `DiskPressure` evictions of unrelated pods. Requests and limits on `ephemeral-storage` and `emptyDir.sizeLimit` bound this.
- **Object counts and etcd.** Creating huge numbers of ConfigMaps, Secrets, Jobs, Events or custom resources bloats etcd. When the etcd backend quota is reached, the cluster rejects all writes. Completed Jobs and failed pods that are never cleaned up grow the same way.
- **API server load.** Expensive `list` calls across all namespaces, watch storms and misbehaving controllers can starve other clients. API Priority and Fairness (stable since Kubernetes 1.29) only protects critical traffic if flow schemas match the right clients.
- **Priority abuse.** A tenant that can use a high `PriorityClass` can preempt other tenants' pods and evict them from nodes.
- **Cloud spend and quotas.** With no limit, Cluster Autoscaler, Karpenter, GKE node auto-provisioning or the AKS autoscaler will add nodes until a cloud quota or budget stops it. Unlimited `LoadBalancer` Services and PersistentVolumeClaims create billable cloud resources. This is denial of wallet.
- **Resource hijacking.** Attackers who can create pods often deploy cryptominers ([Cryptojacking](../11-malware-endpoint/11-cryptojacking.md)). Missing limits and uncapped autoscaling make that both more profitable for the attacker and more expensive for the victim.

These conditions are common because default namespaces have no quota and many Helm charts ship without resource settings. Teams also often skip limits so that sizing problems do not slow delivery.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Compromised, buggy or greedy workload"] --> A2["Unbounded CPU, memory, PIDs or disk on node"]
    A1 --> A3["Creates many objects, pods or LoadBalancers"]
    A2 --> A4["Neighbour evictions and node NotReady"]
    A3 --> A5["etcd full, API slow, autoscaler adds nodes"]
    A4 --> A6["Cluster-wide outage and cloud cost spike"]
    A5 --> A6
    C1["LimitRange defaults and max per container"] -.blocks.-> A2
    C2["Kubelet reservations, eviction thresholds, podPidsLimit"] -.blocks.-> A4
    C3["ResourceQuota for compute, storage, object counts, priority"] -.blocks.-> A3
    C4["API Priority and Fairness per tenant"] -.blocks.-> A5
    C5["Autoscaler max nodes, Karpenter limits, budgets"] -.blocks.-> A6
    D1["Alerts on quota saturation, node pressure, etcd size, spend anomaly"] -.detects.-> A5
```

## 4. Threat model

- **Preconditions:** an identity or workload can create pods or other objects in a namespace with no ResourceQuota or LimitRange; nodes lack kubelet reservations or PID limits; autoscalers lack ceilings; or a workload is compromised and runs attacker code.
- **Assets at risk / impact:** availability of co-located workloads and system add-ons (DNS, CNI, ingress), control plane responsiveness, etcd write availability, cloud budget and quotas, and clean evidence, since evictions destroy pods along with their logs.
- **Affected environments:** all distributions. Self-managed control planes are also exposed to etcd and API overload directly. EKS, AKS and GKE manage the control plane but still enforce an etcd size limit and API throttling, and node pools, autoscalers and load balancers remain customer-managed. GKE Autopilot applies default requests and per-pod bounds but still needs namespace quotas.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Container | LimitRange with `defaultRequest`, `default` and `max` in every namespace | Prevent | P1 |
| Namespace | ResourceQuota for CPU, memory, storage, ephemeral storage and object counts | Prevent | P1 |
| Namespace | Quota on `services.loadbalancers`, `services.nodeports`, PVC count per StorageClass | Prevent | P1 |
| Scheduling | Quota scoped to PriorityClass; tenants cannot use system priorities | Prevent | P2 |
| Node | `kubeReserved`, `systemReserved`, `evictionHard`, `podPidsLimit` in KubeletConfiguration | Prevent | P1 |
| Control plane | API Priority and Fairness flow schemas per tenant/controller; object cleanup TTLs | Prevent | P2 |
| Autoscaling | Max nodes per pool, Karpenter NodePool `limits`, NAP `--max-cpu/--max-memory`, HPA `maxReplicas` | Prevent | P1 |
| Admission | Reject pods without requests/limits in application namespaces | Prevent | P2 |
| Monitoring | Quota saturation, node pressure, etcd size and cloud spend anomaly alerts | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Namespaces without quotas or limit ranges: compare `kubectl get ns` with `kubectl get resourcequota,limitrange -A`.
- Containers without requests or limits:

```bash
kubectl get pods -A -o json | jq -r '.items[] | . as $p | .spec.containers[]
  | select(.resources.limits.memory == null or .resources.requests.cpu == null)
  | "\($p.metadata.namespace)/\($p.metadata.name) \(.name)"' | sort -u
```

- Node configuration: read the kubelet config (`kubectl get --raw /api/v1/nodes/<node>/proxy/configz`) for `podPidsLimit`, `kubeReserved`, `systemReserved` and `evictionHard`.
- Autoscaler ceilings: EKS managed node group `maxSize` and Karpenter `NodePool.spec.limits`; AKS node pool `--max-count`; GKE node pool max and node auto-provisioning limits.
- Object counts and etcd size: the `apiserver_storage_objects` metric for object counts, and the `apiserver_storage_size_bytes` metric. EKS exposes the latter in control plane metrics.
- Who can use which PriorityClasses, and whether completed Jobs set `ttlSecondsAfterFinished`.

### Phase 2 — Implement

1. **Default and maximum per container** in every namespace, created by the namespace template.

```yaml
apiVersion: v1
kind: LimitRange
metadata: { name: defaults, namespace: team-a }
spec:
  limits:
    - type: Container
      defaultRequest: { cpu: 100m, memory: 128Mi, ephemeral-storage: 256Mi }
      default: { cpu: 500m, memory: 512Mi, ephemeral-storage: 1Gi }
      max: { cpu: "4", memory: 8Gi, ephemeral-storage: 10Gi }
    - type: PersistentVolumeClaim
      max: { storage: 200Gi }
```

2. **Namespace ceilings** for compute, storage, billable objects and object counts.

```yaml
apiVersion: v1
kind: ResourceQuota
metadata: { name: team-a-quota, namespace: team-a }
spec:
  hard:
    requests.cpu: "40"
    requests.memory: 80Gi
    limits.memory: 120Gi
    requests.ephemeral-storage: 200Gi
    requests.storage: 2Ti
    persistentvolumeclaims: "50"
    pods: "300"
    services.loadbalancers: "2"
    services.nodeports: "0"
    count/configmaps: "500"
    count/secrets: "500"
    count/jobs.batch: "200"
```

3. **Restrict high priorities.** Add a ResourceQuota with `scopeSelector` on `PriorityClass` values `system-cluster-critical` and `system-node-critical`, with `pods: "0"`, in every tenant namespace. Set the API server admission configuration `limitedResources` for pods with `matchScopes` on `PriorityClass`, so those priorities can only be consumed where a quota explicitly allows them.
4. **Harden the kubelet.** Set these in managed node templates as well: EKS launch template or AMI bootstrap config, the AKS `--kubelet-config` custom node configuration, and the GKE node system configuration (`--system-config-from-file`, which supports `podPidsLimit`).

```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
podPidsLimit: 4096
kubeReserved: { cpu: 200m, memory: 512Mi, ephemeral-storage: 1Gi }
systemReserved: { cpu: 200m, memory: 512Mi }
evictionHard:
  memory.available: "500Mi"
  nodefs.available: "10%"
  imagefs.available: "15%"
enforceNodeAllocatable: ["pods"]
```

5. **Cap autoscaling.**

```bash
# AKS: bounded cluster autoscaler per node pool
az aks nodepool update -g rg -n apppool --cluster-name prod \
  --update-cluster-autoscaler --min-count 3 --max-count 20
# GKE: bounded node auto-provisioning
gcloud container clusters update prod --enable-autoprovisioning \
  --max-cpu 400 --max-memory 1600
# EKS + Karpenter: set NodePool spec.limits.cpu and spec.limits.memory
```

   Also set `maxReplicas` on every HorizontalPodAutoscaler, and cloud budget alerts per cluster account, subscription or project.
6. **Protect the API server.** Define API Priority and Fairness `FlowSchema` objects that place tenant users and CI service accounts in a dedicated `PriorityLevelConfiguration` with limited concurrency shares. Built-in levels keep protecting system traffic. On managed clusters, follow the provider guidance on which APF objects may be changed.
7. **Clean up automatically.** Set `ttlSecondsAfterFinished` on Jobs, `successfulJobsHistoryLimit` and `failedJobsHistoryLimit` on CronJobs, and `concurrencyPolicy: Forbid` where overlap is unsafe. Check that the kube-controller-manager `--terminated-pod-gc-threshold` is reasonable on self-managed clusters.
8. **Require resources at admission.** Use a policy engine (Kyverno "require requests and limits" sample, Gatekeeper `K8sContainerLimits`, or Azure Policy for AKS built-ins) in `Audit` first, then `Enforce`.
9. **Apply `emptyDir.sizeLimit`** and log rotation (`containerLogMaxSize`, `containerLogMaxFiles` in KubeletConfiguration).

### Phase 3 — Roll out

- **Pilot:** right-size requests using VPA in recommendation mode or observed usage, then apply LimitRange and quota to two namespaces. Watch for `FailedCreate` events caused by `exceeded quota`.
- **Broad:** template quotas for every new namespace; backfill existing namespaces at 1.5–2x current usage; roll the kubelet config out pool by pool through node image updates.
- **Enforce:** admission rejects pods without resources; autoscaler ceilings and budgets are in place for every cluster.
- **Compatibility risks:** too-low memory limits cause OOMKilled restarts; quotas block deploy rollouts that need surge capacity; reserved node capacity reduces allocatable resources; tight PID limits break thread-heavy JVMs. **Rollback:** raise or remove a specific quota; set the admission policy back to `Audit`; roll back the node pool's kubelet config.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Namespace LimitRange and ResourceQuota templates | Kubernetes platform team | S |
| Right-sizing requests and limits | Application teams with SRE | M |
| Kubelet reservations and PID limits | Platform / node image owners | M |
| Autoscaler ceilings and cloud budgets | Platform team + FinOps | S |
| API Priority and Fairness tuning | Platform team | M |
| Admission enforcement of resources | Platform security | S |

## 7. Verification and testing

- `kubectl describe resourcequota -n <ns>` shows hard limits and current usage. A test pod that exceeds `max` must be rejected with a LimitRange error.
- A pod created without resources gets LimitRange defaults: check `kubectl get pod <p> -o jsonpath='{.spec.containers[0].resources}'`.
- In a staging cluster, run an authorized, in-scope stress test of memory, PID and disk within one pod; the node must stay `Ready` and only the offending pod is evicted or throttled.
- Check the kubelet config on each pool via the `configz` endpoint, and confirm that `podPidsLimit` and the reservations are present.
- Confirm autoscaler maxima in IaC plans; a CI policy (OPA/Conftest or Checkov) rejects node pools without a max count.
- Confirm that a pod requesting `system-cluster-critical` priority in a tenant namespace is rejected.

## 8. Detection and monitoring

- **Log sources:** Prometheus with kube-state-metrics and node-exporter, Kubernetes events (`Evicted`, `OOMKilling`, `FailedCreate`), API server metrics (`apiserver_flowcontrol_rejected_requests_total`, `apiserver_storage_objects`), cloud billing and cost-anomaly services (AWS Cost Anomaly Detection, Azure Cost Management alerts, GCP budget alerts), and GuardDuty, Defender for Containers or Security Command Center findings for cryptomining.

```yaml
groups:
  - name: k8s-resource-exhaustion
    rules:
      - alert: NamespaceQuotaNearlyExhausted
        expr: |
          kube_resourcequota{type="used"} / ignoring(type)
          kube_resourcequota{type="hard"} > 0.9
        for: 15m
      - alert: NodeUnderPressure
        expr: kube_node_status_condition{condition=~"MemoryPressure|DiskPressure|PIDPressure",status="true"} == 1
        for: 5m
      - alert: APIRequestsRejectedByAPF
        expr: sum by (priority_level) (rate(apiserver_flowcontrol_rejected_requests_total[5m])) > 1
        for: 10m
```

- **Key signals:** a sudden rise in node count or spend; pods pinned at their CPU limit for hours (a mining pattern); fast growth in object counts; eviction storms; new namespaces with no quota.
- **Expected false positives:** batch jobs and planned load tests; legitimate scale-out during traffic peaks; CI namespaces with bursty object churn. Tune by namespace label.

## 9. Incident response playbook

1. **Triage:** find the namespace and workload consuming resources (`kubectl top pods -A --sort-by=cpu`, quota usage, events), and decide whether it is a bug, a traffic spike or malicious activity such as unknown images or mining pool connections.
2. **Contain:** scale the offending workload to zero or delete it; apply a tight emergency ResourceQuota to the namespace; cordon affected nodes; lower autoscaler maxima temporarily to stop cost growth.
3. **Eradicate:** if malicious, treat as workload compromise. Remove attacker workloads and the creating identity's access, and find how pods were created (audit log). Delete leftover objects that bloat etcd.
4. **Recover:** uncordon or replace nodes; restore evicted system add-ons; on self-managed clusters, compact and defragment etcd if its quota was hit; reconcile cloud resources (load balancers, volumes) created during the event.
5. **Lessons learned:** add missing quotas or limits to the namespace template; adjust alert thresholds; request a billing credit review where applicable.

## 10. Implementation checklist

- [ ] LimitRange with defaults and maximums in every application namespace
- [ ] ResourceQuota for compute, storage, ephemeral storage and object counts
- [ ] `services.loadbalancers` and `services.nodeports` quotas set
- [ ] System PriorityClasses unusable from tenant namespaces
- [ ] Kubelet `podPidsLimit`, reservations and eviction thresholds on every pool
- [ ] Autoscaler max node counts, Karpenter limits or NAP limits configured
- [ ] HPA `maxReplicas` reviewed; cloud budgets and cost anomaly alerts on
- [ ] API Priority and Fairness flow schemas for tenants and CI
- [ ] Job TTLs and CronJob history limits set
- [ ] Admission policy requires requests and limits
- [ ] Quota, node pressure, etcd size and APF rejection alerts in place
- [ ] Runbook for exhaustion and cryptomining events tested

## 11. References

- Kubernetes documentation — "Resource Quotas", "Limit Ranges", "Resource Management for Pods and Containers", "Reserve Compute Resources for System Daemons", "Node-pressure Eviction", "Process ID Limits And Reservations", "API Priority and Fairness", "Pod Priority and Preemption"
- Kubernetes multi-tenancy guidance — fair sharing of control plane and data plane resources
- Amazon EKS Best Practices Guide — Reliability and Cost Optimization; Karpenter documentation — NodePool limits
- Microsoft Learn — "Best practices for basic scheduler features in AKS", "Customize node configuration for AKS node pools"
- Google Cloud — "Node auto-provisioning", "Customizing node system configuration", "GKE Autopilot resource requests"
- CIS Kubernetes Benchmark; NSA/CISA Kubernetes Hardening Guide
- OWASP Kubernetes Security Cheat Sheet
