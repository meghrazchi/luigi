# Kubernetes audit logging gaps

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md), [Kubernetes persistence mechanisms](../32-kubernetes/19-kubernetes-persistence-mechanisms.md), [Ephemeral container, exec and debug abuse](../32-kubernetes/21-ephemeral-container-exec-and-debug-abuse.md), [etcd compromise and backup exposure](../32-kubernetes/07-etcd-compromise-and-backup-exposure.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md)
> **Standards:** CWE-778 (Insufficient Logging) / MITRE ATT&CK T1562.008 (Impair Defenses: Disable or Modify Cloud Logs) / OWASP Kubernetes Top 10 K05 Inadequate Logging and Monitoring

## 1. Summary

The Kubernetes API server audit log is the only authoritative record of who read Secrets, created workloads, changed RBAC or opened exec sessions, yet it is off by default on self-managed clusters and on EKS, often reduced to "admin-only" categories on AKS to save cost, and missing reads on GKE unless Data Access logging is enabled. Even when enabled, it cannot see activity that bypasses the API server (kubelet, container runtime, etcd, node shells), and a badly written policy can leak Secret values into the log itself. Attackers do not need to tamper with logging when it was never configured. The control that matters most is a deliberate, verified audit pipeline per cluster: a policy (or managed category set) that captures Secret access, workload and RBAC writes and exec at the right level, shipped off-cluster to a store the cluster's admins cannot alter, with alerts on silence. Cloud-account log tampering is covered in [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md); this plan covers the Kubernetes-specific gaps.

## 2. How the attack works

This is a defensive gap rather than an exploit: attackers benefit from whatever the audit pipeline fails to record, and sometimes widen the gap deliberately.

In depth:
- **Never enabled.** kubeadm and many self-managed distributions start `kube-apiserver` without `--audit-policy-file`, so no audit events exist. On EKS, control-plane log types (`api`, `audit`, `authenticator`, `controllerManager`, `scheduler`) are all disabled by default. On AKS nothing is collected until a diagnostic setting is created.
- **Wrong scope.** AKS offers `kube-audit` (everything) and `kube-audit-admin` (excludes `get` and `list`). Choosing only `kube-audit-admin` for cost hides Secret reads, which are the most important signal of credential theft. On GKE, Admin Activity audit logs (writes) are always on, but reads such as `get`/`list` on Secrets land in Data Access logs, which depend on the project's audit configuration.
- **Wrong level.** Audit levels are `None`, `Metadata`, `Request` and `RequestResponse`. Logging Secrets, ConfigMaps or `serviceaccounts/token` at `Request` or `RequestResponse` writes credential material into the log store, creating a new leak. Logging everything at `RequestResponse` explodes volume until someone disables it.
- **Blind spots outside the API server.** Calls made directly to the kubelet API, runtime commands on a node (`crictl`, `ctr`), static pods dropped on disk, direct etcd reads, and shells inside containers never pass through the API server audit pipeline. Interactive exec content is not recorded either; only the session request is.
- **Fragile delivery.** Log files on control-plane nodes rotate away (`--audit-log-maxage`, `--audit-log-maxbackup`, `--audit-log-maxsize`); webhook backends in batch mode can drop events under load; SIEM ingestion filters silently discard categories; short retention (often 30 days) is shorter than typical dwell time.
- **Deliberate impairment.** An attacker with control-plane or cloud rights can disable EKS log types, delete an AKS diagnostic setting, add a GKE log exclusion or sink change, or edit the audit policy on a self-managed control plane. Cloud-side tampering appears in the cloud audit trail; on-node edits may not.

Without these records, responders cannot answer the questions that drive containment: which Secrets were read, which objects were created, and which identity did it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker acts in cluster"] --> B["Request reaches API server"]
    A --> C["Action bypasses API server: kubelet, runtime, etcd, shell"]
    B --> D["Audit policy decides level"]
    D --> E["Backend: file, webhook or managed export"]
    E --> F["Central log store and SIEM"]
    F --> G["Alert and investigation"]
    P["Policy covers secrets, RBAC, exec, workloads at correct level"] -.blocks.-> D
    M["Managed logging enabled: EKS audit, AKS kube-audit, GKE Data Access"] -.blocks.-> E
    S["Immutable off-cluster store with long retention"] -.blocks.-> F
    R["Runtime sensor and node auditd"] -.blocks.-> C
    A --> X["Attacker disables logging or adds exclusion"]
    H["Cloud audit alert on logging config change"] -.blocks.-> X
    F --> D1["Heartbeat alert on missing audit events"]
```

## 4. Threat model

- **Preconditions:** audit logging disabled, partial or unmonitored; logs retained only on nodes or in a store cluster admins control; no runtime telemetry for non-API activity.
- **Assets at risk / impact:** the ability to detect and scope every other Kubernetes attack; forensic evidence for regulators and insurers; Secret values if the policy logs request or response bodies for sensitive resources.
- **Affected environments:** self-managed clusters (kubeadm, kOps, RKE2, k3s, OpenShift differ in defaults), EKS (managed policy, export to CloudWatch Logs, customer cannot edit the policy), AKS (managed policy, export via diagnostic settings to Log Analytics, storage or Event Hubs), GKE (managed policy, Cloud Audit Logs with Admin Activity always on and stored in the `_Required` bucket).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Control plane | Audit policy enabled with deliberate levels; Secrets and tokens at `Metadata` only | Detect | P1 |
| Managed | EKS `audit` and `authenticator` log types on; AKS `kube-audit` plus `guard`; GKE Data Access for reads where needed | Detect | P1 |
| Pipeline | Ship off-cluster to a separate account, subscription or project with immutability and 1 year or more retention | Detect | P1 |
| Pipeline | Ingestion health and heartbeat alerts per cluster | Detect | P1 |
| Guardrail | SCP, Azure Policy or org policy preventing logging being disabled; alerts on config changes | Prevent/Detect | P1 |
| Coverage | Runtime sensor and node auditd for non-API activity | Detect | P1 |
| Managed detection | GuardDuty EKS Protection, Defender for Containers, GKE threat detection consuming audit independently | Detect | P2 |
| Response | Audit-log-driven IR queries prepared in advance | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- For each cluster, record whether audit logging is on, which categories or policy rules apply, where logs go, retention, and who can change each piece.
- EKS: `aws eks describe-cluster --name <c> --query cluster.logging`. AKS: `az monitor diagnostic-settings list --resource <aks-resource-id>`. GKE: check the project IAM audit config for Data Access logs and any `_Default` sink exclusions with `gcloud logging sinks describe _Default`.
- Self-managed: inspect `kube-apiserver` flags (`--audit-policy-file`, `--audit-log-path`, `--audit-webhook-config-file`) and read the policy for sensitive resources logged above `Metadata`.
- Sample the SIEM: can you answer "who listed Secrets in namespace X last week" and "who exec'd into pod Y" for every cluster? Gaps found here are the real backlog.
- Check whether runtime sensors cover every node pool, including Windows and GPU pools.

### Phase 2 — Implement

1. **Self-managed: deploy an audit policy.** Rules are first-match, so put exclusions and sensitive resources first.

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
- level: None
  nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/version"]
- level: None
  users: ["system:kube-proxy"]
  verbs: ["watch"]
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets", "configmaps", "serviceaccounts/token"]
  - group: "authentication.k8s.io"
    resources: ["tokenreviews"]
- level: Request
  resources: [{group: "", resources: ["pods/exec", "pods/attach", "pods/portforward", "pods/ephemeralcontainers"]}]
- level: RequestResponse
  resources:
  - group: "rbac.authorization.k8s.io"
  - group: "admissionregistration.k8s.io"
- level: Request
  verbs: ["create", "update", "patch", "delete", "deletecollection"]
- level: Metadata
```

2. **Self-managed: API server flags.** Set `--audit-policy-file`, `--audit-log-path`, `--audit-log-maxage=30`, `--audit-log-maxbackup=10`, `--audit-log-maxsize=100`, and either ship the file with a node agent or use `--audit-webhook-config-file` with `--audit-webhook-mode=batch`. With kubeadm, pass these through `apiServer.extraArgs` and mount the policy and log directory with `extraVolumes`.
3. **EKS: enable control-plane logs and retention.**

```bash
aws eks update-cluster-config --name prod --logging \
  '{"clusterLogging":[{"types":["api","audit","authenticator"],"enabled":true}]}'
aws logs put-retention-policy --log-group-name /aws/eks/prod/cluster \
  --retention-in-days 400
# Subscribe the log group to a cross-account destination for immutability
```

4. **AKS: diagnostic setting** with `kube-audit` (or `kube-audit-admin` plus a targeted plan for Secret reads), `guard`, and resource-specific tables, sent to a central workspace and an immutable storage account.

```bash
az monitor diagnostic-settings create --name aks-audit \
  --resource "$AKS_ID" --workspace "$CENTRAL_LAW_ID" \
  --export-to-resource-specific true \
  --logs '[{"category":"kube-audit","enabled":true},
           {"category":"guard","enabled":true}]'
```

5. **GKE:** keep Admin Activity in the `_Required` bucket (400 days, cannot be excluded); enable Data Access audit logs for the Kubernetes Engine API if Secret reads must be visible; route a sink to a locked bucket in a separate logging project; remove broad exclusions on `_Default`.
6. **Guardrails on the pipeline.** AWS SCP denying `eks:UpdateClusterConfig` and log-group deletion outside the platform role; Azure Policy "deploy if not exists" for AKS diagnostic settings; GCP org policy and IAM restricting `logging.sinks.*` and exclusions to the logging team.
7. **Cover the blind spots.** Deploy a runtime sensor (or GuardDuty Runtime Monitoring, Defender sensor, GKE Container Threat Detection) and node auditd rules on runtime sockets and the static pod directory (see [Container escape](../14-cloud-container/05-container-escape.md) for socket rules).
8. **Enable managed detection** that reads audit logs through its own channel: GuardDuty EKS Protection, Defender for Containers, Security Command Center for GKE.

### Phase 3 — Roll out

- **Pilot:** enable the policy or categories on one production-like cluster; measure daily volume and cost; confirm no Secret values appear in log bodies (search for `"kind":"Secret"` with a `data` field).
- **Broad:** roll out via IaC modules (Terraform `enabled_cluster_log_types` on EKS, AKS diagnostic setting resources, GKE logging config) so every new cluster is born compliant.
- **Enforce:** add guardrail policies and ingestion heartbeat alerts. Risks: API server restart on self-managed control planes when flags change, cost spikes from `kube-audit` or `RequestResponse` levels, blocking webhook mode adding API latency. Rollback: revert to the previous policy file or category set; never roll back to "off".

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Audit coverage inventory per cluster | Kubernetes platform team | S |
| Audit policy and API server flags (self-managed) | Platform team | M |
| EKS/AKS/GKE logging IaC modules | Cloud platform | S |
| Central immutable log store and retention | Security engineering | M |
| Guardrails on logging configuration | Cloud security | S |
| Heartbeat and detection content | Detection engineering | M |
| Runtime sensor coverage | Security operations | M |

## 7. Verification and testing

- **Coverage test:** in each cluster, perform a scripted set of benign actions with a test identity (create and delete a ConfigMap, `get` a test Secret, exec into a test pod, create a RoleBinding) and confirm each event arrives in the SIEM with user, verb, resource, namespace and source IP within the ingestion SLA.
- **No secret leakage:** query the log store for audit events on `secrets` that include `requestObject` or `responseObject`; the result must be empty.
- **Managed config:** `aws eks describe-cluster --query cluster.logging` shows `audit` enabled; `az monitor diagnostic-settings list` shows the expected categories; GKE Data Access config matches the decision record.
- **Guardrails:** attempt to disable EKS audit logging or delete the AKS diagnostic setting from a non-platform role in a test account; it must be denied or alert.
- **Heartbeat:** pause shipping from a test cluster and confirm the silence alert fires.
- **Kube-bench:** CIS Kubernetes Benchmark control-plane audit checks pass on self-managed clusters.

## 8. Detection and monitoring

- **Log sources:** the audit logs themselves (for silence), CloudTrail (`eks:UpdateClusterConfig`, `logs:DeleteLogGroup`, `logs:PutRetentionPolicy`, subscription filter deletion), Azure Activity Log (`Microsoft.Insights/diagnosticSettings/delete` and write), GCP Admin Activity (`google.logging.v2.ConfigServiceV2.UpdateSink`, `DeleteSink`, `CreateExclusion`, `UpdateExclusion`), file integrity on self-managed audit policy files.
- **Signals:** a cluster stops sending audit events; event volume drops sharply; logging categories or types change; audit policy file modified on a control-plane node; managed detection reports audit-log monitoring disabled.

```kql
// Azure: AKS clusters whose audit stream has gone quiet, plus diagnostic setting changes
let quiet = AKSAudit
| summarize LastEvent = max(TimeGenerated) by _ResourceId
| where LastEvent < ago(30m)
| project _ResourceId, Signal = "audit-silent", LastEvent;
let changes = AzureActivity
| where OperationNameValue in~ ("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
                                "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE")
| where _ResourceId has "managedclusters"
| project _ResourceId, Signal = "diag-setting-change", LastEvent = TimeGenerated, Caller;
union quiet, changes
```

- **Expected false positives:** clusters scaled to zero or decommissioned, ingestion delays during platform incidents, planned diagnostic-setting updates by IaC; maintain a cluster inventory and suppress by change ticket.

## 9. Incident response playbook

1. **Triage:** determine when coverage was lost, for which clusters and categories, and whether the change was made by an expected identity (cloud audit trail or node FIM).
2. **Contain:** restore logging immediately from IaC; if the change was unauthorized, treat the cluster and the actor's cloud identity as compromised and restrict API endpoint access.
3. **Eradicate:** revoke the identity that disabled logging; review the gap window using every other source (cloud audit trail, runtime sensor, managed detection, registry and network logs) for persistence such as new workloads, bindings and webhooks.
4. **Recover:** confirm end-to-end flow with the coverage test; extend retention if the gap overlapped an investigation; document the unobservable window for legal and compliance.
5. **Lessons learned:** add the missing guardrail, heartbeat or category; move logging configuration fully into IaC with drift detection.

## 10. Implementation checklist

- [ ] Audit coverage recorded for every cluster: enabled, scope, destination, retention, owners
- [ ] Self-managed clusters run a reviewed audit policy; Secrets and tokens logged at `Metadata` only
- [ ] EKS `audit` and `authenticator` log types enabled with explicit retention
- [ ] AKS diagnostic setting includes `kube-audit` or a documented plan for Secret-read visibility
- [ ] GKE Data Access decision recorded; no broad exclusions on log sinks
- [ ] Logs shipped to an immutable store in a separate account, subscription or project, retained 1 year or more
- [ ] Guardrails prevent non-platform identities from changing logging configuration
- [ ] Heartbeat and config-change alerts live for every cluster
- [ ] Runtime sensor and node auditd cover activity that bypasses the API server
- [ ] Quarterly coverage test passes; IR queries for Secret reads, exec and RBAC changes saved

## 11. References

- Kubernetes documentation — "Auditing" (audit policy, levels, stages, backends), "kube-apiserver" command-line reference
- Amazon EKS User Guide — "Send control plane logs to CloudWatch Logs"; Amazon GuardDuty — "EKS Protection"
- Microsoft Learn — "Monitor Azure Kubernetes Service" and AKS resource logs reference; "Defender for Containers architecture"
- Google Cloud documentation — "GKE audit logging", "Cloud Audit Logs overview", "Routing and storage overview"
- CIS Kubernetes Benchmark (control plane logging); CIS Amazon EKS, AKS and GKE Benchmarks
- NIST SP 800-92 (Guide to Computer Security Log Management); NIST SP 800-190 (Application Container Security Guide)
- OWASP Kubernetes Top 10 (K05); MITRE ATT&CK T1562.008
