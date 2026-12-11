# Kubernetes misconfiguration

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Container escape](../14-cloud-container/05-container-escape.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Cryptojacking](../11-malware-endpoint/11-cryptojacking.md)
> **Standards:** CWE-284 / MITRE ATT&CK T1610 (Deploy Container), T1613 (Container and Resource Discovery), T1552.007 (Unsecured Credentials: Container API) / OWASP Kubernetes Top 10 (insecure workload configuration, overly permissive RBAC)

## 1. Summary
Kubernetes is secure only when its many knobs are set correctly: an internet-exposed API server or dashboard, anonymous auth, broad RBAC bindings, auto-mounted service-account tokens, missing network policies and privileged pods each give an attacker a path from one foothold to the whole cluster. Once an identity can read Secrets or create pods cluster-wide, the attacker controls every workload. The most important controls are a private API server with anonymous access disabled, least-privilege RBAC with no auto-mounted tokens by default, and enforced Pod Security Admission.

## 2. How the attack works
Exposed dashboards or API server, weak RBAC, or privileged pods let attackers pivot across the cluster.

A public API server, over-broad service-account tokens, or a pod allowed hostPath/privileged mode becomes a foothold to read secrets and schedule workloads cluster-wide. Typical chains: an exposed dashboard or kubelet API with weak auth allows direct workload creation; a compromised application pod uses its auto-mounted service-account token, which happens to be bound to a powerful role, to list Secrets or create a privileged pod on every node; flat networking lets a compromised pod reach internal services, the kubelet, or cloud metadata. Secrets stored only base64-encoded in etcd, and missing audit logs, make theft both easy and invisible.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Foothold - exposed API/dashboard or compromised pod"] --> A2["Uses SA token or anonymous access"]
    A2 --> A3["Enumerates and reads Secrets"]
    A2 --> A4["Creates privileged pod or exec into pods"]
    A3 --> A5["Cluster-wide takeover and cloud pivot"]
    A4 --> A5
    C1["Private API endpoint, anonymous-auth false, no public dashboard"] -.blocks.-> A1
    C2["automountServiceAccountToken false + narrow RBAC"] -.blocks.-> A2
    C3["No secrets list/watch for app SAs + KMS encryption"] -.blocks.-> A3
    C4["Pod Security Admission restricted"] -.blocks.-> A4
    C5["Default-deny NetworkPolicy"] -.blocks.-> A5
    D1["API audit log alerts - anonymous, pods/exec, RBAC changes"] -.detects.-> A3
    D2["GuardDuty EKS / Defender for Containers"] -.detects.-> A4
```

## 4. Threat model
- **Preconditions:** API server or dashboard reachable from untrusted networks, or attacker code running in a pod; RBAC/SA tokens grant more than needed; no admission control or network segmentation.
- **Assets at risk / impact:** all Secrets (database creds, cloud keys, TLS keys), workloads and data on every node, node cloud roles, cluster compute (cryptomining).
- **Affected environments:** upstream Kubernetes, EKS, AKS, GKE, OpenShift, k3s/edge clusters, Helm-deployed apps.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Control plane | Private API endpoint / authorized IP ranges; `--anonymous-auth=false` | Prevent | P1 |
| Control plane | No externally exposed Kubernetes Dashboard | Prevent | P1 |
| Identity | Narrow Roles; no `cluster-admin` / `*` verbs for apps; no SA token automount | Prevent | P1 |
| Admission | PSA `restricted`; policy engine (Kyverno/Gatekeeper) | Prevent | P1 |
| Network | Default-deny NetworkPolicy per namespace | Prevent | P2 |
| Data | Secrets encryption at rest with KMS provider | Prevent | P2 |
| Logging | API audit policy for secrets, `pods/exec`, RBAC | Detect | P1 |
| CI | Manifest scanning (Kubescape, Checkov, kube-linter); kube-bench | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Check API endpoint exposure (EKS `endpointPublicAccess`, GKE private cluster, AKS private cluster / authorized IP ranges).
- Find powerful bindings and wildcards:
```bash
kubectl get clusterrolebindings -o json | jq -r '.items[]
  | select(.roleRef.name=="cluster-admin")
  | "\(.metadata.name): \([.subjects[]? | "\(.kind)/\(.name)"] | join(","))"'
kubectl get clusterroles,roles -A -o json | jq -r '.items[]
  | select(any(.rules[]?; (.verbs // []) | index("*")))
  | "\(.kind) \(.metadata.namespace // "-")/\(.metadata.name)"'
```
- Check namespaces for PSA labels and NetworkPolicies; run kube-bench and Kubescape; confirm whether audit logging and secrets encryption are enabled.

### Phase 2 — Implement
1. Make the API server private (EKS private endpoint / GKE private cluster / AKS private cluster or authorized IP ranges); ensure `--anonymous-auth=false` and no Kubernetes Dashboard exposed externally.
```bash
aws eks update-cluster-config --name prod \
  --resources-vpc-config endpointPublicAccess=false,endpointPrivateAccess=true
az aks update -g rg -n prod --api-server-authorized-ip-ranges 203.0.113.0/24
```
2. Enforce Pod Security Admission by labelling namespaces `pod-security.kubernetes.io/enforce: restricted`.
3. Set `automountServiceAccountToken: false` by default and bind narrow Roles (no `cluster-admin`, no `*` verbs, no `secrets` list/watch for app SAs).
```yaml
apiVersion: v1
kind: ServiceAccount
metadata: { name: web, namespace: app }
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: web-config-reader, namespace: app }
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["web-config"]
    verbs: ["get"]
```
4. Apply a default-deny `NetworkPolicy` in every namespace, then allow only required flows (including DNS to kube-dns).
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny, namespace: app }
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
```
5. Encrypt Secrets at rest (`EncryptionConfiguration` with a KMS provider; on managed services enable envelope encryption with a cloud KMS key) and prefer external secret stores (External Secrets Operator, Secrets Store CSI driver).
6. Enable API-server audit logging with a policy capturing `secrets`, `pods/exec`, and RBAC changes:
```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    resources: [ { group: "", resources: ["secrets", "configmaps"] } ]
  - level: RequestResponse
    resources:
      - { group: "", resources: ["pods/exec", "pods/attach", "pods/portforward"] }
      - { group: "rbac.authorization.k8s.io", resources: ["clusterrolebindings", "rolebindings", "clusterroles", "roles"] }
  - level: Metadata
    omitStages: ["RequestReceived"]
```
7. Scan manifests/Helm charts in CI with Kubescape, Checkov, or kube-linter; benchmark nodes with kube-bench.
8. Lock down kubelets (`--anonymous-auth=false`, `--authorization-mode=Webhook`, read-only port disabled) and block pod access to cloud metadata.

### Phase 3 — Roll out
- **Pilot:** apply PSA in `warn`/`audit` mode and NetworkPolicies to one namespace; watch for broken flows.
- **Broad:** remediate RBAC (replace `cluster-admin` bindings for CI/apps), migrate kubectl access to private endpoint via VPN/bastion.
- **Enforce:** PSA `enforce`, CI manifest scan blocking, policy-engine `Enforce` mode.
- **Compatibility risks:** CI/CD losing API access when endpoint goes private; apps that relied on SA tokens; DNS broken by default-deny egress. **Rollback:** re-add authorized IP ranges temporarily; remove a specific NetworkPolicy; PSA label back to `baseline`.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| API endpoint and kubelet hardening | Kubernetes platform team | S |
| RBAC remediation | Platform team + app owners | M |
| PSA and policy engine | Kubernetes platform team | M |
| NetworkPolicies | App teams with platform support | L |
| Audit logging and secrets encryption | Platform / security engineering | S |
| CI manifest scanning | DevOps | S |

## 7. Verification and testing
- `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>` shows only intended verbs; `kubectl auth can-i list secrets --as=system:anonymous` returns `no`.
- `kubectl get ns --show-labels` shows PSA enforce labels; kube-bench passes control-plane checks.
- From outside the VPC, the API endpoint is unreachable (authorized, in scope).
- Connectivity test pod confirms default-deny NetworkPolicies block undeclared flows.
- CI: Kubescape/Checkov fails a test chart with a privileged container or `cluster-admin` binding.
- Managed-service checks: EKS `describe-cluster` shows `encryptionConfig` and audit log type enabled.

## 8. Detection and monitoring
- **Log sources:** Kubernetes audit logs (CloudWatch for EKS, Azure Monitor for AKS, Cloud Logging for GKE), GuardDuty EKS Protection, Defender for Containers, Falco.
- **Signals:** requests by `system:anonymous`; `create` on `pods/exec`; `clusterrolebindings` create/patch; `secrets` get/list by unexpected service accounts; pods created with privileged/hostPath in system namespaces.

```kql
// Azure AKS - kube-audit via AzureDiagnostics
AzureDiagnostics
| where Category == "kube-audit"
| extend e = parse_json(log_s)
| where (e.objectRef.resource == "secrets" and e.verb in ("list","watch"))
     or (e.objectRef.subresource == "exec")
     or (e.objectRef.resource == "clusterrolebindings" and e.verb in ("create","patch","update"))
     or (tostring(e.user.username) == "system:anonymous")
| project TimeGenerated, user = tostring(e.user.username), verb = tostring(e.verb),
          resource = tostring(e.objectRef.resource), ns = tostring(e.objectRef.namespace)
```
- **Expected false positives:** operators/controllers that legitimately watch Secrets (cert-manager, external-secrets), SRE `kubectl exec` during incidents — allowlist by SA and require tickets for exec.

## 9. Incident response playbook
1. **Triage:** from audit logs identify the identity, source IP, and resources read or created; list new pods, DaemonSets, CronJobs and bindings.
2. **Contain:** restrict API endpoint access; delete or disable the abused binding/SA token; apply deny NetworkPolicy to affected namespaces; cordon nodes that ran attacker pods.
3. **Eradicate:** remove attacker workloads and RBAC objects; replace compromised nodes; rotate every Secret the identity could read, plus cloud credentials reachable from nodes.
4. **Recover:** redeploy from GitOps source of truth; confirm policies and audit logging are in place.
5. **Lessons learned:** add admission/RBAC rules for the vector used; add detections for observed actions.

## 10. Implementation checklist
- [ ] API server private or restricted to authorized IP ranges
- [ ] Anonymous auth disabled on API server and kubelets
- [ ] No externally exposed Kubernetes Dashboard
- [ ] `cluster-admin` bindings limited to break-glass and platform admins
- [ ] App SAs have no `*` verbs and no secrets list/watch
- [ ] `automountServiceAccountToken: false` by default
- [ ] PSA `enforce=restricted` on application namespaces
- [ ] Default-deny NetworkPolicy in every namespace
- [ ] Secrets encrypted at rest with KMS provider
- [ ] Audit policy captures secrets, exec and RBAC changes
- [ ] Manifest scanning blocks merges; kube-bench scheduled
- [ ] Audit-log detections and managed threat detection enabled
- [ ] Cluster compromise runbook documented

## 11. References
- Kubernetes documentation — "Security Checklist", "RBAC Good Practices", "Auditing", "Encrypting Confidential Data at Rest"
- NSA/CISA Kubernetes Hardening Guide
- CIS Kubernetes Benchmark (and CIS EKS/AKS/GKE Benchmarks)
- OWASP Kubernetes Top 10 and OWASP Kubernetes Security Cheat Sheet
- Amazon EKS Best Practices Guide — Security
- MITRE ATT&CK Containers matrix (T1610, T1613, T1552.007)
