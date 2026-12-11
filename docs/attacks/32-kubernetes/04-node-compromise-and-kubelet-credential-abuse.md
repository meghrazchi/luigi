# Node compromise and kubelet credential abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Container runtime socket exposure](../32-kubernetes/02-container-runtime-socket-exposure.md), [Service account token abuse and automounting](../32-kubernetes/03-service-account-token-abuse-and-automounting.md), [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md), [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md)
> **Standards:** CWE-522 Insufficiently Protected Credentials / CWE-269 Improper Privilege Management / MITRE ATT&CK T1552.007 Unsecured Credentials: Container API, T1078.004 Valid Accounts: Cloud Accounts, T1613 Container and Resource Discovery / OWASP Kubernetes Top 10 K01, K08

## 1. Summary

Once an attacker has root on a worker node — via a privileged pod, a mounted runtime socket, a kernel escape, or SSH — the node's own credentials become the prize. The kubelet holds a client certificate and a kubeconfig that authenticate to the API server as `system:node:<name>`, and the node can read the service-account tokens and secrets of every pod scheduled on it plus the cloud instance identity. The control that matters most is limiting what the node's identity can do: the Node authorization mode plus the `NodeRestriction` admission plugin confine a node to objects relevant to its own pods, and blocking pod access to the instance metadata service stops a node credential becoming a cloud credential. This page covers what a compromised node's credentials unlock and how to contain them; network reachability of the kubelet is in [API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md).

## 2. How the attack works

A worker node is a trusted member of the cluster and stores several credentials on local disk:

- **Kubelet client credentials.** The kubelet authenticates to the API server with a client certificate (under `/var/lib/kubelet/pki/`) and a kubeconfig (`/etc/kubernetes/kubelet.conf` or `/var/lib/kubelet/kubeconfig`). Its identity is `system:node:<nodename>` in group `system:nodes`. Without the Node authorizer and `NodeRestriction`, that identity can read secrets and objects beyond the node's own pods; even with them, it can read the secrets and configmaps referenced by pods on that node — which is still every co-located tenant.
- **Co-located pod tokens and secrets.** On the node, every running pod's projected service-account token and mounted secret lives under `/var/lib/kubelet/pods/<uid>/volumes/`. Root on the node reads them all, turning one node compromise into many stolen workload identities (see [SA token abuse](../32-kubernetes/03-service-account-token-abuse-and-automounting.md)).
- **Bootstrap and CSR credentials.** Nodes join with a bootstrap token and then auto-approve a CSR for their kubelet certificate. A leaked bootstrap token lets an attacker register a rogue node or obtain node-level credentials (see [certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md)).
- **Cloud instance identity.** The node VM has a cloud role via its instance profile (EKS node IAM role), managed identity (AKS), or service account (GKE node SA). Reaching the metadata endpoint (`169.254.169.254`, or on Azure IMDS) from the node, or from a pod with host networking, yields cloud credentials — the pivot in [managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md).

Why it matters: node compromise collapses the isolation Kubernetes promises between workloads. The node credential is legitimate, so API calls look normal, and the co-located tokens let the attacker act as many different workloads. Root causes are over-privileged node IAM roles, pods allowed to reach instance metadata, missing `NodeRestriction`, and long-lived or shared node credentials.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker gains root on a worker node"] --> B["Read kubelet cert and kubeconfig"]
    A --> C["Read co-located pod tokens and secrets"]
    A --> D["Query cloud instance metadata for node role"]
    B --> E["Act as system:node and read referenced secrets"]
    C --> F["Impersonate many workload identities"]
    D --> G["Assume cloud role and move into the account"]
    NR["Node authorizer plus NodeRestriction admission"] -.blocks.-> E
    IMDS["Block pod access to metadata, IMDSv2 hop limit"] -.blocks.-> D
    SCOPE["Least-privilege node IAM role"] -.blocks.-> G
    LLT["Short-lived rotated kubelet certs"] -.blocks.-> B
    AUD["Audit alert on node identity anomalies"] -.detects.-> E
    SEG["Isolate workloads by trust on separate node pools"] -.blocks.-> C
```

## 4. Threat model

- **Preconditions:** an attacker achieves root on a node (privileged pod, runtime socket, kernel/runtime escape, SSH, or a node-level RCE); or obtains a node bootstrap token or kubelet credential off the node.
- **Assets at risk / impact:** the API permissions of `system:node:<name>` (reading secrets referenced by its pods), every co-located workload's identity, the node's cloud role and from it the cloud account, and the ability to schedule or tamper with workloads. A rogue node can also receive scheduled pods and read their secrets.
- **Affected environments:** all Kubernetes distributions. On EKS, the node IAM role and IMDS are the cloud pivot; on AKS, the kubelet managed identity and IMDS; on GKE, the node service account and metadata server (mitigated by GKE Metadata Server / Workload Identity). Self-managed clusters add exposed kubelet ports and manual cert management.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authorization | Node authorization mode + `NodeRestriction` admission plugin | Prevent | P1 |
| Cloud | Block pod access to instance metadata; IMDSv2 with hop limit 1 | Prevent | P1 |
| Cloud | Least-privilege node IAM role; workload identity instead of node role | Prevent | P1 |
| Credentials | Short-lived, auto-rotated kubelet certificates | Prevent | P2 |
| Scheduling | Separate node pools by workload trust level | Prevent | P2 |
| Bootstrap | Short-TTL bootstrap tokens; audited CSR approval | Prevent | P2 |
| Node | Minimal, hardened, immutable node OS; no interactive SSH | Prevent | P2 |
| Detection | Alert on node-identity API anomalies and metadata access | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Confirm the API server runs `--authorization-mode=Node,RBAC` and `--enable-admission-plugins=...,NodeRestriction` (managed clusters set this; verify self-managed).
- Review the node IAM role / managed identity / node SA permissions; on EKS, check for broad policies attached to the node role and whether workloads rely on it instead of IRSA/Pod Identity.
- Check IMDS posture: on EC2 confirm IMDSv2 required and `--http-put-response-hop-limit 1`; on GKE confirm Workload Identity (metadata concealment) is enabled.
- Inventory which workloads share nodes across trust boundaries.
- Check bootstrap token TTLs and CSR auto-approval configuration.

### Phase 2 — Implement

1. **Enforce Node authorization + NodeRestriction** so a kubelet can only read/modify objects tied to its own node and pods.

```bash
# kube-apiserver flags (self-managed)
--authorization-mode=Node,RBAC
--enable-admission-plugins=NodeRestriction
```

2. **Block pods from instance metadata.** On AWS require IMDSv2 and set the hop limit so container network namespaces cannot reach it; add a NetworkPolicy denying egress to `169.254.169.254/32`.

```bash
aws ec2 modify-instance-metadata-options --instance-id <id> \
  --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled
```

```yaml
# Deny metadata egress (CNI that enforces egress policy required)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: deny-metadata, namespace: shop }
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
  - to: [{ ipBlock: { cidr: "0.0.0.0/0", except: ["169.254.169.254/32"] } }]
```

3. **Shrink the node role; use workload identity.** Give the node role only what the kubelet needs (pull images, join cluster); grant application cloud permissions via IRSA/EKS Pod Identity, Entra Workload ID, or GKE Workload Identity so a node credential does not equal application cloud access.
4. **On GKE, enable Workload Identity / metadata concealment** so pods cannot read the node SA token from the metadata server.
5. **Separate node pools by trust.** Run untrusted/multi-tenant workloads on dedicated pools with taints so their compromise does not expose high-value co-tenants; consider sandboxed runtimes (gVisor) for untrusted code.
6. **Harden and rotate.** Use a minimal immutable node OS (Bottlerocket, Flatcar, GKE COS), disable interactive SSH, keep kubelet certificate rotation on (`--rotate-certificates`), and keep bootstrap token TTLs short.

### Phase 3 — Roll out

- **Pilot:** enable IMDSv2/metadata blocking and a metadata-deny NetworkPolicy in one namespace; migrate one app to workload identity.
- **Broad:** roll metadata blocking and workload identity across namespaces; move untrusted workloads to isolated pools; replace node OS images with hardened variants.
- **Enforce:** node role minimized everywhere; IMDS hardening is a baseline image setting; SSH disabled; CSR approval controlled.
- **Compatibility risks:** apps that read the node role via metadata break when metadata is blocked — migrate them to workload identity first. **Rollback:** restore the specific NetworkPolicy exception or the node-role policy while fixing the app; keep prior node pool available.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Node authorization + NodeRestriction verification | Platform / cluster admins | S |
| IMDS hardening and metadata egress policy | Platform / cloud team | M |
| Node role minimization + workload identity migration | Platform + app teams | L |
| Node-pool trust separation | Platform / infra | M |
| Hardened immutable node OS and SSH removal | Platform / infra | M |
| Node-identity and metadata detections | SOC / detection engineering | S |

## 7. Verification and testing

- From inside a test pod, confirm the metadata endpoint is unreachable (connection blocked) and that the app still functions via workload identity.
- Confirm the API server reports `Node,RBAC` authorization and `NodeRestriction` enabled.
- Attempt, from a node's kubelet credential, to read a secret not referenced by any pod on that node and confirm it is denied (authorized test).
- Confirm the node IAM role has no broad data-plane permissions (IAM policy review).
- Confirm kubelet certificate rotation is active and bootstrap tokens have short TTLs.

## 8. Detection and monitoring

**Log sources:** API audit log (requests by `system:node:*`), cloud CloudTrail/Activity logs (STS AssumeRole from node role, metadata-sourced sessions), runtime sensors on the node, VPC flow logs to `169.254.169.254`.

**Key signals:** a `system:node` identity reading objects unrelated to its pods or from an unusual source; use of the node's cloud role from an unexpected service or region; pod egress attempts to the metadata IP; a new, unexpected node registering.

Audit query (placeholder table `kube_audit`):

```kql
kube_audit
| where user_username startswith "system:node:"
| where verb in ("list","get") and objectRef_resource in ("secrets","configmaps")
| summarize n=count(), objs=dcount(objectRef_name) by user_username, bin(TimeGenerated,1h)
| where objs > 20
```

**Expected false positives:** legitimate kubelet reads of its pods' secrets and node bootstrap activity during autoscaling — baseline against normal node volume.

## 9. Incident response playbook

1. **Triage:** confirm node compromise; identify the node, the entry vector, and which credentials were on it.
2. **Contain:** cordon and drain the node; revoke/rotate its kubelet credential and remove it from the cluster; at the cloud layer, detach or disable the instance role and isolate the instance.
3. **Scope:** treat every co-located pod's token and secret as stolen; review cloud logs for use of the node role; check for rogue node registration.
4. **Eradicate:** terminate and reimage the node (never clean in place); revoke any bootstrap token used.
5. **Recover:** rotate all secrets and service-account identities that were resident on the node and any cloud credentials the node role could assume; reschedule workloads to clean nodes.
6. **Lessons learned:** fix the entry vector (privileged pod, socket, patch level), minimize the node role, and ensure metadata blocking and NodeRestriction are in force.

## 10. Implementation checklist

- [ ] API server uses `Node,RBAC` authorization with `NodeRestriction` admission
- [ ] Pod access to instance metadata blocked (IMDSv2 hop limit 1 / GKE Workload Identity)
- [ ] NetworkPolicy denies egress to the metadata IP
- [ ] Node IAM role/identity minimized; app cloud access via workload identity
- [ ] Kubelet certificate rotation enabled; bootstrap tokens short-lived
- [ ] Untrusted workloads isolated on dedicated tainted node pools
- [ ] Minimal hardened immutable node OS; interactive SSH disabled
- [ ] Alerts on node-identity API anomalies and pod metadata access
- [ ] Detection for unexpected new node registration
- [ ] Node quarantine, reimage and credential-rotation playbook documented

## 11. References

- Kubernetes documentation — Using Node Authorization, Admission Controllers (`NodeRestriction`), Kubelet TLS bootstrapping and certificate rotation
- AWS EKS Best Practices Guide — Identity and Access Management, IMDS, and node IAM roles
- Azure AKS security baseline — managed identities and IMDS
- GKE documentation — Workload Identity and metadata concealment
- NSA/CISA Kubernetes Hardening Guide — Network separation and hardening
- MITRE ATT&CK — T1552.007, T1078.004, T1613
