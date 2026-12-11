# Service account token abuse and automounting

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [Kubernetes workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md), [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md), [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md)
> **Standards:** CWE-522 Insufficiently Protected Credentials / CWE-668 Exposure of Resource to Wrong Sphere / MITRE ATT&CK T1528 Steal Application Access Token, T1552.007 Unsecured Credentials: Container API / OWASP Kubernetes Top 10 K03 Overly Permissive RBAC

## 1. Summary

Every pod, by default, gets a Kubernetes service-account (SA) token mounted at a well-known path inside the container. If the pod is compromised, that token is a ready-made credential to the API server with whatever permissions the SA holds — and because tokens are auto-mounted even when the workload never calls the API, most pods carry a credential they do not need. The control that matters most is turning off automounting by default (on the SA and the pod), binding each workload to a dedicated least-privilege SA, and using short-lived projected (bound) tokens rather than legacy long-lived Secret-based tokens. This page covers the token itself, its mounting and its lifetime; RBAC escalation paths from a stolen token are in [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), and cloud-identity mapping is in [workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md).

## 2. How the attack works

A service account is a cluster identity for workloads. Its token is a JWT the API server accepts as proof of that identity. The weaknesses:

- **Automounting everywhere.** Unless disabled, the kubelet mounts the SA token into every pod at `/var/run/secrets/kubernetes.io/serviceaccount/token`. A web app with a remote-code-execution bug hands the attacker this token for free. If the SA is the namespace `default` (common) and someone has granted `default` extra rights, or if the app's SA is over-scoped, the token is immediately useful.
- **Over-privileged service accounts.** Teams frequently bind workloads to roles far broader than needed (list secrets, create pods, read across namespaces), or to `cluster-admin` via a convenience ClusterRoleBinding. A stolen token then reads every secret or schedules workloads cluster-wide.
- **Legacy long-lived tokens.** Before bound tokens, each SA had a non-expiring token stored in a `Secret`. These still exist where created explicitly (`kubernetes.io/service-account-token` secrets) and never expire or rotate, so a single leak (in logs, a Git repo, an etcd backup) is a permanent credential. See [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md).
- **Token sprawl and reuse.** A token readable through a mounted `hostPath` of `/var/lib/kubelet/pods`, a shared SA across many pods, or a token logged by the application widens who can use it. The TokenRequest/projected token mechanism (short-lived, audience-bound, auto-rotated) fixes lifetime but only if workloads adopt it and legacy tokens are removed.

Why it matters: the SA token is the single most common pivot from "a pod is compromised" to "the cluster is compromised." It needs no exploit — it is designed to be read by the workload — so the only defenses are not mounting it when unneeded, keeping its permissions minimal, and keeping its lifetime short.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker gains code execution in a pod"] --> B["Read mounted service-account token"]
    B --> C["Authenticate to the API server as the SA"]
    C --> D["Use SA permissions: read secrets or create pods"]
    D --> E["Escalate to cluster-admin or steal cloud identity"]
    AM["automountServiceAccountToken false by default"] -.blocks.-> B
    RBAC["Dedicated least-privilege SA per workload"] -.blocks.-> D
    BND["Short-lived bound projected tokens with audience"] -.blocks.-> C
    NOLEG["Remove legacy long-lived token Secrets"] -.blocks.-> B
    AUD["Audit alert on token use from unexpected source"] -.detects.-> C
    SEG["Network policy limits pod to API server reach"] -.blocks.-> C
```

## 4. Threat model

- **Preconditions:** a pod is compromised (app vulnerability, malicious image, supply-chain) and its SA token is mounted; the SA has more permissions than the workload needs, or a legacy token has leaked; the pod can reach the API server.
- **Assets at risk / impact:** the SA's API permissions — reading secrets, listing/creating workloads, reading config — and any cloud identity federated to that SA; a path to `cluster-admin` through escalation-capable verbs; long-lived tokens give durable, hard-to-revoke access.
- **Affected environments:** all Kubernetes distributions. Bound tokens are default from Kubernetes 1.22+, but legacy tokens persist in older clusters and where explicitly created. EKS, AKS and GKE all auto-mount by default; the SA-to-cloud mapping (IRSA, EKS Pod Identity, Entra Workload ID, GKE Workload Identity) raises the stakes when a token also unlocks cloud permissions.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Workload | `automountServiceAccountToken: false` by default (SA and pod) | Prevent | P1 |
| RBAC | Dedicated least-privilege SA per workload; no shared/default SA | Prevent | P1 |
| Tokens | Short-lived bound projected tokens with explicit audience | Prevent | P1 |
| Tokens | Remove legacy long-lived `service-account-token` Secrets | Prevent | P1 |
| RBAC | No convenience `cluster-admin` bindings to workload SAs | Prevent | P1 |
| Network | NetworkPolicy limiting which pods can reach the API server | Prevent | P2 |
| Audit | Alert on token use from an unexpected IP/user-agent | Detect | P2 |
| Response | Token/SA rotation and binding-removal playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List SAs and their bindings, and flag broad ones:

```bash
kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '
  .items[] | select(.subjects != null) | .subjects[]
  | select(.kind=="ServiceAccount") | "\(.namespace)/\(.name)"' | sort | uniq -c
kubectl get clusterrolebinding -o json | jq -r '.items[]
  | select(.roleRef.name=="cluster-admin") | .metadata.name'
```

- Find pods that auto-mount but never call the API (candidates for `automount: false`).
- Find legacy token Secrets: `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token`.
- Identify any SA bound to escalation-capable verbs (`get/list secrets`, `create pods`, `bind`, `escalate`, `impersonate`, `create serviceaccounts/token`).

### Phase 2 — Implement

1. **Disable automounting by default.** Set it on the service account; opt pods in only when they call the API.

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: { name: web, namespace: shop }
automountServiceAccountToken: false
---
# Pod opts in only if it needs the API:
spec:
  serviceAccountName: web
  automountServiceAccountToken: true
```

2. **One SA per workload, least privilege.** Create a dedicated SA and a Role granting only the exact verbs/resources needed; never reuse `default` and never bind workloads to `cluster-admin`.

```yaml
kind: Role
apiVersion: rbac.authorization.k8s.io/v1
metadata: { name: web-read-config, namespace: shop }
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["web-config"]
  verbs: ["get"]
```

3. **Use bound tokens with an audience.** For workloads that call external services, mount a projected token scoped to that audience and a short expiry, so it cannot be replayed against the API server.

```yaml
volumes:
- name: vault-token
  projected:
    sources:
    - serviceAccountToken:
        path: token
        expirationSeconds: 3600
        audience: vault
```

4. **Delete legacy token Secrets** and stop creating them; rely on TokenRequest/projected tokens. Where an external system genuinely needs a static token, scope the SA tightly and rotate on a schedule.
5. **Constrain `default` SAs.** Patch each namespace's `default` SA to `automountServiceAccountToken: false` so forgotten pods inherit no token.
6. **Limit API reach by network policy** so only pods that need the API server can open it (defense in depth; see [east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)).

### Phase 3 — Roll out

- **Pilot:** disable automounting on the `default` SA and on a few non-API workloads; confirm they still run.
- **Broad:** move each workload to a dedicated least-privilege SA; migrate external integrations to bound/audience tokens; delete legacy token Secrets namespace by namespace.
- **Enforce:** admission policy requires an explicit non-default SA and forbids `automount: true` without justification; quarterly RBAC review.
- **Compatibility risks:** a workload that silently used the token for the API breaks when automounting is disabled — catch these in the pilot. **Rollback:** re-enable automounting on the specific pod/SA as a one-line change while fixing RBAC.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Disable automounting on default and non-API SAs | Platform / app teams | M |
| Dedicated least-privilege SAs per workload | Application teams | L |
| Migrate to bound/audience projected tokens | App + platform teams | M |
| Remove legacy token Secrets | Platform security | S |
| Remove cluster-admin bindings to workload SAs | Platform security | S |
| Audit detections for token misuse | SOC / detection engineering | S |

## 7. Verification and testing

- Confirm a pod with automounting disabled has no token mounted: `kubectl exec <pod> -- ls /var/run/secrets/kubernetes.io/serviceaccount` returns not-found.
- Verify each workload's effective permissions with `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>` and confirm no secret-read or pod-create outside intent.
- Confirm no `cluster-admin` ClusterRoleBinding references a workload SA.
- Confirm no legacy `service-account-token` Secrets remain (re-run the Phase 1 query).
- For bound tokens, decode the projected token's `aud` and `exp` claims and confirm the audience and short lifetime.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (`user.username` of the form `system:serviceaccount:<ns>:<sa>`, source IP, user-agent), authentication logs.

**Key signals:** an SA token used from an IP outside the cluster pod CIDR; an SA suddenly listing secrets or creating pods it never touched before; use of a legacy token after it should have been retired.

Audit-log query (placeholder table `kube_audit`):

```kql
kube_audit
| where user_username startswith "system:serviceaccount:"
| where verb in ("list","get") and objectRef_resource == "secrets"
| summarize count() by user_username, sourceIPs0, bin(TimeGenerated, 1h)
| where count_ > 50
```

**Expected false positives:** controllers and operators that legitimately read many secrets (cert-manager, external-secrets) — baseline these SAs by name.

## 9. Incident response playbook

1. **Triage:** identify the SA, the pod it belonged to, and what API calls the token made from the audit log.
2. **Contain:** delete the compromised pod; for bound tokens, they expire quickly; for the SA, remove over-broad bindings immediately.
3. **Invalidate:** rotate by deleting legacy token Secrets and, if needed, recreating the SA; bound tokens cannot be individually revoked, so reduce the SA's permissions and rely on short expiry.
4. **Scope:** review what the token accessed — secrets read, pods created, cloud identity assumed — and treat those as compromised.
5. **Recover:** rotate secrets and cloud credentials the SA could reach; redeploy the workload with a least-privilege SA and automounting off.
6. **Lessons learned:** add admission rules requiring explicit SAs, remove the broad binding permanently, and add detection for the observed misuse.

## 10. Implementation checklist

- [ ] Inventory of SAs, their bindings, and over-privileged/legacy tokens
- [ ] `automountServiceAccountToken: false` on all `default` SAs
- [ ] Automounting disabled by default; pods opt in only when they call the API
- [ ] Dedicated least-privilege SA per workload; no shared/`default` reuse
- [ ] No `cluster-admin` (or escalation-verb) bindings to workload SAs
- [ ] External integrations use bound projected tokens with audience and short expiry
- [ ] Legacy `service-account-token` Secrets removed; none created going forward
- [ ] NetworkPolicy limits which pods reach the API server
- [ ] Audit alerts on token use from unexpected source and on unusual secret listing
- [ ] Token/SA rotation and binding-removal playbook documented

## 11. References

- Kubernetes documentation — Managing Service Accounts, Bound Service Account Tokens, TokenRequest API
- Kubernetes documentation — Configure Service Accounts (`automountServiceAccountToken`)
- OWASP Kubernetes Top 10 — K03 Overly Permissive RBAC
- CIS Kubernetes Benchmark — Service Account and RBAC sections
- NSA/CISA Kubernetes Hardening Guide — Authentication and Authorization
- MITRE ATT&CK — T1528 Steal Application Access Token, T1552.007 Unsecured Credentials: Container API
