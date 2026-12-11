# Malicious or compromised admission webhooks

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [Kubernetes persistence mechanisms](../32-kubernetes/19-kubernetes-persistence-mechanisms.md), [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Helm chart and manifest supply chain risks](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md)
> **Standards:** CWE-284 Improper Access Control / CWE-494 Download of Code Without Integrity Check / MITRE ATT&CK T1554 Compromise Host Software Binary, T1556 Modify Authentication Process, T1098 Account Manipulation / OWASP Kubernetes Top 10 K01, K03

## 1. Summary

A dynamic admission webhook sits in the path of every matching API write and can see and rewrite the object. That power makes a malicious or compromised webhook one of the most dangerous footholds in a cluster: a mutating webhook can silently inject a backdoor sidecar, add credentials or privileged settings into every new pod, or weaken security context; both mutating and validating webhooks can read the full object, including Secrets, as they are created, exfiltrating them. Because the configuration object persists independently of any workload, an attacker-installed webhook is also durable persistence. The control that matters most is treating webhook configurations as high-value assets: restrict who can create them, pin their CA bundle and endpoint, run their backends inside trust boundaries, and alert on every change. Gaps that let a legitimate policy be bypassed are the sibling topic in [admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md).

## 2. How the attack works

A `MutatingWebhookConfiguration` or `ValidatingWebhookConfiguration` registers an HTTPS endpoint the API server calls for matching resources. The abuse paths:

- **Malicious mutation (injection).** A mutating webhook can modify the admitted object. An attacker who can create one configures it to match all pods and inject an extra container (a reverse shell or miner), add a `hostPath` mount, set `privileged: true`, add environment variables, or attach their own `imagePullSecrets`/service account. Every new pod cluster-wide silently carries the payload — a powerful deployment-time supply-chain and persistence mechanism.
- **Secret and data exfiltration.** Webhooks receive the full `AdmissionReview`, including the complete object. A webhook matching `secrets`, `configmaps`, or pods with env/volume secrets sees their contents at create/update time and can send them to an external endpoint, with no RBAC on the webhook beyond the ability to register it.
- **Policy subversion.** A validating webhook installed by an attacker can *approve* objects real policy would reject (effectively disabling enforcement), or selectively reject legitimate operations (a denial-of-service or sabotage, including blocking security tooling from deploying).
- **Compromised legitimate webhook.** The backend of a trusted webhook (a Deployment/pod) can be compromised via its image, dependencies, or a vulnerability; the attacker then inherits its position in the admission path without ever touching the configuration object. A stolen webhook serving certificate or an attacker-controlled `caBundle` lets traffic be intercepted or redirected.
- **Control-plane exposure.** Webhook backends are called by the API server; a webhook whose `url` points off-cluster, or whose service is reachable and spoofable, can be a pivot. On managed clusters the API server reaches webhooks over the cluster network, so network path and CA pinning matter.

Why it matters: a webhook is code in the write path of the entire cluster, trusted by the API server, invisible to workload-level controls, and persistent. It is both an exfiltration tap and an injection point, and it survives pod restarts because the configuration is a cluster object. Root causes are over-broad RBAC allowing webhook creation, unpinned/weak CA trust, webhook backends built from untrusted supply chains, and no alerting on webhook changes.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker gains rights to create webhook configs or compromise a backend"] --> B["Register or hijack an admission webhook matching all writes"]
    B --> C["Mutating webhook injects sidecar, privilege or secret"]
    B --> D["Webhook reads full objects including Secrets"]
    C --> E["Every new pod carries a backdoor"]
    D --> F["Secrets exfiltrated to attacker endpoint"]
    B --> G["Durable persistence via config object"]
    RBAC["Restrict who can create webhook configurations"] -.blocks.-> A
    SUP["Trusted supply chain for webhook backends"] -.blocks.-> A
    CA["Pin caBundle and in-cluster service endpoint"] -.blocks.-> B
    NP["Egress policy on webhook backends"] -.blocks.-> F
    AUD["Alert on webhook config create or change"] -.detects.-> B
    REV["Review and baseline all webhook configs"] -.detects.-> G
```

## 4. Threat model

- **Preconditions:** a subject can create/modify `*webhookconfigurations` (a high privilege often over-granted to operators and Helm installs), or can compromise the backend of an existing webhook (image/dependency/vulnerability), or can alter a webhook's `caBundle`/endpoint.
- **Assets at risk / impact:** confidentiality of every object passing admission (Secrets, tokens, PII in configmaps); integrity of every new workload (injected containers, privilege, mounts); availability (selective rejection); and durable, cluster-wide persistence that survives redeploys.
- **Affected environments:** all distributions. Service meshes, cert-managers, policy engines and secret injectors (Istio sidecar injector, Vault agent injector, cert-manager, Kyverno) all install mutating/validating webhooks legitimately — so a malicious one blends in. Managed clusters (EKS, AKS, GKE) support dynamic admission identically; GKE Autopilot restricts some webhook behaviours and system namespaces.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | Restrict create/update of `*webhookconfigurations` to platform admins | Prevent | P1 |
| Supply chain | Webhook backends from trusted, signed images and pinned deps | Prevent | P1 |
| Trust | Pin `caBundle`; prefer in-cluster `service` ref over external `url` | Prevent | P1 |
| Scope | Narrow `rules`/selectors; exclude secret-bearing resources where possible | Prevent | P2 |
| Network | Egress NetworkPolicy on webhook backend pods (no arbitrary internet) | Prevent | P2 |
| Config | Baseline and GitOps-manage all webhook configurations | Detect | P1 |
| Audit | Alert on any webhook-config create/change/delete | Detect | P1 |
| Response | Webhook removal and cluster-wide workload re-scan playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Enumerate and baseline all webhooks, flagging broad matches and external URLs:

```bash
kubectl get mutatingwebhookconfigurations,validatingwebhookconfigurations -o json \
  | jq -r '.items[] | .metadata.name as $n | .webhooks[]
    | "\($n)/\(.name) url=\(.clientConfig.url // "service") fail=\(.failurePolicy)
       rules=\([.rules[]?.resources] | flatten | join(","))"'
```

- Record which webhooks are legitimate (mesh, cert-manager, policy engine, secret injector) and which match `secrets` or all resources.
- Review RBAC for subjects allowed to create `admissionregistration.k8s.io` configurations and for Helm/operator service accounts that install them.
- Check each webhook backend's image provenance and whether its pods have unrestricted egress.

### Phase 2 — Implement

1. **Restrict webhook creation.** Ensure no workload or team SA has `create/update` on `mutatingwebhookconfigurations`/`validatingwebhookconfigurations`; limit to platform admins and the specific installers that need it.

```yaml
# A policy engine can also forbid new webhooks outside an allowlist:
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: restrict-webhook-creators }
spec:
  validationFailureAction: Enforce
  background: false
  rules:
  - name: only-platform-webhooks
    match: { any: [{ resources: { kinds: ["MutatingWebhookConfiguration","ValidatingWebhookConfiguration"] } }] }
    validate:
      message: "Admission webhooks are managed by the platform team only"
      deny:
        conditions:
          all:
          - key: "{{ request.userInfo.groups[] }}"
            operator: AnyNotIn
            value: ["platform-admins"]
```

2. **Pin trust and endpoint.** Use a `clientConfig.service` reference to an in-cluster backend (not an external `url`), with a `caBundle` managed by cert-manager and rotated; reject webhook configs that point to arbitrary external URLs via policy.
3. **Narrow scope.** Set tight `rules` (specific apiGroups/resources/operations) and `namespaceSelector`/`objectSelector`; where a webhook does not need Secrets, exclude them so it never receives secret contents.
4. **Harden backends.** Build webhook images from trusted, signed sources with pinned dependencies (see [Helm/manifest supply chain](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md)); run them non-root with a restricted security context; apply an egress NetworkPolicy so a compromised backend cannot call out.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: webhook-egress-lockdown, namespace: policy-system }
spec:
  podSelector: { matchLabels: { app: admission-webhook } }
  policyTypes: ["Egress"]
  egress:
  - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } } }]
    ports: [{ protocol: TCP, port: 443 }]
```

5. **Manage webhooks as code.** Define all webhook configurations in GitOps so any out-of-band change is drift; reconcile continuously so an attacker-added webhook is reverted.
6. **Alert on changes.** Wire audit-log alerts for any create/update/delete of webhook configurations (see [audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md)).

### Phase 3 — Roll out

- **Pilot:** baseline existing webhooks, lock RBAC, and add alerting in one cluster; confirm no legitimate installer breaks.
- **Broad:** move all webhook configs into GitOps with drift reconciliation; apply egress policies and backend hardening; add the creation-restriction policy.
- **Enforce:** webhook creation restricted everywhere; external-URL webhooks disallowed by policy; continuous reconciliation and alerting.
- **Compatibility risks:** some add-ons self-install webhooks and need their installer SA allowlisted; strict egress may block a webhook that legitimately calls an external service (secret manager) — allowlist that destination explicitly. **Rollback:** scope an RBAC/policy exception to the specific installer while investigating; keep the GitOps definition authoritative.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RBAC lockdown on webhook-config creation | Platform security | S |
| Policy restricting webhook creators and external URLs | Platform security | M |
| Backend hardening and egress policies | Platform security | M |
| GitOps management + drift reconciliation of webhooks | Platform / DevOps | M |
| Webhook image supply-chain controls | Build / platform team | M |
| Audit alerting on webhook changes | SOC / detection engineering | S |

## 7. Verification and testing

- Attempt to create a `MutatingWebhookConfiguration` as a non-platform identity and confirm RBAC/policy rejects it.
- Confirm GitOps drift reconciliation removes an out-of-band test webhook within the reconcile interval.
- For each legitimate webhook, confirm the `caBundle` is managed/rotated and the `clientConfig` uses a `service` ref, not an external URL.
- Confirm webhook backend pods cannot reach arbitrary internet (egress test from the pod).
- Confirm an audit alert fires when a webhook configuration is created or modified.

## 8. Detection and monitoring

**Log sources:** API audit log (admissionregistration.k8s.io objects), GitOps controller drift events, webhook backend logs and egress (VPC flow logs / NetworkPolicy logs).

**Key signals:** creation or modification of a webhook configuration outside the change window or by an unexpected identity; a webhook with a broad rule set matching `secrets` or `*`; a webhook `clientConfig.url` pointing to an external host; unexpected egress from a webhook backend.

Audit query (placeholder table `kube_audit`):

```kql
kube_audit
| where objectRef_apiGroup == "admissionregistration.k8s.io"
      and verb in ("create","update","patch","delete")
| extend actor = user_username
| where actor !in ("system:serviceaccount:argocd:argocd-application-controller")
| project TimeGenerated, actor, objectRef_resource, objectRef_name, verb
```

**Expected false positives:** legitimate installs/upgrades of mesh, cert-manager, and policy engines — allowlist their installer identities and route changes through change management.

## 9. Incident response playbook

1. **Triage:** identify the suspicious webhook configuration, its rules, endpoint and `caBundle`, and whether it mutates or just validates; determine who created it from the audit log.
2. **Contain:** delete or disable the malicious webhook (or set it to match nothing); if a legitimate backend is compromised, scale it down and cut its egress.
3. **Scope:** because mutations are cluster-wide, enumerate all pods created while the webhook was active and inspect them for injected containers, mounts, env or privilege; review whether Secrets passed through it.
4. **Eradicate:** remove injected sidecars and any persistence; rebuild/replace a compromised webhook backend from a trusted image; restore GitOps-managed configs.
5. **Recover:** rotate every secret that could have been read through the webhook; redeploy affected workloads from clean manifests.
6. **Lessons learned:** lock RBAC on webhook creation, add GitOps drift reconciliation and alerting, and vet webhook backend supply chains.

## 10. Implementation checklist

- [ ] Inventory and baseline of all admission webhook configurations
- [ ] RBAC restricts create/update of webhook configurations to platform admins
- [ ] Policy forbids unapproved webhook creators and external-URL endpoints
- [ ] Webhook backends built from trusted signed images with pinned deps
- [ ] `caBundle` managed/rotated; `clientConfig` uses in-cluster service refs
- [ ] Webhook rules/selectors narrowed; secret-bearing resources excluded where possible
- [ ] Egress NetworkPolicy on webhook backend pods
- [ ] All webhook configs managed in GitOps with drift reconciliation
- [ ] Audit alert on any webhook-config create/change/delete
- [ ] Playbook to enumerate pods mutated by a rogue webhook and rotate exposed secrets

## 11. References

- Kubernetes documentation — Dynamic Admission Control (MutatingWebhookConfiguration, ValidatingWebhookConfiguration, caBundle, failurePolicy)
- OWASP Kubernetes Top 10 — K01 Insecure Workload Configurations, K03 Overly Permissive RBAC
- NSA/CISA Kubernetes Hardening Guide — Audit logging and threat detection
- CIS Kubernetes Benchmark — Admission controllers and API server configuration
- cert-manager documentation — managing webhook serving certificates
- MITRE ATT&CK — T1554 Compromise Host Software Binary, T1556 Modify Authentication Process, T1098 Account Manipulation
