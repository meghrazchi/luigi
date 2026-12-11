# Admission controller bypass and policy gaps

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Container runtime socket exposure](../32-kubernetes/02-container-runtime-socket-exposure.md), [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md)
> **Standards:** CWE-284 Improper Access Control / CWE-693 Protection Mechanism Failure / MITRE ATT&CK T1610 Deploy Container, T1562.001 Impair Defenses: Disable or Modify Tools / OWASP Kubernetes Top 10 K01 Insecure Workload Configurations, K07 Missing Network Segmentation Controls

## 1. Summary

Admission control is the enforcement point where Kubernetes approves, mutates or rejects a resource before it is persisted. Policy gaps — namespaces with no Pod Security Admission label, webhooks configured `failurePolicy: Ignore`, `namespaceSelector`/`objectSelector` exclusions that are too broad, policy engines left in `Audit`, or rules that only match `Pod` and miss the controllers that create pods — let a workload that policy was meant to forbid be created anyway. The control that matters most is treating admission as a closed system: every namespace governed, webhooks fail-closed on the resources that matter, and policies that match all pod-creating kinds, with the gaps continuously tested. This page covers gaps and bypasses in the policy configuration itself; a webhook that is itself malicious is covered in [malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md).

## 2. How the attack works

Admission runs as a chain: built-in controllers, then mutating webhooks, then validating webhooks and validating admission policies (CEL). An attacker who can create resources looks for a path the chain does not cover:

- **Ungoverned namespaces.** Pod Security Admission only applies to namespaces that carry the `pod-security.kubernetes.io/enforce` label. New namespaces, system namespaces, or ones created outside the GitOps path often have no label and silently default to no enforcement, so a privileged pod there is accepted.
- **Fail-open webhooks.** A webhook with `failurePolicy: Ignore` is skipped whenever the webhook backend is unavailable. An attacker (or a mere outage) that makes the policy service unreachable turns the gate off; worse, a `timeoutSeconds` too high plus `Ignore` makes this easy to trigger.
- **Selector exclusions.** `namespaceSelector` or `objectSelector` that exclude a label the attacker can set on their own namespace or object lets them opt out of policy. Excluding the webhook's own namespace, or `kube-system`, is common and can be abused if the attacker can create there.
- **Wrong resource scope.** A policy that validates `kind: Pod` does not see Deployments, DaemonSets, StatefulSets, Jobs, CronJobs, ReplicaSets or custom resources that create pods — the controller creates the pod with the API server's own identity, bypassing the pod-scoped rule. Rules must match the pod-templated kinds or use the pod itself plus the controllers.
- **Policy in audit/warn only.** Gatekeeper `enforcementAction: dryrun`, Kyverno `validationFailureAction: Audit`, or PSA `warn`/`audit` without `enforce` log violations but admit the resource.
- **Ordering and mutation races.** A mutating webhook that adds a sidecar or changes security context can be undone by a later mutation, or a validating policy can read a field a mutator later changes if ordering is wrong. CEL validating admission policies and well-ordered webhooks avoid this.
- **Disabling the plug.** An attacker with rights to edit `ValidatingWebhookConfiguration`/`MutatingWebhookConfiguration` or namespace labels can simply remove the enforcement (see [RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md)).

Why it matters: admission is the single choke point most cluster hardening relies on; a gap anywhere means the "guaranteed" controls (no privileged pods, image provenance, resource limits) are advisory. Root causes are incomplete rollouts, fail-open defaults chosen to avoid outages, and rules scoped to pods instead of their controllers.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker can create a workload"] --> B{"Admission chain covers this path?"}
    B -->|"Namespace has no PSA label"| C["Resource admitted unchecked"]
    B -->|"Webhook failurePolicy Ignore and backend down"| C
    B -->|"Rule matches Pod only not Deployment"| C
    B -->|"Selector exclusion attacker can set"| C
    C --> D["Forbidden workload runs"]
    GOV["Govern every namespace default-deny label"] -.blocks.-> B
    FC["failurePolicy Fail on critical webhooks"] -.blocks.-> B
    SCOPE["Match all pod-templated kinds"] -.blocks.-> B
    ENF["Policy engine in Enforce not Audit"] -.blocks.-> C
    RBAC["Restrict who edits webhook configs and ns labels"] -.blocks.-> A
    AUD["Audit alert on policy config changes"] -.detects.-> A
```

## 4. Threat model

- **Preconditions:** a subject can create or update pods or pod-templated resources, or can label namespaces / edit webhook configurations; the admission chain has a gap (ungoverned namespace, fail-open webhook, wrong scope, audit-only policy).
- **Assets at risk / impact:** every control admission was meant to guarantee — privileged/hostPath prevention, image signing/provenance, resource quotas, required securityContext — enabling the full set of workload-abuse attacks and a path to node and cluster compromise.
- **Affected environments:** all distributions. EKS and AKS ship with no Pod Security enforcement by default (operator must label namespaces or install a policy engine); GKE offers Pod Security / Policy Controller but these must be enabled; Autopilot enforces a built-in baseline. Managed policy add-ons (GKE Policy Controller, Azure Policy for AKS, EKS with Gatekeeper/Kyverno) still need correct scoping and enforce mode.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Govern every namespace (default PSA label via admission/GitOps) | Prevent | P1 |
| Admission | Policy engine in Enforce mode matching all pod-templated kinds | Prevent | P1 |
| Admission | Critical webhooks `failurePolicy: Fail` with tight timeout | Prevent | P1 |
| Admission | Narrow, non-attacker-controllable selectors | Prevent | P1 |
| RBAC | Restrict edit of webhook configs and namespace labels | Prevent | P1 |
| Admission | Prefer CEL ValidatingAdmissionPolicy for core invariants | Prevent | P2 |
| CI | Shift-left policy checks on manifests before deploy | Prevent | P2 |
| Audit | Alert on admission-config and namespace-label changes | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List namespaces lacking a PSA enforce label:

```bash
kubectl get ns -o json | jq -r '.items[]
  | select((.metadata.labels["pod-security.kubernetes.io/enforce"] // "") == "")
  | .metadata.name'
```

- List webhooks and their failurePolicy/selectors:

```bash
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o json \
  | jq -r '.items[].webhooks[] | "\(.name) fail=\(.failurePolicy) to=\(.timeoutSeconds)"'
```

- Check policy-engine mode (Kyverno `validationFailureAction`, Gatekeeper `enforcementAction`) and whether rules match only `Pod`.
- Review RBAC for who can edit `*webhookconfigurations` and label namespaces.

### Phase 2 — Implement

1. **Govern every namespace.** Make the restricted PSA label mandatory via a policy that rejects namespace creation without it, or apply it from the GitOps template.

```yaml
# Kyverno: require a PSA enforce label on new namespaces
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: require-ns-psa-label }
spec:
  validationFailureAction: Enforce
  rules:
  - name: psa-label
    match: { any: [{ resources: { kinds: ["Namespace"] } }] }
    validate:
      message: "Namespaces must set pod-security.kubernetes.io/enforce"
      pattern:
        metadata:
          labels:
            pod-security.kubernetes.io/enforce: "?*"
```

2. **Fail closed on critical webhooks.** Set `failurePolicy: Fail` and a short `timeoutSeconds` (for example 5) for security-critical validators, and run the webhook backend HA so fail-closed does not cause outages.
3. **Scope rules to all pod-templated kinds.** Match `Pod` plus `Deployment`, `DaemonSet`, `StatefulSet`, `Job`, `CronJob`, `ReplicaSet`, `ReplicationController`, and relevant CRDs, or validate the Pod itself (the final object) so controller-created pods are caught.
4. **Prefer CEL ValidatingAdmissionPolicy** for core invariants so enforcement is in-process and cannot be knocked offline like an external webhook.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: no-privileged }
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE","UPDATE"]
      resources: ["pods"]
  validations:
  - expression: "!object.spec.containers.exists(c, c.securityContext.privileged == true)"
    message: "privileged containers are not allowed"
```

5. **Turn enforcement on.** Move Kyverno to `Enforce` and Gatekeeper off `dryrun`; keep a parallel `Audit` policy one level stricter to surface drift.
6. **Lock down the controls themselves.** Restrict RBAC so only platform admins can edit webhook configurations or change `pod-security.kubernetes.io/*` labels; add CI policy checks (Conftest/Kyverno CLI/`kubeconform`) so violations are caught before deploy.

### Phase 3 — Roll out

- **Pilot:** run new rules in `Audit`/`Warn`, fix the surfaced violations with teams, and run webhook backends HA before flipping to `Fail`.
- **Broad:** enforce namespace governance and policy engine namespace by namespace; convert pod-only rules to controller-aware or Pod-final rules.
- **Enforce:** every namespace governed by default; critical webhooks fail-closed; RBAC locked; CI gate blocking.
- **Compatibility risks:** fail-closed webhooks can block all admissions if the backend is down (mitigate with HA and tight scope); governing system namespaces may break add-ons (use a `privileged` label for them, not an absence of policy). **Rollback:** switch a single webhook to `Ignore` or a namespace to `baseline` as a scoped, logged, time-boxed change.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Namespace governance policy and GitOps template | Platform security | M |
| Webhook failurePolicy/timeout + HA backends | Platform security | M |
| Rule scoping to all pod-templated kinds | Platform security | M |
| CEL ValidatingAdmissionPolicy for core invariants | Platform security | M |
| RBAC lockdown of admission configs | Platform security | S |
| CI shift-left policy checks | DevOps / app teams | M |

## 7. Verification and testing

- Create a namespace without a PSA label and confirm admission rejects it.
- Create a privileged pod via a Deployment (not a bare Pod) in a governed namespace and confirm it is rejected — proving controller-scope coverage.
- Scale the webhook backend to zero and confirm a forbidden create is still rejected (fail-closed) for critical webhooks.
- Attempt to set an excluded label on an attacker-style namespace and confirm it does not bypass the rule.
- Confirm RBAC denies a non-admin editing a `ValidatingWebhookConfiguration` (`kubectl auth can-i`).
- Run the CI policy check against a manifest with a known violation and confirm it fails the build.

## 8. Detection and monitoring

**Log sources:** API audit log (namespace label changes, webhook-config edits, admission decisions), policy-engine logs (Kyverno/Gatekeeper audit results), webhook backend logs.

**Key signals:** a `ValidatingWebhookConfiguration`/`MutatingWebhookConfiguration` created, modified or deleted; a namespace's PSA label removed or downgraded; a spike in admitted resources after a webhook became unavailable; policy engine switched to audit/dryrun.

Audit query (placeholder table `kube_audit`):

```kql
kube_audit
| where objectRef_resource in ("validatingwebhookconfigurations","mutatingwebhookconfigurations")
      and verb in ("update","patch","delete")
| project TimeGenerated, user_username, objectRef_name, verb
```

**Expected false positives:** legitimate platform changes to webhook configs and policy during upgrades — route these through change management so they are expected.

## 9. Incident response playbook

1. **Triage:** determine which gap was used (ungoverned namespace, fail-open, scope, disabled policy) from audit logs and the admitted resource.
2. **Contain:** restore the control (re-add the namespace label, set `failurePolicy: Fail`, flip policy to Enforce, revert the webhook-config change); delete the forbidden workloads.
3. **Scope:** find all resources admitted through the gap during the window; treat their nodes/tokens as potentially compromised.
4. **Eradicate:** remove attacker workloads and any persistence; close the specific gap (scope, selector, governance).
5. **Recover:** rotate credentials reachable by the admitted workloads; redeploy legitimate workloads under enforced policy.
6. **Lessons learned:** add a test for the gap to CI and to continuous policy testing; lock RBAC on admission configs; make namespace governance mandatory.

## 10. Implementation checklist

- [ ] Inventory of ungoverned namespaces, fail-open webhooks, and audit-only policies
- [ ] Every namespace carries an enforce PSA label (required at creation)
- [ ] Policy engine in Enforce mode cluster-wide
- [ ] Rules match all pod-templated kinds (or validate the final Pod)
- [ ] Critical webhooks set `failurePolicy: Fail` with tight timeout and HA backends
- [ ] Selectors cannot be opted out of by attacker-controllable labels
- [ ] Core invariants also enforced via CEL ValidatingAdmissionPolicy
- [ ] RBAC restricts editing webhook configs and PSA labels to platform admins
- [ ] CI shift-left policy checks block violating manifests
- [ ] Audit alerts on admission-config and namespace-label changes
- [ ] Continuous policy tests exercise known bypass paths

## 11. References

- Kubernetes documentation — Admission Controllers Reference, Dynamic Admission Control, Validating Admission Policy (CEL), Pod Security Admission
- OWASP Kubernetes Top 10 — K01 Insecure Workload Configurations
- CIS Kubernetes Benchmark — Admission control configuration
- NSA/CISA Kubernetes Hardening Guide
- Kyverno and OPA Gatekeeper documentation (enforcement actions, match scoping, failurePolicy)
- MITRE ATT&CK — T1610 Deploy Container, T1562.001 Impair Defenses
