# API aggregation and extension API server abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Malicious or compromised admission webhooks](../32-kubernetes/06-malicious-or-compromised-admission-webhooks.md), [Operator and controller over-privilege](../32-kubernetes/15-operator-and-controller-over-privilege.md), [Impersonation and authenticating proxy header abuse](../32-kubernetes/25-impersonation-and-authenticating-proxy-header-abuse.md), [Kubernetes persistence mechanisms](../32-kubernetes/19-kubernetes-persistence-mechanisms.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md)
> **Standards:** CWE-295 Improper Certificate Validation / CWE-284 Improper Access Control / MITRE ATT&CK T1557 Adversary-in-the-Middle / OWASP Kubernetes Top 10 K03 Overly Permissive RBAC, K09 Misconfigured Cluster Components

## 1. Summary

The Kubernetes aggregation layer lets an `APIService` object route a whole API group, such as `metrics.k8s.io`, to an extension API server running as a pod. CustomResourceDefinitions can similarly call conversion webhooks. These extension points receive requests, often with user identity headers and object contents, and their answers are trusted by the API server and by clients. Anyone who can create or modify an `APIService`, or who controls the backing service, can intercept or forge an entire API group; misconfigured TLS (`insecureSkipTLSVerify`) and broad delegated permissions make this easier. The control that matters most is restricting who can write `apiservices`, CRDs and their backing Services, and requiring verified TLS with a pinned `caBundle` for every extension endpoint.

## 2. How the attack works

When an `APIService` exists for `v1beta1.example.io`, the kube-apiserver proxies all requests for that group and version to the referenced Service, authenticating itself with the front-proxy client certificate and passing the original user in request headers. The extension server performs its own authorization, usually by delegating back to the API server with SubjectAccessReview, and returns objects to the caller.

In depth:
- **APIService registration or hijack.** An identity that can create or update `apiservices` can point an existing group (for example `metrics.k8s.io`, used by autoscalers) at its own Service, or register a new group that tools trust. Requests and their identity headers then flow to the attacker's pod. Because `apiservices` is cluster-scoped, this is a cluster-admin-equivalent permission that is easy to overlook.
- **Backing Service takeover.** If the attacker can modify the Service, Endpoints or EndpointSlices, or the Deployment behind an APIService (namespaced objects in, for example, `kube-system` or an operator namespace), they redirect traffic without touching the APIService.
- **`insecureSkipTLSVerify: true`.** The API server does not verify the extension server's certificate, so anyone who can answer on the Service address can impersonate it. Many charts set this for convenience.
- **Broad delegated permissions.** Extension servers commonly receive `system:auth-delegator` and read access to the `extension-apiserver-authentication` ConfigMap. Some also get wide RBAC for their own logic; compromise of the extension server pod then exposes those rights.
- **Conversion webhooks.** CRDs with `conversion.strategy: Webhook` send every stored object of that type to the webhook for conversion. A compromised or redirected webhook sees, and can alter, those objects, which may include sensitive configuration for operators.
- **Availability.** An unavailable APIService causes discovery failures, which can break `kubectl`, namespace deletion and garbage collection across the cluster.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains write on apiservices or backing Service"] --> B["API group routed to attacker-controlled endpoint"]
    B --> C["Receives requests and identity headers"]
    C --> D["Returns forged data or harvests objects"]
    P1["RBAC limits apiservices, CRD and Service writes"] -.blocks.-> A
    P2["caBundle pinned, no insecureSkipTLSVerify"] -.blocks.-> B
    P3["Admission policy on APIService and conversion changes"] -.blocks.-> B
    P4["Least-privilege RBAC for extension servers"] -.blocks.-> D
    D1["Audit alert on APIService create or update"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** an identity with write access to `apiservices`, CRDs, or the namespaced Service, Endpoints or Deployment backing an extension; or an extension endpoint configured without TLS verification; or a compromised extension server pod.
- **Assets at risk / impact:** integrity of API responses (metrics used for autoscaling, custom resources used by operators), confidentiality of objects passed to conversion webhooks, user identity headers, cluster availability through broken discovery, and stealthy persistence.
- **Affected environments:** clusters running metrics-server, custom metrics adapters, service catalog style extensions, operators with conversion webhooks, and multi-cluster or virtualization add-ons that register API groups.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | Write on `apiservices` and `customresourcedefinitions` limited to cluster admins and GitOps | Prevent | P1 |
| RBAC | Write on Services, EndpointSlices and Deployments in extension namespaces restricted | Prevent | P1 |
| Configuration | Every APIService and conversion webhook uses a pinned `caBundle` | Prevent | P1 |
| Admission | Deny `insecureSkipTLSVerify: true` and unapproved APIService changes | Prevent | P2 |
| Extension servers | Least-privilege RBAC and network policy for extension pods | Prevent | P2 |
| Supply chain | Extension images from trusted, signed sources | Prevent | P2 |
| Monitoring | Audit alerts on APIService and CRD conversion changes | Detect | P1 |
| Monitoring | Alert on unavailable APIServices | Detect | P3 |
| Response | Restore APIService definitions from Git and rotate exposed credentials | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List APIServices that are backed by a Service (not local) and their TLS settings:

```bash
kubectl get apiservices -o json | jq -r '.items[] | select(.spec.service != null)
  | [.metadata.name, .spec.service.namespace + "/" + .spec.service.name,
     (.spec.insecureSkipTLSVerify // false | tostring),
     ((.spec.caBundle // "") | length > 0 | tostring)] | @tsv'
kubectl get crd -o json | jq -r '.items[] | select(.spec.conversion.strategy == "Webhook") | .metadata.name'
```

- List identities that can create, update or patch `apiservices` and `customresourcedefinitions` (`kubectl auth can-i` per role or a RBAC analysis tool).
- Identify the namespaces of backing Services and who can modify objects there.

### Phase 2 — Implement

1. **Restrict RBAC.** Remove `apiservices` and CRD write rights from operators and humans who do not need them; manage these objects only through GitOps with review.
2. **Pin TLS.** Set `caBundle` on every APIService and conversion webhook, ideally injected by cert-manager's CA injector, and remove `insecureSkipTLSVerify`.
3. **Admission guard** with a ValidatingAdmissionPolicy:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: apiservice-require-tls-verification }
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ["apiregistration.k8s.io"]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["apiservices"]
  validations:
  - expression: "!has(object.spec.service) || !has(object.spec.insecureSkipTLSVerify) || object.spec.insecureSkipTLSVerify == false"
    message: "APIServices must verify TLS with a caBundle"
  - expression: "!has(object.spec.service) || request.userInfo.username == 'system:serviceaccount:gitops:controller'"
    message: "Service-backed APIServices may only be changed by the GitOps controller"
```

   Bind it with a ValidatingAdmissionPolicyBinding; adjust the controller identity to your environment.
4. **Least privilege for extension servers.** Give them only `system:auth-delegator`, the authentication ConfigMap reader role and the specific resources they serve; isolate their namespace with network policy so only the API server can reach the serving port.
5. **Protect extension namespaces.** Treat namespaces that host extension servers like `kube-system`: no general developer write access.

### Phase 3 — Roll out

- **Pilot:** run the admission policy with `validationActions: [Audit]` and review hits.
- **Broad:** fix charts that set `insecureSkipTLSVerify`; move APIService and CRD management to GitOps.
- **Enforce:** switch the binding to `Deny`; alert on any manual change.
- **Compatibility risks:** some add-ons regenerate APIServices at start-up and need their service account allowlisted, or a CA injector. **Rollback:** set the binding back to audit while fixing an add-on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| APIService and conversion webhook inventory | Platform team | S |
| RBAC restriction | Platform security | S |
| caBundle injection and TLS fixes | Platform team | M |
| Admission policy | Platform security | S |
| Extension server RBAC and network policy | Platform team | M |
| Audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- The Phase 1 query shows no APIService with `insecureSkipTLSVerify` true and none without `caBundle`.
- In staging, an update to an APIService by a non-GitOps identity is denied by admission.
- `kubectl auth can-i update apiservices --as=<developer or operator identity>` returns `no` for non-admin identities.
- `kubectl get apiservices` reports all service-backed APIServices as `Available`.

## 8. Detection and monitoring

**Log sources:** Kubernetes audit log for `apiregistration.k8s.io/apiservices` and `apiextensions.k8s.io/customresourcedefinitions`, Service and EndpointSlice changes in extension namespaces, API server logs for aggregation errors.

**Key signals:** create, update or patch on `apiservices` outside a deployment window or by a non-GitOps identity; changes to a CRD's `spec.conversion`; Service or EndpointSlice changes for extension backends; APIService becoming unavailable.

```kql
kube_audit   // placeholder table
| where objectRef_apiGroup == "apiregistration.k8s.io" and objectRef_resource == "apiservices"
| where verb in ("create", "update", "patch", "delete")
| where user_username != "system:serviceaccount:gitops:controller"
| project TimeGenerated, user_username, verb, objectRef_name, sourceIPs, responseStatus_code
```

**Expected false positives:** add-on upgrades that re-register APIServices, and CA injectors updating `caBundle`.

## 9. Incident response playbook

1. **Triage:** compare live APIService and CRD conversion settings with Git; identify the backing pods and who changed them.
2. **Contain:** restore the APIService from Git or delete a rogue one; scale down the suspicious backing Deployment.
3. **Eradicate:** remove the RBAC rights used, fix TLS settings, rebuild extension images from trusted sources.
4. **Recover:** treat objects that passed through a compromised conversion webhook and identity headers as exposed; rotate affected Secrets and review autoscaling or operator actions taken on forged data.
5. **Lessons learned:** add the change path to admission policy and alerts.

## 10. Implementation checklist

- [ ] Inventory of service-backed APIServices and conversion webhooks
- [ ] `apiservices` and CRD write limited to admins and GitOps
- [ ] Extension namespaces protected like `kube-system`
- [ ] `caBundle` pinned on every APIService and conversion webhook
- [ ] No `insecureSkipTLSVerify`
- [ ] Admission policy enforces TLS verification and change control
- [ ] Extension servers have least-privilege RBAC and network policy
- [ ] Audit alerts on APIService and conversion changes
- [ ] Unavailable APIService alerting

## 11. References

- Kubernetes documentation — Kubernetes API Aggregation Layer and Configure the Aggregation Layer
- Kubernetes documentation — Set up an Extension API Server
- Kubernetes documentation — Versions in CustomResourceDefinitions (webhook conversion)
- Kubernetes documentation — Role Based Access Control Good Practices
- Kubernetes documentation — Validating Admission Policy
- OWASP Kubernetes Top 10 — K09 Misconfigured Cluster Components
