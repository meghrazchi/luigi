# Ingress controller vulnerabilities and annotation injection

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Service exposure via NodePort, LoadBalancer and externalIPs](11-service-exposure-via-nodeport-loadbalancer-and-externalips.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Weak namespace multi-tenancy isolation](13-weak-namespace-multi-tenancy-isolation.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md)
> **Standards:** CWE-94 Improper Control of Generation of Code (Injection) / CWE-74 Injection / CWE-269 Improper Privilege Management / MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1552.007 (Unsecured Credentials: Container API)

## 1. Summary

An ingress controller terminates external traffic and turns `Ingress` objects into proxy configuration, so it runs with high privilege: it reads TLS Secrets, often cluster-wide, and holds a network position in front of every exposed service. Two problem classes dominate. First, annotation/configuration injection: many controllers (notably ingress-nginx) let `Ingress` annotations inject raw proxy config, which — as in the 2025 "IngressNightmare" CVEs (CVE-2025-1974 and related) — allowed config injection via the admission controller leading to remote code execution and cluster-wide Secret theft. Second, controller CVEs and misconfigurations: path handling, SSRF via auth/mirror directives, and over-broad RBAC. The controls that matter most are patching the controller promptly, disabling raw config-snippet annotations, locking down the admission webhook, and running the controller with least privilege and strict namespace scoping.

## 2. How the attack works

The controller watches `Ingress` resources and renders them into a proxy config (nginx.conf, Envoy, HAProxy). Because tenants or app teams create `Ingress` objects, their fields become inputs to privileged config generation.

- **Annotation / snippet injection.** Controllers that support `configuration-snippet`, `server-snippet`, `stream-snippet`, or similar annotations let an `Ingress` author inject arbitrary proxy directives. If allowed, a tenant can add directives that read files, proxy to internal/metadata endpoints, or (via Lua/`ssl_engine`/`load_module`-style tricks in ingress-nginx) achieve code execution in the controller pod. The "IngressNightmare" class abused the admission controller path to inject config and execute code without even persisting an Ingress.
- **Admission-controller exposure.** ingress-nginx runs a validating admission webhook that renders candidate config; if that endpoint is reachable (in-cluster or exposed) and unpatched, crafted AdmissionReview requests inject config and run code in the controller, which typically can read all TLS Secrets.
- **Path and routing confusion.** Mishandled `rewrite-target`, regex paths, or `use-regex` can expose unintended backends or allow path traversal to internal services. Misused `auth-url`/`mirror`/`proxy-pass` targets can be pointed at internal addresses, enabling SSRF (see [Server-side request forgery](../08-web-application/07-server-side-request-forgery-ssrf.md) and [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md)).
- **Request smuggling and header injection.** A proxy chain (CDN → ingress → app) with inconsistent parsing enables request smuggling or header injection (see [HTTP request smuggling](../08-web-application/18-http-request-smuggling.md) and [CRLF injection and response splitting](../08-web-application/25-crlf-injection-and-response-splitting.md)).
- **Over-privileged controller.** By default many controllers can read Secrets across all namespaces (for TLS) and hold broad RBAC. A compromised controller therefore yields every TLS private key and often more. In multi-tenant clusters, one tenant's Ingress affecting shared controller config can impact others (see [Weak namespace multi-tenancy isolation](13-weak-namespace-multi-tenancy-isolation.md)).

Why it matters: the ingress controller is internet-facing, privileged, and fed by tenant-controlled objects. A single injection or unpatched CVE can pivot from an anonymous HTTP request to code execution with access to all cluster TLS Secrets.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker crafts Ingress or AdmissionReview"] --> B["Inject raw proxy config via annotations"]
    A --> C["Reach unpatched admission webhook"]
    B --> D["Controller renders attacker directives"]
    C --> D
    D --> E["Code execution in controller pod"]
    E --> F["Read all TLS Secrets, SSRF, pivot"]
    M["Patch controller to fixed version"] -.blocks.-> C
    N["Disable snippet/config annotations"] -.blocks.-> B
    O["allow-snippet-annotations false; restrict annotations"] -.blocks.-> B
    P["Lock admission webhook network access"] -.blocks.-> C
    Q["Least-privilege RBAC; scope Secret access"] -.blocks.-> F
    R["Per-namespace controllers for tenants"] -.blocks.-> F
    D --> S["Alert on snippet annotations and config reloads"]
```

## 4. Threat model

- **Preconditions:** an internet-facing ingress controller that is unpatched OR permits raw config-snippet annotations OR has over-broad Secret/RBAC access; ability to create/modify `Ingress` objects (a tenant, a compromised app namespace) or reach the admission endpoint.
- **Assets at risk / impact:** code execution in the controller, theft of all TLS private keys it can read, SSRF to internal and metadata services, traffic redirection, and cross-tenant impact. Potentially a stepping stone to cluster-admin.
- **Affected environments:** any cluster with an ingress controller — ingress-nginx (widely affected by IngressNightmare), HAProxy, Traefik, Contour/Envoy, and cloud-native controllers. Managed clusters (EKS/AKS/GKE) commonly run ingress-nginx or cloud LB controllers (AWS Load Balancer Controller, GKE ingress, AGIC on AKS); cloud LB controllers avoid in-cluster snippet rendering but still hold broad IAM/RBAC and can misroute.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | Keep ingress controller on a fixed, supported version | Prevent | P1 |
| Config | `allow-snippet-annotations: false`; disable raw snippet/config annotations | Prevent | P1 |
| Admission | Restrict network access to the admission webhook; validate/patch it | Prevent | P1 |
| Policy | OPA/Kyverno gating of dangerous annotations and hostnames per namespace | Prevent | P2 |
| RBAC | Least-privilege controller SA; scope TLS Secret access to needed namespaces | Prevent | P1 |
| Tenancy | Separate controllers (or IngressClass) per tenant/trust zone | Prevent | P2 |
| Edge | Consistent proxy chain; disable ambiguous parsing; WAF in front | Prevent/Detect | P2 |
| Monitoring | Alert on snippet annotations, config reload errors, SSRF-like upstreams | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify every ingress controller, its type and version: `kubectl get pods -A -l app.kubernetes.io/name=ingress-nginx -o jsonpath='{.items[*].spec.containers[*].image}'` (and equivalents for Traefik/Contour/HAProxy). Compare against current fixed releases.
- Check whether snippet annotations are allowed: inspect the controller ConfigMap for `allow-snippet-annotations` and look for existing `nginx.ingress.kubernetes.io/*-snippet` annotations: `kubectl get ingress -A -o yaml | grep -i snippet`.
- Map the admission webhook: `kubectl get validatingwebhookconfigurations | grep ingress` and confirm its service is only reachable in-cluster from the API server.
- Review controller RBAC: which Secrets/namespaces it can read (`kubectl get clusterrole,clusterrolebinding -o yaml | grep -A5 ingress`).
- Determine the proxy chain (CDN/LB → ingress → app) and whether parsing is consistent; check for exposed `auth-url`/`mirror`/`proxy-pass` to internal hosts.

### Phase 2 — Implement

1. **Patch the controller now** to a version that fixes known config-injection/RCE CVEs (for ingress-nginx, a release addressing the IngressNightmare set including CVE-2025-1974). Make patching the first action if snippets are enabled or the webhook is exposed.

2. **Disable raw config snippets** in the controller configuration and reject snippet annotations.

```yaml
# ingress-nginx controller ConfigMap (excerpt)
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  allow-snippet-annotations: "false"
  annotations-risk-level: "Critical"   # reject High/Critical-risk annotations
  strict-validate-path-type: "true"
```

3. **Gate dangerous annotations with admission policy** so even if snippets are re-enabled by mistake, policy rejects them and restricts hostnames per namespace.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: deny-ingress-snippets
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-snippet-annotations
      match:
        any:
          - resources:
              kinds: ["Ingress"]
      validate:
        message: "Raw nginx snippet annotations are not permitted"
        foreach:
          - list: "request.object.metadata.annotations"
            deny:
              conditions:
                any:
                  - key: "{{ element || '' }}"
                    operator: AnyIn
                    value: ["*server-snippet*","*configuration-snippet*","*stream-snippet*"]
```

4. **Lock down the admission webhook.** Ensure its Service is `ClusterIP`, reachable only from the API server, and protected by NetworkPolicy; keep it patched. Do not expose the webhook port publicly.

5. **Least-privilege controller RBAC.** Scope the controller's Secret read to only the namespaces it serves where possible, and avoid cluster-wide `secrets` read if the deployment supports namespaced watch. Remove unused permissions.

6. **Isolate tenants** by running separate controller instances or distinct `IngressClass` per trust zone, so one tenant's Ingress cannot alter shared config or read another's TLS Secrets. See [Weak namespace multi-tenancy isolation](13-weak-namespace-multi-tenancy-isolation.md).

7. **Harden the proxy chain.** Ensure CDN/LB and ingress parse requests consistently, disable ambiguous features, constrain `auth-url`/`mirror`/upstream targets to allowlisted hosts (block link-local/metadata ranges), and put a WAF in front.

### Phase 3 — Roll out

- **Pilot:** patch and disable snippets on a staging controller; confirm apps that relied on snippets still work (migrate their needs to supported annotations or a dedicated config).
- **Broad:** apply fleet-wide; deploy the admission policy in `Audit` then `Enforce`.
- **Enforce:** block snippet annotations and unapproved hostnames by policy; CI/CD check that controllers are on patched versions; quarterly RBAC review.
- **Compatibility risks:** disabling snippets breaks Ingresses that depend on custom nginx directives — inventory and migrate them first. Narrowing Secret RBAC can break TLS for namespaces you forgot to include. **Rollback:** keep the prior ConfigMap and RBAC; policies can run in `Audit` while migrating.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Patch ingress controllers | Platform / security | S |
| Disable snippets and migrate dependents | Platform / app teams | M |
| Admission policy for annotations | Security / platform | M |
| Webhook network lockdown | Platform operators | S |
| Controller RBAC scoping and tenant isolation | Platform / security | M |

## 7. Verification and testing

- Confirm the controller version matches a fixed release (image tag) and that `allow-snippet-annotations` is `false` in the ConfigMap.
- Authorized test: create an `Ingress` with a `configuration-snippet` annotation and confirm admission policy or the controller rejects it.
- Verify the admission webhook Service is `ClusterIP` and a NetworkPolicy restricts it; from an app pod, confirm the webhook port is unreachable.
- Check controller RBAC: `kubectl auth can-i get secrets -A --as=system:serviceaccount:ingress-nginx:ingress-nginx` reflects only intended scope.
- Test SSRF guards: confirm `auth-url`/upstream cannot reach link-local `169.254.169.254` (metadata) from the controller.

## 8. Detection and monitoring

**Log sources:** ingress controller logs (config reloads, errors), Kubernetes API audit for `Ingress` create/update and `validatingwebhookconfigurations`, admission webhook logs, WAF/edge logs.

**Key signals:** `Ingress` objects with snippet/config annotations; controller config-reload errors or unexpected reloads; upstreams pointing at internal/metadata addresses; AdmissionReview requests from unexpected sources; spikes of 400/500s indicating parser confusion.

```json
// Kubernetes audit policy snippet: capture Ingress and webhook changes
{
  "level": "RequestResponse",
  "resources": [
    {"group": "networking.k8s.io", "resources": ["ingresses"]},
    {"group": "admissionregistration.k8s.io", "resources": ["validatingwebhookconfigurations"]}
  ]
}
```

Alert: any `Ingress` create/update whose annotations contain `*-snippet`, or upstream/`auth-url` targets in `169.254.0.0/16`, `127.0.0.0/8`, or RFC1918 metadata ranges.

**Expected false positives:** legitimate apps that still use supported annotations, planned controller upgrades (reloads), and internal auth integrations using `auth-url` to approved internal hosts — allowlist these.

## 9. Incident response playbook

1. **Triage:** identify the controller version, whether snippets were enabled, which Ingress/AdmissionReview triggered it, and what the controller SA can read.
2. **Contain:** cordon external traffic to the affected controller (scale down or firewall), disable snippet annotations, and isolate the controller pod.
3. **Eradicate:** patch the controller, rotate all TLS private keys/Secrets the controller could read, remove malicious Ingress objects and any injected config, and rebuild the controller pod from a clean image.
4. **Recover:** restore ingress routing with the patched, snippet-disabled controller; re-issue TLS certs; verify upstreams and routes.
5. **Lessons learned:** enforce the snippet-deny policy, scope controller RBAC, and add per-tenant controller isolation; add reload/annotation detections.

## 10. Implementation checklist

- [ ] Ingress controller on a current, CVE-patched version
- [ ] `allow-snippet-annotations: false`; raw snippet annotations rejected
- [ ] Admission policy blocks snippet annotations and unapproved hostnames
- [ ] Admission webhook is ClusterIP, API-server-only, NetworkPolicy-protected
- [ ] Controller ServiceAccount scoped to least privilege and needed Secret namespaces
- [ ] Tenants isolated via separate controllers or IngressClass
- [ ] Upstream/`auth-url`/`mirror` targets allowlisted; metadata/link-local blocked
- [ ] Consistent proxy chain parsing; WAF in front of ingress
- [ ] Alerts on snippet annotations, config-reload errors, SSRF-like upstreams
- [ ] IR playbook rotates all TLS keys the controller could read

## 11. References

- Kubernetes ingress-nginx documentation — "Annotations", "ConfigMap options" (`allow-snippet-annotations`, `annotations-risk-level`), and security advisories (IngressNightmare / CVE-2025-1974 fixes)
- Kubernetes documentation — "Ingress" and "Ingress Controllers"
- OWASP — SSRF Prevention Cheat Sheet and HTTP Request Smuggling guidance
- NSA/CISA Kubernetes Hardening Guidance — network separation and least privilege
- CIS Kubernetes Benchmark — admission control and RBAC controls
- MITRE ATT&CK — T1190 (Exploit Public-Facing Application)
