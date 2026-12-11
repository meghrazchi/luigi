# Service exposure via NodePort, LoadBalancer and externalIPs

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Kubernetes dashboard and management UI exposure](09-kubernetes-dashboard-and-management-ui-exposure.md), [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md)
> **Standards:** CWE-668 Exposure of Resource to Wrong Sphere / CWE-284 Improper Access Control / MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1046 (Network Service Discovery)

## 1. Summary

Kubernetes `Service` types decide how a workload is reachable from outside the pod network, and each has an exposure footgun. A `NodePort` opens a high port (default 30000–32767) on every node, so if node security groups allow it, the service is reachable on all node IPs. A `LoadBalancer` provisions a cloud load balancer that is public by default on EKS, AKS and GKE unless an "internal" annotation is set. And `externalIPs` is an often-forgotten field that routes any listed IP to a service with no cloud-LB involvement and almost no guardrails — it has been used to hijack arbitrary cluster-node traffic. The controls that matter most are defaulting services to `ClusterIP`, forcing internal load balancers and firewall allowlists, blocking `externalIPs` by admission policy, and restricting NodePort ranges at the node firewall.

## 2. How the attack works

A `Service` abstracts a set of pods behind a stable virtual IP. The type controls external reachability, and the defaults lean open:

- **NodePort reachability.** A `NodePort` service tells kube-proxy to listen on a port on every node and forward to the pods. The service is then reachable at `NodeIP:NodePort` on all nodes — including public node IPs if the cloud firewall/security group allows that port range. Attackers scan node IPs for open high ports and reach internal apps, admin UIs, or databases directly, bypassing ingress/WAF (see [Port scanning / recon](../10-network/06-port-scanning-recon.md)).
- **LoadBalancer public by default.** Creating a `type: LoadBalancer` service provisions a cloud LB with a public IP unless annotated internal. Teams expose admin consoles, metrics endpoints, and databases this way without realizing the LB faces the internet (see [Publicly accessible managed databases](../14-cloud-container/24-publicly-accessible-managed-databases.md) and [Kubernetes dashboard exposure](09-kubernetes-dashboard-and-management-ui-exposure.md)).
- **externalIPs hijacking.** The `spec.externalIPs` field makes a service accept traffic for arbitrary IP addresses the author lists, with no ownership check. A tenant with `create`/`update` on Services can claim a node's IP, a VIP, or another service's IP and intercept or blackhole that traffic — a privilege-escalation and traffic-hijack primitive. Many clusters never restrict it.
- **LoadBalancer source-range gaps.** `loadBalancerSourceRanges` is optional; omitted, the LB accepts traffic from `0.0.0.0/0`. Cloud security groups and the service spec must both be set, or the allowlist is ineffective.
- **Combined with flat networking.** Once an external port reaches any pod, the flat default network often lets that pod reach the rest of the cluster (see [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)), so a single exposed service becomes a cluster foothold.

Why it matters: service exposure is set by app teams in a one-line YAML field, is easy to get wrong, and bypasses the controlled ingress path (TLS, auth, WAF). `externalIPs` in particular is a little-known field that grants traffic-hijacking power to anyone who can edit Services.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker scans node and LB IPs"] --> B["Find open NodePort or public LB"]
    A --> C["Abuse externalIPs to claim an IP"]
    B --> D["Reach backend directly, bypass ingress/WAF"]
    C --> E["Hijack or blackhole node/VIP traffic"]
    D --> F["Attack app, DB or admin endpoint"]
    E --> F
    M["Default services to ClusterIP"] -.blocks.-> B
    N["Force internal LB; set source ranges"] -.blocks.-> B
    O["Admission policy denies externalIPs"] -.blocks.-> C
    P["Node firewall restricts NodePort range"] -.blocks.-> B
    Q["NetworkPolicy default-deny limits pivot"] -.blocks.-> F
    B --> R["Alert on new NodePort/public LB services"]
    C --> S["Audit: Service with externalIPs created"]
```

## 4. Threat model

- **Preconditions:** a `NodePort`/`LoadBalancer` service plus permissive cloud firewall/security groups, OR a public LB without source ranges, OR ability to set `externalIPs` on a Service (RBAC `create`/`update` on services).
- **Assets at risk / impact:** direct reach to internal applications, admin UIs, metrics, and databases; bypass of ingress authentication/TLS/WAF; traffic interception or denial via `externalIPs`; a network foothold for lateral movement.
- **Affected environments:** all clusters. On EKS, AKS and GKE, `type: LoadBalancer` defaults to a public cloud LB unless annotated internal (`service.beta.kubernetes.io/aws-load-balancer-internal`, `service.beta.kubernetes.io/azure-load-balancer-internal`, `networking.gke.io/load-balancer-type: "Internal"`/`cloud.google.com/load-balancer-type: "Internal"`). NodePort exposure depends on node security groups/NSGs/firewall rules. `externalIPs` behaves the same everywhere and is governed only by RBAC and admission control.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Default to `ClusterIP`; require justification for NodePort/LoadBalancer | Prevent | P1 |
| Admission | Deny `externalIPs` cluster-wide (built-in `DenyServiceExternalIPs` or OPA/Kyverno) | Prevent | P1 |
| Cloud LB | Force internal LB annotations; require `loadBalancerSourceRanges` | Prevent | P1 |
| Firewall | Node security groups block NodePort range from the internet | Prevent | P1 |
| RBAC | Restrict who can create/edit Services, especially `externalIPs`/`type` | Prevent | P2 |
| Network | Default-deny NetworkPolicy to contain any reached pod | Prevent | P2 |
| Monitoring | Alert on new NodePort/public LB services and `externalIPs` use | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory service types and exposure: `kubectl get svc -A -o json | jq -r '.items[] | [.metadata.namespace,.metadata.name,.spec.type,(.spec.externalIPs//[]|join(",")),(.spec.loadBalancerSourceRanges//[]|join(","))] | @tsv'`.
- Flag any service with `externalIPs` set, any `LoadBalancer` without source ranges, and any `NodePort`.
- Check cloud LBs for public IPs and whether internal annotations are present; verify node security groups/NSGs for the NodePort range (30000–32767) open to `0.0.0.0/0`.
- Review RBAC for who can create/update Services across namespaces.
- Confirm whether the API server enables the `DenyServiceExternalIPs` admission plugin.

### Phase 2 — Implement

1. **Enable the built-in `externalIPs` denial.** On self-managed control planes, add the `DenyServiceExternalIPs` admission plugin to the API server, or enforce with policy on managed clusters.

```yaml
# Kyverno ClusterPolicy (excerpt) — reject Services that set externalIPs
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: deny-service-external-ips
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-external-ips
      match:
        any:
          - resources:
              kinds: ["Service"]
      validate:
        message: "Setting spec.externalIPs is not allowed"
        pattern:
          spec:
            X(externalIPs): "null"
```

2. **Force internal load balancers and source ranges.** Use policy to require internal annotations and a non-empty `loadBalancerSourceRanges` for any `LoadBalancer`, so public LBs are opt-in and reviewed.

```yaml
# Internal LB annotations by provider (set on the Service)
# AWS:   service.beta.kubernetes.io/aws-load-balancer-internal: "true"
# Azure: service.beta.kubernetes.io/azure-load-balancer-internal: "true"
# GKE:   networking.gke.io/load-balancer-type: "Internal"
spec:
  type: LoadBalancer
  loadBalancerSourceRanges:
    - "10.0.0.0/8"
    - "203.0.113.0/24"   # explicit allowlist, never 0.0.0.0/0
```

3. **Restrict the NodePort range at the node firewall.** Ensure cloud security groups/NSGs/host firewalls do not allow the NodePort range (30000–32767) from the internet; allow it only from the load balancer or trusted ranges. Prefer not using NodePort for anything externally reachable.

4. **Default services to `ClusterIP`** and route external traffic only through a reviewed ingress/gateway (with TLS, auth, WAF). Gate `NodePort`/`LoadBalancer` behind policy requiring a label/justification and review.

5. **Tighten RBAC** so only platform teams (or a reviewed path) can create `LoadBalancer`/`NodePort` services or set `externalIPs`; app teams get `ClusterIP` + ingress.

6. **Apply default-deny NetworkPolicy** so that even if a service is reached, the backing pod cannot freely pivot across the cluster. See [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md).

### Phase 3 — Roll out

- **Pilot:** apply the `externalIPs` deny and internal-LB policy in staging; confirm legitimate public services migrate to reviewed ingress or explicitly annotated LBs with source ranges.
- **Broad:** roll policies fleet-wide in `Audit`, fix violations, then `Enforce`; close NodePort ranges in node security groups.
- **Enforce:** block `externalIPs` and public LBs without source ranges by admission; periodic scan of node IPs for open NodePorts.
- **Compatibility risks:** forcing internal LBs breaks genuinely public endpoints — route those through ingress or an explicitly approved public LB. Closing NodePort ranges can break tools that relied on them. **Rollback:** keep prior policies in `Audit`; retain the previous security-group rules for a quick revert during cutover.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| `externalIPs` deny policy / admission plugin | Platform / security | S |
| Internal-LB and source-range policy | Platform / network | M |
| NodePort firewall restriction | Cloud / network team | M |
| RBAC tightening on Services | Platform / security | S |
| Detection and periodic scans | SOC / platform | S |

## 7. Verification and testing

- Authorized test: attempt to create a Service with `externalIPs` set and confirm it is rejected; attempt a `LoadBalancer` without source ranges and confirm policy denies it.
- From the internet (authorized), scan node IPs for the NodePort range and confirm it is unreachable; confirm cloud LBs created by policy are internal or source-range-limited.
- Confirm defaults: new app-team services are `ClusterIP`; public exposure goes through the reviewed ingress.
- Verify provider annotations produced internal LBs (check the LB has a private IP in the cloud console/CLI).
- Confirm RBAC: an app-team SA cannot create `NodePort`/`LoadBalancer` or set `externalIPs`.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit (`services` create/update), cloud LB provisioning/audit logs, VPC/security-group change logs, external port-scan/attack-surface monitoring.

**Key signals:** a new Service of type `NodePort` or `LoadBalancer`, especially public; any Service with `externalIPs` set; a `LoadBalancer` with empty `loadBalancerSourceRanges`; security-group changes opening the NodePort range to `0.0.0.0/0`.

```json
// Kubernetes audit policy snippet: capture Service writes
{
  "level": "RequestResponse",
  "verbs": ["create", "update", "patch"],
  "resources": [{"group": "", "resources": ["services"]}]
}
```

Alert: Service create/update where `spec.externalIPs` is non-empty, OR `spec.type == "LoadBalancer"` with empty `loadBalancerSourceRanges`, OR `spec.type == "NodePort"` outside an approved namespace.

**Expected false positives:** intentional public endpoints created through the approved path, platform-managed ingress LBs, and planned infra changes — baseline approved services and namespaces.

## 9. Incident response playbook

1. **Triage:** identify the exposed service, its type, backing pods, and reachable source ranges; determine what was reachable (app, DB, admin UI) and whether it required auth.
2. **Contain:** change the service to `ClusterIP` or add source ranges, close the node firewall port, and for `externalIPs` abuse, delete the offending field/Service.
3. **Eradicate:** remove the exposure path, rotate any credentials/data that were reachable, and check backing pods for compromise; apply default-deny NetworkPolicy.
4. **Recover:** re-expose legitimately via reviewed ingress/internal LB; validate the cloud LB is internal/source-ranged.
5. **Lessons learned:** enforce the `externalIPs` deny and internal-LB policies, restrict Service RBAC, and add the service-exposure detections.

## 10. Implementation checklist

- [ ] Services default to `ClusterIP`; external access via reviewed ingress/gateway
- [ ] `externalIPs` denied cluster-wide (`DenyServiceExternalIPs` or policy)
- [ ] `LoadBalancer` forced internal unless explicitly approved
- [ ] `loadBalancerSourceRanges` required; never `0.0.0.0/0`
- [ ] Node security groups block the NodePort range from the internet
- [ ] RBAC limits who can create NodePort/LoadBalancer or set `externalIPs`
- [ ] Default-deny NetworkPolicy contains any reached pod
- [ ] Alerts on new NodePort/public LB services and `externalIPs` use
- [ ] Periodic external scan of node IPs for open NodePorts
- [ ] IR playbook converts exposures to ClusterIP and rotates reachable secrets

## 11. References

- Kubernetes documentation — "Service" (types `ClusterIP`, `NodePort`, `LoadBalancer`), `externalIPs`, and `loadBalancerSourceRanges`
- Kubernetes documentation — admission controller "DenyServiceExternalIPs"
- AWS EKS, Azure AKS, Google GKE documentation — internal load balancer annotations
- NSA/CISA Kubernetes Hardening Guidance — network separation and service exposure
- CIS Kubernetes Benchmark — networking and service controls
- MITRE ATT&CK — T1190, T1046
