# Missing east-west segmentation in clusters and service meshes

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [VPC peering and private endpoint over-exposure](../14-cloud-container/37-vpc-peering-and-private-endpoint-over-exposure.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md)
> **Standards:** CWE-284 / CWE-923 / MITRE ATT&CK T1046 (Network Service Discovery), T1210 (Exploitation of Remote Services)

## 1. Summary
Kubernetes networking is flat by default: every pod can reach every other pod, every Service, node ports, the kubelet, cluster DNS and often the cloud metadata service, across all namespaces. Service meshes add mutual TLS but are frequently left in permissive mode or with no authorization policy, so they encrypt traffic without restricting who may call whom. A single compromised pod can therefore scan and attack internal admin endpoints, databases and other tenants' workloads. The control that matters most is default-deny traffic policy enforced in two layers, L3/L4 NetworkPolicy by a CNI that actually enforces it and L7 identity-based authorization in the mesh, with explicit allow rules for each required flow, including egress. Basic default-deny guidance is in [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md); this page covers designing, enforcing and verifying segmentation at scale.

## 2. How the attack works
East-west traffic is traffic between workloads inside the cluster or between clusters, as opposed to north-south traffic through ingress. Gaps arise because:

- **No policy means allow-all.** A pod not selected by any NetworkPolicy accepts all ingress and can send any egress. Many clusters apply policies to a few namespaces and leave the rest open, including monitoring, CI runners and system add-ons.
- **Policies that are not enforced.** NetworkPolicy objects are only honoured if the CNI implements them. Clusters created without a policy engine (for example EKS before enabling network policy in the VPC CNI, AKS created with `--network-policy none`, GKE without Dataplane V2 or the network policy add-on) accept the objects silently and enforce nothing.
- **Namespace is not a boundary.** Multi-tenant clusters often assume namespaces isolate teams; without cross-namespace deny rules, any tenant reaches any other.
- **Mesh in permissive mode.** Istio `PeerAuthentication` in `PERMISSIVE` mode accepts plaintext as well as mTLS, so workloads outside the mesh or without sidecars still connect. Linkerd's default inbound policy is `all-unauthenticated` unless changed.
- **mTLS without authorization.** mTLS proves workload identity but does not decide access. Without Istio `AuthorizationPolicy` or Linkerd `AuthorizationPolicy`/`Server` resources, every meshed workload can call every other one, including admin and debug ports.
- **Mesh bypass.** Traffic from pods without sidecars, pods using `hostNetwork`, traffic to ports excluded from interception, or a compromised pod with `NET_ADMIN` that alters iptables rules can skip mesh policy entirely; L3/L4 NetworkPolicy is the backstop.
- **Unrestricted egress.** Pods reaching the cloud metadata service, the kubelet (10250) on nodes, the API server, databases in peered VPCs, or the internet enable credential theft and exfiltration.
- **Exposed internal admin surfaces.** Metrics and debug endpoints (Spring Boot Actuator, pprof, admin consoles, unauthenticated Redis or Elasticsearch) assume network isolation that does not exist.

Attackers who land in a single pod, through an application bug or a malicious image, use this flatness to discover services, harvest credentials and reach high-value data stores. The impact is the difference between one compromised microservice and a compromised platform.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker compromises one pod"] --> A2["Discovers services across namespaces"]
    A2 --> A3["Connects to databases, admin ports, other tenants"]
    A2 --> A4["Reaches kubelet, API server or cloud metadata"]
    A3 --> A5["Data theft and lateral movement"]
    A4 --> A5
    C1["Default-deny NetworkPolicy ingress and egress in every namespace"] -.blocks.-> A2
    C2["CNI with enforced policy - Cilium, Calico, Azure NPM, Dataplane V2, VPC CNI"] -.blocks.-> A2
    C3["Mesh STRICT mTLS plus deny-by-default AuthorizationPolicy"] -.blocks.-> A3
    C4["Egress rules block metadata, node ports and internet"] -.blocks.-> A4
    C5["Cluster-wide baseline policy - AdminNetworkPolicy or GlobalNetworkPolicy"] -.blocks.-> A3
    D1["Flow logs - Hubble, Calico, Dataplane V2 policy logging"] -.detects.-> A2
    D2["Mesh access logs with RBAC denials"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** attacker code execution in any pod (application vulnerability, malicious dependency or image, compromised CI job running in-cluster); missing or unenforced NetworkPolicy; mesh in permissive mode or without authorization policies.
- **Assets at risk / impact:** internal databases and caches, admin and debug endpoints, other teams' or tenants' services, kubelet and API server, cloud metadata credentials, peered VPC resources.
- **Affected environments:** EKS (VPC CNI with network policy enabled, or Calico/Cilium), AKS (Azure Network Policy Manager, Calico, or Azure CNI powered by Cilium), GKE (Dataplane V2 or legacy Calico network policy), self-managed clusters, and meshes such as Istio (including managed Istio add-ons on AKS and Cloud Service Mesh on GKE), Linkerd and Cilium service mesh.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| CNI | Network policy enforcement enabled and verified on every cluster | Prevent | P1 |
| L3/L4 | Default-deny ingress and egress per namespace; explicit allow rules per flow | Prevent | P1 |
| Cluster baseline | Admin-owned cluster-wide policies (AdminNetworkPolicy, Calico GlobalNetworkPolicy, CiliumClusterwideNetworkPolicy) | Prevent | P2 |
| Egress | Block metadata `169.254.169.254`, node 10250, and internet except via egress gateway | Prevent | P1 |
| Mesh authn | Istio `PeerAuthentication` `STRICT`; Linkerd default inbound policy not `all-unauthenticated` | Prevent | P1 |
| Mesh authz | Deny-by-default authorization; allow by service identity, method and path | Prevent | P1 |
| Bypass prevention | No `hostNetwork` or `NET_ADMIN` for apps (Pod Security Admission); sidecar or ambient injection enforced | Prevent | P2 |
| Multi-tenancy | Separate clusters or node pools for different trust levels | Prevent | P2 |
| Visibility | Flow logs and mesh telemetry; policy verdict monitoring | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Confirm policy enforcement per cluster:
  - EKS: VPC CNI add-on configuration has `enableNetworkPolicy: "true"` (or Calico/Cilium installed).
  - AKS: `az aks show -g rg -n prod --query networkProfile.networkPolicy` is `azure`, `calico` or `cilium`, not `none`.
  - GKE: `gcloud container clusters describe prod --region europe-west1 --format='value(networkConfig.datapathProvider,networkPolicy.enabled)'` shows `ADVANCED_DATAPATH` or network policy enabled.
- List namespaces without any NetworkPolicy:
```bash
comm -23 <(kubectl get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort) \
         <(kubectl get networkpolicy -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u)
```
- Mesh: find `PeerAuthentication` resources in `PERMISSIVE` mode, namespaces without injection, and services without any `AuthorizationPolicy`; for Linkerd, check the `config.linkerd.io/default-inbound-policy` setting.
- Map actual flows with observability tools (Cilium Hubble, Calico flow logs, GKE Dataplane V2 observability, mesh telemetry) for one to two weeks to produce an allow-list baseline.

### Phase 2 — Implement
1. **Enable enforcement.** EKS: set the VPC CNI add-on configuration `{"enableNetworkPolicy": "true"}` (or deploy Calico/Cilium); AKS: create clusters with `--network-policy azure|calico|cilium` (Azure CNI powered by Cilium uses `--network-dataplane cilium`); GKE: create clusters with `--enable-dataplane-v2` (or `--enable-network-policy` on legacy clusters).
2. **Default deny plus DNS in every namespace,** generated by the namespace provisioning pipeline.
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-allow-dns, namespace: payments }
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
  egress:
  - to:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: kube-system }
      podSelector:
        matchLabels: { k8s-app: kube-dns }
    ports:
    - { protocol: UDP, port: 53 }
    - { protocol: TCP, port: 53 }
```
3. **Explicit allow rules per flow,** selecting by labels and namespace labels, not IP ranges.
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: allow-api-to-db, namespace: payments }
spec:
  podSelector: { matchLabels: { app: payments-db } }
  policyTypes: ["Ingress"]
  ingress:
  - from:
    - podSelector: { matchLabels: { app: payments-api } }
    ports: [ { protocol: TCP, port: 5432 } ]
```
4. **Cluster-wide guardrails owned by the platform team.** Use a cluster-scoped policy that namespace owners cannot override to deny egress to `169.254.169.254/32`, node CIDRs on 10250, and cross-tenant namespaces: AdminNetworkPolicy where the CNI supports it, otherwise Calico `GlobalNetworkPolicy` or `CiliumClusterwideNetworkPolicy`. Route internet egress through an egress gateway or NAT with an allow list.
5. **Mesh: strict mTLS mesh-wide.**
```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: { name: default, namespace: istio-system }
spec:
  mtls:
    mode: STRICT
```
6. **Mesh: deny by default, then allow by identity.** An `AuthorizationPolicy` with an empty spec in a namespace denies all requests; add ALLOW policies naming source service accounts, methods and paths.
```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: payments-db-api, namespace: payments }
spec:
  selector: { matchLabels: { app: payments-ledger } }
  action: ALLOW
  rules:
  - from:
    - source:
        principals: ["cluster.local/ns/payments/sa/payments-api"]
    to:
    - operation: { methods: ["POST"], paths: ["/v1/ledger/*"] }
```
   For Linkerd, set the default inbound policy to `deny` (or `cluster-authenticated` as an interim step) and define `Server` and `AuthorizationPolicy` resources with `MeshTLSAuthentication` per client identity.
7. **Prevent bypass.** Enforce Pod Security Admission `restricted` (no `hostNetwork`, no added `NET_ADMIN`/`NET_RAW`); require mesh injection labels on application namespaces via admission policy; keep L3/L4 NetworkPolicy even where the mesh enforces L7.
8. **Protect internal admin endpoints.** Bind metrics and debug endpoints to separate ports, allow only the monitoring namespace to reach them, and require authentication on admin consoles regardless of network position.
9. **Separate trust levels.** Run untrusted or multi-tenant workloads in separate clusters, or at minimum separate node pools with taints and cluster-wide deny policies between tenants.

### Phase 3 — Roll out
- **Pilot:** enable enforcement on a staging cluster; apply default-deny plus observed allow rules to one namespace; use Cilium/Calico audit or log actions, or Istio `AUDIT`/dry-run annotations, before denying.
- **Broad:** roll default-deny namespace by namespace using the flow baseline; move the mesh from `PERMISSIVE` to `STRICT` per namespace after confirming all clients are meshed.
- **Enforce:** namespace provisioning creates default-deny automatically; CI fails namespaces or Helm charts without NetworkPolicy; cluster-wide baseline policies applied to every cluster.
- **Compatibility risks:** DNS breakage, health checks from cloud load balancers and node-local agents, webhooks called by the API server (allow control-plane ranges to admission webhook pods), jobs needing internet egress, non-meshed clients broken by `STRICT`. **Rollback:** delete or relax the specific allow-list policy; revert one namespace's `PeerAuthentication` to `PERMISSIVE`; keep the cluster-wide metadata block in place.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| CNI enforcement enablement | Kubernetes platform team | S |
| Flow baselining and policy authoring | App teams with platform support | L |
| Cluster-wide baseline and egress controls | Platform security / network | M |
| Mesh STRICT mTLS and authorization policies | Platform team + app owners | L |
| Admission controls against bypass | Platform security | S |
| Flow-log monitoring and detections | Detection engineering | M |

## 7. Verification and testing
- Phase 1 checks show enforcement enabled on every cluster and no namespace without a NetworkPolicy.
- Connectivity test suite (for example a CI job running probe pods, or tools such as `netassert` or Cyclonus): denied flows fail and allowed flows succeed, including cross-namespace and metadata-address probes (authorized, in scope).
- From an unlabelled test pod, connections to `169.254.169.254`, node IPs on 10250 and another tenant's namespace time out.
- `istioctl x authz check <pod>` and mesh telemetry show STRICT mTLS and the expected ALLOW policies; a non-meshed client cannot reach a meshed service.
- Linkerd: `linkerd viz authz` (or equivalent) shows unauthorized requests rejected.
- Regression: policy tests run on every change to NetworkPolicy or mesh resources.

## 8. Detection and monitoring
- **Log sources:** CNI flow logs (Cilium Hubble, Calico flow logs, GKE Dataplane V2 network policy logging, Azure network observability), VPC/VNet flow logs, mesh access logs and authorization denials (Istio `rbac_access_denied` response flags, Linkerd authorization metrics), Kubernetes audit logs for NetworkPolicy and mesh-policy changes.
- **Key signals:** one pod contacting many distinct services or ports in a short window (internal scanning); denied flows from a workload that normally has none; new source-to-destination pairs into data stores; connections to metadata or kubelet ports; deletion or broadening of NetworkPolicy, `PeerAuthentication` or `AuthorizationPolicy` objects.

```spl
index=k8s_flows sourcetype=hubble:flow
| eval src=source.namespace."/".source.pod_name, dst=destination.namespace."/".destination.pod_name
| bin _time span=5m
| stats dc(dst) as distinct_dsts dc(l4.TCP.destination_port) as distinct_ports
        count(eval(verdict="DROPPED")) as drops by _time, src
| where distinct_dsts > 25 OR distinct_ports > 20 OR drops > 50
```
  The index, sourcetype and field names are placeholders for exported Hubble flow records; tune thresholds per environment.
- **Expected false positives:** service discovery and health-check components, Prometheus scrapes across namespaces, service-mesh control planes, and vulnerability scanners running authorized internal scans.

## 9. Incident response playbook
1. **Triage:** identify the source pod, its namespace, image and service account; list destinations it contacted from flow logs and mesh logs.
2. **Contain:** apply a deny-all ingress and egress NetworkPolicy selecting the pod's labels (quarantine label), or isolate the namespace; revoke its mesh identity by removing it from ALLOW policies; cordon the node if host compromise is suspected.
3. **Scope:** review accessed services for data reads and authentication attempts; check whether metadata, kubelet or API server were reached and pivot to [workload identity](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md) and secrets investigations if so.
4. **Eradicate:** remove the compromised workload and image; patch the entry vulnerability; rotate credentials of services the pod reached.
5. **Recover:** redeploy with default-deny and explicit allow rules for the affected namespaces; move the mesh to STRICT where it was permissive.
6. **Lessons learned:** add missing baseline policies and detections; extend the connectivity test suite with the abused path.

## 10. Implementation checklist
- [ ] Network policy enforcement enabled and verified on every EKS, AKS and GKE cluster
- [ ] Default-deny ingress and egress with DNS allow in every namespace
- [ ] Explicit label-based allow rules for each required flow
- [ ] Cluster-wide policy blocks metadata, node kubelet ports and cross-tenant traffic
- [ ] Internet egress via egress gateway or NAT with allow list
- [ ] Mesh mTLS `STRICT` mesh-wide; no `PERMISSIVE` exceptions without expiry
- [ ] Deny-by-default mesh authorization with identity-based ALLOW rules
- [ ] Pod Security Admission blocks `hostNetwork` and `NET_ADMIN` for apps
- [ ] Admin and metrics endpoints reachable only from monitoring namespaces
- [ ] Untrusted workloads in separate clusters or isolated node pools
- [ ] Connectivity tests run in CI on policy changes
- [ ] Flow logs and mesh denials monitored with scanning and policy-change alerts
- [ ] Quarantine NetworkPolicy and runbook ready

## 11. References
- Kubernetes documentation — Network Policies; Declare Network Policy
- Kubernetes SIG Network — AdminNetworkPolicy and BaselineAdminNetworkPolicy API
- Amazon EKS User Guide — Restrict pod network traffic with Kubernetes network policies (VPC CNI)
- Microsoft — AKS: secure traffic between pods using network policies; Azure CNI powered by Cilium
- Google Cloud — GKE Dataplane V2 and network policy logging; GKE network policy
- Istio documentation — Security: PeerAuthentication, Authorization Policy, security best practices
- Linkerd documentation — Authorization policy and default inbound policy
- NIST SP 800-204 series — Security strategies for microservices-based applications and service meshes
- NIST SP 800-207 — Zero Trust Architecture
- NSA/CISA Kubernetes Hardening Guide — network separation and hardening
