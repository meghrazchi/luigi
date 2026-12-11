# Kubernetes API server and kubelet exposure

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Container escape](../14-cloud-container/05-container-escape.md), [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md)
> **Standards:** CWE-306 / CWE-668 / MITRE ATT&CK T1190, T1609 (Container Administration Command), T1613 (Container and Resource Discovery)

## 1. Summary
The Kubernetes API server, the kubelet API on every node, and etcd are management planes: anyone who can reach them with a usable identity, or with anonymous access, can read cluster state and run commands in containers. Internet-facing API endpoints are routine on managed clusters (EKS, AKS and GKE all default to a public endpoint), and self-managed nodes often expose kubelet port 10250 or the legacy read-only port 10255 on the node network. The control that matters most is network reachability: private or IP-restricted control-plane endpoints, kubelet and etcd reachable only from the control plane, and anonymous access reduced to health endpoints. This page covers the exposure itself; general cluster hardening is in [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md).

## 2. How the attack works
A Kubernetes cluster has three network-facing management components:

- **kube-apiserver (TCP 443 or 6443).** All `kubectl`, controller and CI traffic goes here. Exposure is dangerous when it is reachable from the internet and something on top is weak: anonymous requests bound to more than discovery roles, a leaked kubeconfig or long-lived token, a static token file, or an unpatched API-server vulnerability. Even fully authenticated, a public endpoint turns every credential leak and every pre-auth bug into a remote cluster compromise. Historical examples include the API-server proxy upgrade flaw CVE-2018-1002105, which let authenticated users escalate through backend connections.
- **kubelet (TCP 10250, legacy read-only 10255).** Each node's kubelet exposes endpoints to list pods and to run `exec`, `attach`, `logs` and `portforward` against containers on that node. If kubelet anonymous authentication is enabled and authorization is `AlwaysAllow` (old defaults in some installers), anyone who can reach the node port can execute commands in any container on it, bypassing the API server's RBAC and audit log entirely. The read-only port leaks pod specs, environment variables and metadata. Pods with `hostNetwork` or a flat node network can reach every kubelet.
- **etcd (TCP 2379/2380).** etcd holds every object, including Secrets. On self-managed clusters, etcd without client certificate authentication exposed beyond the control plane hands over the whole cluster state.

Additional exposure points include the Kubernetes Dashboard or other admin UIs behind a public LoadBalancer, `kubectl proxy` left running on a jump host, NodePort services that publish admin tools, and the `nodes/proxy` subresource which routes API-server requests to kubelets (see [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md)).

Automated scanners continuously index exposed API servers and kubelets; unauthenticated kubelets and anonymous-admin API servers have been widely used for cryptomining deployment and credential harvesting.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Internet scan finds API server, kubelet or etcd port"] --> A2["Tries anonymous access or leaked credential"]
    A2 --> A3["API server path - lists resources, creates workloads"]
    A2 --> A4["Kubelet path - exec into containers, bypassing RBAC audit"]
    A2 --> A5["etcd path - reads all objects and Secrets"]
    A3 --> A6["Cluster takeover and cloud pivot"]
    A4 --> A6
    A5 --> A6
    C1["Private endpoint or authorized IP ranges"] -.blocks.-> A1
    C2["Firewall - kubelet and etcd reachable only from control plane"] -.blocks.-> A1
    C3["anonymous-auth false, Webhook authz, read-only port 0"] -.blocks.-> A4
    C4["Anonymous limited to health endpoints, short-lived OIDC creds"] -.blocks.-> A2
    C5["etcd mTLS client certificates"] -.blocks.-> A5
    D1["GuardDuty, Defender, SCC anonymous-access findings"] -.detects.-> A2
    D2["Audit log - system:anonymous and unknown source IPs"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** network path from the attacker to the API server, a kubelet or etcd; plus anonymous access with useful permissions, a stolen credential, or an unpatched control-plane or kubelet vulnerability.
- **Assets at risk / impact:** full cluster control, every Secret, workloads and data on every node, node cloud credentials, compute for cryptomining; kubelet abuse may leave no API-server audit trail.
- **Affected environments:** EKS (public endpoint by default), AKS (public API server by default), GKE (public control-plane endpoint unless private or DNS-based access configured), kubeadm, k3s, RKE and other self-managed clusters where kubelet and etcd configuration is the operator's responsibility.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Control-plane network | Private endpoint, or authorized/allow-listed CIDRs only | Prevent | P1 |
| Kubelet | `authentication.anonymous.enabled: false`, Webhook authn/authz, `readOnlyPort: 0` | Prevent | P1 |
| Node network | Security groups / NSGs / firewall rules: 10250 only from control plane; 10255 closed | Prevent | P1 |
| etcd | Client cert auth, peer TLS, listen only on control-plane interfaces | Prevent | P1 |
| Authentication | Cloud IAM / OIDC short-lived credentials; no static token files or shared kubeconfigs | Prevent | P1 |
| Anonymous access | Restrict anonymous to `/healthz`, `/livez`, `/readyz` or disable | Prevent | P2 |
| Admin UIs | No public Dashboard, NodePort or LoadBalancer for admin tools | Prevent | P1 |
| Patching | Control plane and kubelet versions within supported window | Prevent | P1 |
| Detection | Managed threat detection and audit-log alerts for anonymous and external access | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Record endpoint mode per cluster:
  - EKS: `aws eks describe-cluster --name prod --query 'cluster.resourcesVpcConfig.[endpointPublicAccess,endpointPrivateAccess,publicAccessCidrs]'`.
  - AKS: `az aks show -g rg -n prod --query '{private:apiServerAccessProfile.enablePrivateCluster, ranges:apiServerAccessProfile.authorizedIpRanges}'`.
  - GKE: `gcloud container clusters describe prod --region europe-west1 --format='yaml(privateClusterConfig,masterAuthorizedNetworksConfig,controlPlaneEndpointsConfig)'`.
- Check what anonymous users may do: `kubectl auth can-i --list --as=system:anonymous` and review bindings that include `system:unauthenticated` or `system:anonymous`.
- On self-managed nodes, read the kubelet config file (commonly `/var/lib/kubelet/config.yaml`) for `authentication.anonymous.enabled`, `authorization.mode` and `readOnlyPort`; on GKE check node-pool `insecureKubeletReadonlyPortEnabled`.
- Review security groups, NSGs and VPC firewall rules for 10250, 10255, 2379, 2380, 6443 open to `0.0.0.0/0` or broad ranges; list Services of type LoadBalancer or NodePort that expose dashboards or admin tools.
- Run kube-bench (CIS sections for API server, etcd and worker node) on self-managed clusters.

### Phase 2 — Implement
1. **Make managed API endpoints private or allow-listed.**
```bash
# EKS: private-only endpoint (or keep public with tight publicAccessCidrs)
aws eks update-cluster-config --name prod \
  --resources-vpc-config endpointPrivateAccess=true,endpointPublicAccess=false
# AKS: authorized IP ranges on an existing cluster (private cluster is set at creation)
az aks update -g rg -n prod --api-server-authorized-ip-ranges 198.51.100.0/24
# GKE: authorized networks and private endpoint
gcloud container clusters update prod --region europe-west1 \
  --enable-master-authorized-networks --master-authorized-networks 198.51.100.0/24
```
   For new AKS clusters use `--enable-private-cluster` or API Server VNet Integration; for GKE, private clusters with `--enable-private-endpoint` or the DNS-based control-plane endpoint protected by IAM and VPC Service Controls.
2. **Harden the kubelet** (self-managed and custom node images; managed node images ship hardened defaults that should be verified, not assumed).
```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
readOnlyPort: 0
protectKernelDefaults: true
rotateCertificates: true
serverTLSBootstrap: true
```
   On GKE, disable the read-only port on clusters and node pools with `--no-enable-insecure-kubelet-readonly-port`.
3. **Restrict node ports at the network layer.** Allow TCP 10250 to nodes only from the control-plane security group or CIDR; block 10255 entirely; keep etcd 2379/2380 limited to control-plane members. Add a pod egress NetworkPolicy so ordinary pods cannot reach node IPs on 10250 (see [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)).
4. **Secure etcd** (self-managed): `--client-cert-auth=true`, `--peer-client-cert-auth=true`, TLS cert and key flags set, `--listen-client-urls` bound to control-plane addresses only, and the API server connecting with its own client certificate.
5. **Limit anonymous access.** Keep `--anonymous-auth=false` where health probes do not need it; on versions that support the structured `AuthenticationConfiguration` anonymous section, allow anonymous only for health paths.
```yaml
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
  conditions:
    - path: /livez
    - path: /readyz
    - path: /healthz
```
   Remove any binding granting roles to `system:anonymous` or `system:unauthenticated` beyond the default `system:public-info-viewer`.
6. **Remove static credentials.** Use EKS access entries with IAM, AKS with Entra ID and `--disable-local-accounts`, GKE with IAM and Google Groups for RBAC; delete static token files and basic-auth configs; rotate any kubeconfig embedding a long-lived token.
7. **Remove admin UIs from the edge.** No public Kubernetes Dashboard; reach internal tools through authenticated proxies or `kubectl port-forward` over private access.
8. **Patch.** Enable managed control-plane and node auto-upgrade channels (AKS auto-upgrade channel, GKE release channels, EKS managed node group updates) and track Kubernetes security announcements.

### Phase 3 — Roll out
- **Pilot:** restrict one non-production cluster to private or allow-listed access; validate CI/CD runners, GitOps controllers and on-call access through VPN, bastion or private runners.
- **Broad:** apply authorized ranges to all clusters, then migrate to private endpoints; roll kubelet config changes through node pool replacement.
- **Enforce:** IaC policy (Checkov, OPA) fails clusters with public unrestricted endpoints or kubelet anonymous auth; cloud policy (Azure Policy for authorized IP ranges, GCP org policy and CSPM checks) flags drift.
- **Compatibility risks:** SaaS CI runners and monitoring vendors that call the API from public IPs; metrics agents scraping the read-only port (switch to 10250 with Webhook auth). **Rollback:** temporarily add a specific CIDR to authorized ranges; re-enable the public endpoint with a narrow allow list rather than open access.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Endpoint exposure inventory | Cloud security | S |
| Private / allow-listed endpoints and runner connectivity | Platform + network | M |
| Kubelet and etcd hardening | Kubernetes platform team | M |
| Firewall rules for node and etcd ports | Network / cloud engineering | S |
| Static credential removal and SSO | IAM / platform | M |
| Detection and IaC guardrails | Detection engineering / DevOps | S |

## 7. Verification and testing
- From an external, authorized test host, the API endpoint is unreachable (private) or returns connection refused outside allowed CIDRs; ports 10250, 10255, 2379 on nodes are filtered (authorized, in-scope scan).
- `kubectl auth can-i --list --as=system:anonymous` returns only non-resource health and version URLs.
- On a node: an unauthenticated HTTPS request to the kubelet on 10250 returns 401, and nothing listens on 10255 (`ss -ltnp`).
- kube-bench passes CIS checks for kubelet anonymous auth, authorization mode, read-only port and etcd client cert auth.
- EKS/AKS/GKE describe commands from Phase 1 run in a scheduled compliance job and fail on public unrestricted endpoints.

## 8. Detection and monitoring
- **Log sources:** API server audit logs (EKS control plane logging `audit`, AKS `kube-audit` diagnostic category, GKE Cloud Audit Logs), VPC/NSG flow logs for node ports, GuardDuty EKS Protection (finding types such as `Discovery:Kubernetes/SuccessfulAnonymousAccess`, `Policy:Kubernetes/AnonymousAccessGranted`, `Policy:Kubernetes/ExposedDashboard`), Microsoft Defender for Containers, Security Command Center, Falco on nodes.
- **Key signals:** requests by `system:anonymous` to anything other than health endpoints; successful requests from source IPs outside known ranges; inbound flows to 10250/10255/2379 from non-control-plane sources; `pods/exec` creation spikes; endpoint configuration changes (`UpdateClusterConfig`, AKS `managedClusters/write`, GKE `UpdateCluster`).

```spl
index=k8s_audit sourcetype=kube:apiserver:audit
| where 'user.username'="system:anonymous" OR NOT cidrmatch("10.0.0.0/8", mvindex('sourceIPs{}',0))
| where NOT match('requestURI', "^/(healthz|livez|readyz|version)")
| stats count values(verb) as verbs values(requestURI) as uris by user.username, sourceIPs{}
```
  The index, sourcetype and internal CIDR are placeholders; adjust field names to your audit-log shipper.
- **Expected false positives:** health checks from cloud load balancers, SaaS CI or monitoring with known public egress IPs (allow-list them explicitly), engineers on VPN egress ranges not yet in the allow list.

## 9. Incident response playbook
1. **Triage:** confirm which component was exposed (API server, kubelet, etcd, dashboard), from when, and whether access succeeded; for kubelet exposure, note that audit logs may be missing and use node, runtime and flow logs.
2. **Contain:** remove public access (authorized ranges, private endpoint, firewall rules); disable kubelet anonymous auth and close 10255; revoke credentials seen in the logs.
3. **Scope:** list pods, DaemonSets, CronJobs, webhooks and RBAC objects created during the window; check node processes for miners or implants; determine whether Secrets or etcd contents were read.
4. **Eradicate:** delete attacker workloads and objects; replace affected nodes from clean images; rotate all Secrets, service account signing keys (if etcd or cluster-admin was reached) and node cloud credentials.
5. **Recover:** rebuild from GitOps or IaC with hardened endpoint and kubelet settings; for etcd exposure on self-managed clusters, consider a full cluster rebuild.
6. **Lessons learned:** add IaC and CSPM rules for the exposure path; add flow-log alerting for node management ports.

## 10. Implementation checklist
- [ ] Every cluster's endpoint mode and allowed CIDRs recorded
- [ ] API endpoints private or restricted to authorized ranges
- [ ] CI/CD, GitOps and on-call access work over private paths
- [ ] Kubelet anonymous auth disabled, Webhook authn/authz, read-only port 0
- [ ] GKE insecure kubelet read-only port disabled on all node pools
- [ ] Node 10250 reachable only from control plane; 10255 closed
- [ ] etcd client and peer certificate auth; not reachable off control plane
- [ ] Anonymous access limited to health endpoints
- [ ] No static token files, basic auth or local admin kubeconfigs in use
- [ ] No publicly exposed Dashboard or admin NodePort/LoadBalancer
- [ ] Control plane and nodes on supported, auto-upgraded versions
- [ ] Alerts for anonymous access, external source IPs and endpoint changes

## 11. References
- Kubernetes documentation — Controlling Access to the Kubernetes API; Kubelet authentication/authorization; Authenticating (anonymous requests); Operating etcd clusters for Kubernetes
- CIS Kubernetes Benchmark — control plane, etcd and worker node sections; CIS Amazon EKS, AKS and GKE Benchmarks
- NSA/CISA Kubernetes Hardening Guide
- Amazon EKS Best Practices Guide — Security: cluster endpoint access control
- Microsoft — AKS: secure access to the API server using authorized IP ranges; create a private AKS cluster
- Google Cloud — GKE: private clusters, authorized networks, control-plane endpoints; GKE hardening guide
- Amazon GuardDuty — Kubernetes protection finding types
- MITRE ATT&CK Containers matrix — T1609, T1613
