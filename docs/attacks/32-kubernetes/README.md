# Kubernetes & container orchestration

[← All categories](../README.md) · Part III — Specialized domains · 27 attacks

Kubernetes concentrates an organization's workloads, secrets and deployment automation behind one API, so a single weak link becomes a path to the whole cluster. A foothold can be an exposed endpoint, an over-privileged pod, a leaked token, a compromised controller or a poisoned chart. Nodes, the control plane and in-cluster automation all hold powerful credentials, and many dangerous capabilities are a single manifest field away. The common root cause is that defaults favour convenience over isolation. Security therefore depends on admission policy, least-privilege identities, segmentation, audit logging and timely upgrades applied together.

This category covers attacks specific to Kubernetes. Seven foundational Kubernetes plans live in [Cloud & container](../14-cloud-container/README.md) and are not repeated here:
- [Container escape](../14-cloud-container/05-container-escape.md)
- [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)
- [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md)
- [API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md)
- [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md)
- [Workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md)
- [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)

```mermaid
flowchart LR
    R["Kubernetes attacks"]
    R --> W["Workload to node escalation"]
    R --> C["Control plane and identity"]
    R --> N["Network exposure"]
    R --> T["Tenancy and availability"]
    R --> S["Automation and supply chain"]
    R --> O["Runtime, detection and operations"]
    W --> W1["01 Privileged and hostPath pods"]
    W --> W2["02 Container runtime socket exposure"]
    W --> W3["04 Node compromise and kubelet credentials"]
    W --> W4["26 Volume subPath and symlink escapes"]
    C --> C1["03 Service account token abuse"]
    C --> C2["05 Admission controller bypass"]
    C --> C3["06 Malicious admission webhooks"]
    C --> C4["07 etcd compromise and backups"]
    C --> C5["08 Certificate and CSR API abuse"]
    C --> C6["24 Kubeconfig and credential sprawl"]
    C --> C7["25 Impersonation and proxy header abuse"]
    C --> C8["27 API aggregation and extension API servers"]
    N --> N1["09 Dashboard and UI exposure"]
    N --> N2["10 Ingress controller flaws"]
    N --> N3["11 NodePort, LoadBalancer, externalIPs"]
    N --> N4["12 Cluster DNS and CoreDNS abuse"]
    T --> T1["13 Weak namespace multi-tenancy"]
    T --> T2["14 Resource exhaustion and quotas"]
    S --> S1["15 Operator over-privilege"]
    S --> S2["16 GitOps controller compromise"]
    S --> S3["17 Helm chart supply chain"]
    S --> S4["18 Image pull secret exposure"]
    O --> O1["19 Persistence mechanisms"]
    O --> O2["20 Malicious workloads and runtime drift"]
    O --> O3["21 Ephemeral container and exec abuse"]
    O --> O4["22 Audit logging gaps"]
    O --> O5["23 Outdated clusters and components"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Privileged and hostPath pod abuse](01-privileged-and-hostpath-pod-abuse.md) | Critical | A Kubernetes pod that is allowed `privileged: true`, host namespaces, or a `hostPath` volume mounting a sensitive host directory has, in practice, root on its node. |
| [Container runtime socket exposure](02-container-runtime-socket-exposure.md) | Critical | The container runtime's control socket — `/var/run/docker.sock`, containerd's `/run/containerd/containerd.sock`, or CRI-O's `/var/run/crio/crio.sock` — is an unauthenticated root API for the node. |
| [Service account token abuse and automounting](03-service-account-token-abuse-and-automounting.md) | High | Every pod, by default, gets a Kubernetes service-account (SA) token mounted at a well-known path inside the container. |
| [Node compromise and kubelet credential abuse](04-node-compromise-and-kubelet-credential-abuse.md) | Critical | Once an attacker has root on a worker node — via a privileged pod, a mounted runtime socket, a kernel escape, or SSH — the node's own credentials become the prize. |
| [Admission controller bypass and policy gaps](05-admission-controller-bypass-and-policy-gaps.md) | High | Admission control is the enforcement point where Kubernetes approves, mutates or rejects a resource before it is persisted. |
| [Malicious or compromised admission webhooks](06-malicious-or-compromised-admission-webhooks.md) | Critical | A dynamic admission webhook sits in the path of every matching API write and can see and rewrite the object. |
| [etcd compromise and backup exposure](07-etcd-compromise-and-backup-exposure.md) | Critical | etcd is the single source of truth for a Kubernetes cluster: it holds every object, including Secrets, ServiceAccount tokens, and ConfigMaps. |
| [Kubernetes certificate and CSR API abuse](08-kubernetes-certificate-and-csr-api-abuse.md) | High | Kubernetes authenticates clients by client certificate as well as by token, and the built-in `CertificateSigningRequest` (CSR) API lets principals request certificates that the cluster CA signs. |
| [Kubernetes dashboard and management UI exposure](09-kubernetes-dashboard-and-management-ui-exposure.md) | High | The Kubernetes Dashboard and other cluster management UIs (Argo CD, Rancher, Lens, Kubeapps, Weave GitOps, Portainer, the Kubernetes API's own aggregated UIs) are powerful front-ends: whoever can use them can usually read Secrets, exec into pods, and create workloads. |
| [Ingress controller vulnerabilities and annotation injection](10-ingress-controller-vulnerabilities-and-annotation-injection.md) | Critical | An ingress controller terminates external traffic and turns `Ingress` objects into proxy configuration, so it runs with high privilege: it reads TLS Secrets, often cluster-wide, and holds a network position in front of every exposed service. |
| [Service exposure via NodePort, LoadBalancer and externalIPs](11-service-exposure-via-nodeport-loadbalancer-and-externalips.md) | High | Kubernetes `Service` types decide how a workload is reachable from outside the pod network, and each has an exposure footgun. |
| [Cluster DNS spoofing and CoreDNS abuse](12-cluster-dns-spoofing-and-coredns-abuse.md) | High | CoreDNS is the cluster's DNS service: every pod resolves Service names and external hostnames through it, so whoever can influence those answers can redirect traffic anywhere. |
| [Weak namespace multi-tenancy isolation](13-weak-namespace-multi-tenancy-isolation.md) | High | A Kubernetes namespace is a naming and policy scope, not a security boundary. |
| [Resource exhaustion and missing quotas](14-resource-exhaustion-and-missing-quotas.md) | Medium | Kubernetes applies no resource limits by default. |
| [Operator and controller over-privilege](15-operator-and-controller-over-privilege.md) | High | Operators and controllers are long-running pods that call the Kubernetes API, and often cloud APIs, on behalf of everyone else. |
| [GitOps controller compromise (Argo CD, Flux)](16-gitops-controller-compromise-argo-cd-flux.md) | Critical | GitOps controllers such as Argo CD and Flux continuously apply whatever their Git, Helm or OCI sources say. |
| [Helm chart and manifest supply chain risks](17-helm-chart-and-manifest-supply-chain-risks.md) | High | A Helm chart, Kustomize base or raw YAML URL is code that runs with the installer's privileges. |
| [Image pull secret and registry credential exposure](18-image-pull-secret-and-registry-credential-exposure.md) | High | Clusters need credentials to pull private images. |
| [Kubernetes persistence mechanisms](19-kubernetes-persistence-mechanisms.md) | High | Once an attacker has cluster-admin-like access, even briefly, they can plant footholds inside the cluster itself: hidden DaemonSets and CronJobs, static pods on nodes, extra service accounts and tokens, client certificates issued through the CSR API, mutating webhooks, and cloud-side access mappings such as the EKS `aws-auth` ConfigMap. |
| [Malicious workload execution and runtime drift](20-malicious-workload-execution-and-runtime-drift.md) | High | Attackers who can schedule pods, or who land code execution inside an existing container, run their own payloads in the cluster: miners, proxies, scanners, credential stealers and C2 agents. |
| [Ephemeral container, exec and debug abuse](21-ephemeral-container-exec-and-debug-abuse.md) | High | Kubernetes ships first-class remote-access features: `kubectl exec`, `attach`, `port-forward`, `cp`, ephemeral debug containers (`kubectl debug`) and node debugging (`kubectl debug node/...`). |
| [Kubernetes audit logging gaps](22-kubernetes-audit-logging-gaps.md) | High | The Kubernetes API server audit log is the only authoritative record of who read Secrets, created workloads, changed RBAC or opened exec sessions, yet it is off by default on self-managed clusters and on EKS, often reduced to "admin-only" categories on AKS to save cost, and missing reads on GKE unless Data Access logging is enabled. |
| [Outdated clusters and unpatched Kubernetes components](23-outdated-clusters-and-unpatched-kubernetes-components.md) | High | A Kubernetes cluster is a stack of separately versioned components: control plane, kubelet, node OS and kernel, container runtime (containerd, runc, CRI-O), CNI and CSI plugins, CoreDNS, kube-proxy, ingress controllers, and operators installed by Helm. |
| [Kubeconfig and cluster credential sprawl](24-kubeconfig-and-cluster-credential-sprawl.md) | High | A kubeconfig file holds everything needed to reach a cluster's API server: the endpoint, the CA, and a credential such as a client certificate, a bearer token or an exec plugin. |
| [Impersonation and authenticating proxy header abuse](25-impersonation-and-authenticating-proxy-header-abuse.md) | High | Kubernetes lets an authenticated client act as another user or group through impersonation headers, and lets a trusted front proxy assert the identity of a user through request headers. |
| [Volume subPath and symlink escapes to the node](26-volume-subpath-and-symlink-escapes-to-the-node.md) | High | Pods mount volumes, and the kubelet resolves paths inside those volumes on the node before handing them to the container runtime. |
| [API aggregation and extension API server abuse](27-api-aggregation-and-extension-api-server-abuse.md) | Medium | The Kubernetes aggregation layer lets an `APIService` object route a whole API group, such as `metrics.k8s.io`, to an extension API server running as a pod. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
