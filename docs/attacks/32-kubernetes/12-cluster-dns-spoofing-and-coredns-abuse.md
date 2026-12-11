# Cluster DNS spoofing and CoreDNS abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Missing east-west segmentation in clusters and service meshes](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Service account token abuse and automounting](03-service-account-token-abuse-and-automounting.md), [DNS cache poisoning / spoofing](../06-protocol-link-layer/06-dns-cache-poisoning-spoofing.md), [ARP spoofing / poisoning](../06-protocol-link-layer/01-arp-spoofing-poisoning.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md)
> **Standards:** CWE-290 Authentication Bypass by Spoofing / CWE-350 Reliance on Reverse DNS Resolution / CWE-918 SSRF / MITRE ATT&CK T1557 (Adversary-in-the-Middle), T1565.002 (Transmitted Data Manipulation), T1071.004 (DNS)

## 1. Summary

CoreDNS is the cluster's DNS service: every pod resolves Service names and external hostnames through it, so whoever can influence those answers can redirect traffic anywhere. Abuse comes in three shapes. An attacker who controls CoreDNS config (its ConfigMap) can rewrite or forward any domain to a malicious endpoint. An attacker on the pod network can spoof DNS responses or poison on-path traffic (classic LAN attacks inside the flat cluster network). And tenants can abuse CoreDNS features — zone transfers, `rewrite`, overly broad `forward`, or the autopath/wildcard behaviours — to exfiltrate data or capture other workloads' lookups. The controls that matter most are locking down the CoreDNS ConfigMap via RBAC, enforcing DNS traffic through CoreDNS only (default-deny egress for port 53), and hardening the Corefile (no open zone transfer, scoped forwarders, DNSSEC/validation upstream where applicable).

## 2. How the attack works

Pods are configured (via the kubelet) to send DNS to the cluster DNS Service IP, which fronts CoreDNS pods. CoreDNS answers in-cluster names (`<svc>.<ns>.svc.cluster.local`) from the Kubernetes API and forwards everything else to upstream resolvers per its Corefile.

- **CoreDNS config tampering.** The Corefile lives in a ConfigMap (`coredns` in `kube-system`). A principal with write access can add a `rewrite` rule, point a zone's `forward` at an attacker server, or inject a `template`/`hosts` entry so a Service or external name resolves to an attacker IP. All pods then connect to the attacker for that name (adversary-in-the-middle). This is a powerful escalation if RBAC on `kube-system` ConfigMaps is loose (see [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md)).
- **On-path DNS spoofing.** In a flat cluster network, a compromised pod can race or spoof DNS responses, or poison the path with ARP tricks on the node, so victims accept forged answers before CoreDNS replies (see [DNS cache poisoning / spoofing](../06-protocol-link-layer/06-dns-cache-poisoning-spoofing.md) and [ARP spoofing](../06-protocol-link-layer/01-arp-spoofing-poisoning.md)). The lack of [east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md) makes this reachable.
- **Rogue DNS egress.** If pods can send DNS to arbitrary resolvers (no egress policy on port 53), a compromised workload bypasses CoreDNS entirely, using attacker-controlled DNS for resolution and for C2/exfiltration over DNS (see [DNS tunneling](../10-network/04-dns-tunneling.md)).
- **Zone transfer and info leak.** A CoreDNS zone that permits AXFR, or verbose/wildcard responses, lets a tenant enumerate all Services and pod records across namespaces, aiding recon and cross-tenant discovery.
- **Resolver features and NXDOMAIN tricks.** Misused `rewrite`, `autopath`, and broad search-domain handling can send a pod's lookups to unintended zones; a malicious entry can capture a short name that a victim app expects to resolve internally.

Why it matters: DNS is a trust anchor every workload relies on but rarely authenticates. Controlling cluster DNS turns name resolution into a universal redirect, enabling credential capture, data interception, and exfiltration across the whole cluster from a single config change or on-path position.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker gains write to CoreDNS ConfigMap"] --> B["Add rewrite or forward to attacker IP"]
    C["Compromised pod on flat network"] --> D["Spoof DNS responses or send to rogue resolver"]
    B --> E["Pods resolve names to attacker endpoint"]
    D --> E
    E --> F["Adversary-in-the-middle, credential capture, exfiltration"]
    M["RBAC: lock kube-system ConfigMap writes"] -.blocks.-> B
    N["Default-deny egress; force DNS via CoreDNS only"] -.blocks.-> D
    O["NetworkPolicy allow 53 only to kube-dns"] -.blocks.-> D
    P["Harden Corefile: no AXFR, scoped forward"] -.blocks.-> B
    Q["Mesh mTLS and app-layer auth"] -.blocks.-> F
    B --> R["Alert on CoreDNS ConfigMap changes"]
    D --> S["Detect DNS to non-CoreDNS resolvers"]
```

## 4. Threat model

- **Preconditions:** write access to the CoreDNS ConfigMap (loose `kube-system` RBAC), OR a compromised pod on a flat network able to spoof/poison or send DNS to arbitrary resolvers, OR a Corefile that permits zone transfer / broad forwarding.
- **Assets at risk / impact:** interception and redirection of any in-cluster or external connection (databases, APIs, auth endpoints), credential and token capture, data exfiltration over DNS, and service enumeration. Loss of integrity and confidentiality of nearly all cluster traffic.
- **Affected environments:** all clusters use CoreDNS (or node-local DNS cache). On EKS, AKS and GKE, CoreDNS/kube-dns runs as an add-on, often with managed but editable ConfigMaps; GKE and EKS also offer NodeLocal DNSCache. Managed add-ons may reconcile the ConfigMap, which both limits tampering persistence and can mask an attacker's change being reverted.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | Restrict write to `kube-system` ConfigMaps (CoreDNS) to platform admins | Prevent | P1 |
| Network | Default-deny egress; allow UDP/TCP 53 only to the cluster DNS Service | Prevent | P1 |
| Network | Block pod egress to external resolvers (no rogue DNS) | Prevent | P1 |
| Corefile | Disable zone transfer (AXFR); scope `forward`; minimal `rewrite` | Prevent | P2 |
| Mesh/App | mTLS and app-layer authentication so DNS redirect alone fails | Prevent | P2 |
| Isolation | Segmentation so a pod cannot reach others' traffic to spoof | Prevent | P2 |
| Monitoring | Alert on CoreDNS ConfigMap changes and non-CoreDNS DNS egress | Detect | P2 |
| Response | Revert Corefile, rotate exposed creds, restart CoreDNS | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Review who can write the CoreDNS ConfigMap: `kubectl auth can-i update configmaps -n kube-system --as=<subject>` and audit `kube-system` RBAC for broad ConfigMap write.
- Read the current Corefile: `kubectl get configmap coredns -n kube-system -o yaml` and check for risky plugins (`transfer`/AXFR enabled, broad `forward . <ip>`, custom `rewrite`, `hosts`, `template`).
- Determine DNS egress controls: do NetworkPolicies restrict port 53 to the DNS Service, or can pods query any resolver?
- Check for NodeLocal DNSCache and how it is configured.
- Confirm whether apps authenticate their peers (mTLS/TLS with hostname validation) so a DNS redirect alone cannot silently intercept.

### Phase 2 — Implement

1. **Lock down CoreDNS config RBAC.** Ensure only platform admins can write ConfigMaps in `kube-system`; remove any app-team or broad bindings that grant it. Treat the CoreDNS ConfigMap as a control-plane asset.

2. **Force DNS through CoreDNS with egress policy.** Apply a default-deny egress NetworkPolicy and allow port 53 only to the kube-dns Service, blocking rogue resolvers and DNS-based exfiltration.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-only-to-coredns
  namespace: app
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector:
            matchLabels: {k8s-app: kube-dns}
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
    # add explicit allow rules for required external egress here
```

3. **Harden the Corefile.** Do not enable the `transfer` plugin (no AXFR) for internal zones, scope `forward` to known upstream resolvers only, and avoid broad `rewrite`/`template` rules. Keep the Kubernetes plugin's `pods` option conservative.

```text
# Corefile (excerpt) — scoped, no open zone transfer
.:53 {
    errors
    health
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
        fallthrough in-addr.arpa ip6.arpa
    }
    forward . 10.0.0.2 10.0.0.3    # only approved upstreams
    cache 30
    loop
    reload
}
```

4. **Enforce app-layer authentication.** Require TLS with hostname/SAN validation (and mesh mTLS where available) so that even a successful DNS redirect lands on a server the client will reject. See [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md) and [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md).

5. **Segment the network** so a compromised pod cannot sit on-path for others' DNS/traffic or spoof responses to them (default-deny ingress/egress, mesh authorization policies).

6. **Protect the ConfigMap from drift** with GitOps/admission so changes are reviewed and reverted if tampered; on managed clusters, understand the add-on's reconcile behaviour.

### Phase 3 — Roll out

- **Pilot:** apply DNS egress policy and the hardened Corefile in a staging namespace; confirm name resolution and required external egress still work.
- **Broad:** roll default-deny egress with DNS allow to all app namespaces; tighten `kube-system` RBAC fleet-wide.
- **Enforce:** admission/GitOps protects the CoreDNS ConfigMap; policy requires DNS egress rules; monitor for non-CoreDNS DNS.
- **Compatibility risks:** default-deny egress breaks apps that need external resolvers or non-standard DNS — add explicit allows after inventorying egress. Corefile changes can disrupt resolution if forwarders are wrong — validate in staging. **Rollback:** keep the prior Corefile and NetworkPolicies; `reload` lets CoreDNS pick up a reverted Corefile quickly.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| `kube-system` ConfigMap RBAC lockdown | Platform / security | S |
| DNS egress NetworkPolicy rollout | Platform / network | M |
| Corefile hardening | Platform operators | S |
| App-layer auth / mesh mTLS | App teams / platform | L |
| Detection for ConfigMap and DNS anomalies | SOC / platform | S |

## 7. Verification and testing

- Confirm RBAC: `kubectl auth can-i update configmaps -n kube-system --as=<app-sa>` returns `no`.
- Authorized test: from an app pod, query an external resolver directly (e.g. `dig @8.8.8.8 example.com`) and confirm the egress policy blocks it; confirm normal resolution via CoreDNS works.
- Attempt a zone transfer against CoreDNS from a pod and confirm it is refused.
- Verify the live Corefile matches the reviewed version (`kubectl get configmap coredns -n kube-system -o yaml`).
- Confirm clients reject a redirected endpoint: point a test name at a wrong IP in staging and verify TLS/mTLS validation fails the connection.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit for ConfigMap writes in `kube-system`, CoreDNS query/error logs, DNS/flow logs (which resolvers pods contact), NetworkPolicy drop logs where available.

**Key signals:** any write to the `coredns` ConfigMap; new `rewrite`/`forward`/`hosts` entries; pods sending DNS to resolvers other than the cluster DNS Service; AXFR attempts; sudden spikes of NXDOMAIN or high-entropy subdomain queries (DNS tunneling).

```json
// Kubernetes audit policy snippet: capture CoreDNS ConfigMap edits
{
  "level": "RequestResponse",
  "verbs": ["update", "patch", "create", "delete"],
  "namespaces": ["kube-system"],
  "resources": [{"group": "", "resources": ["configmaps"]}]
}
```

Alert (SIEM pseudo-query): DNS flows where destination is not the kube-dns Service IP, or CoreDNS ConfigMap `update` by a principal outside the platform-admin allowlist, or query volume with abnormal subdomain entropy per source pod.

**Expected false positives:** legitimate Corefile changes during upgrades, apps intentionally using external resolvers (allowlist them), and monitoring tools querying DNS — baseline the approved resolvers and admin principals.

## 9. Incident response playbook

1. **Triage:** check for unauthorized CoreDNS ConfigMap changes and anomalous DNS egress; identify which names were redirected and which workloads were affected.
2. **Contain:** revert the Corefile to the known-good version, restart CoreDNS pods, and apply/verify DNS egress policy to stop rogue resolvers; isolate any spoofing pod.
3. **Eradicate:** remove malicious rewrite/forward entries, patch the RBAC gap that allowed the change, and rotate any credentials or tokens that could have been captured via redirected TLS/plaintext connections.
4. **Recover:** confirm resolution is correct cluster-wide, re-establish mTLS/TLS validation, and verify no persistence (webhooks, bindings) was added.
5. **Lessons learned:** lock `kube-system` ConfigMap RBAC, enforce DNS egress policy, add ConfigMap-change and DNS-anomaly alerts, and push app-layer authentication.

## 10. Implementation checklist

- [ ] Write access to `kube-system` ConfigMaps (CoreDNS) limited to platform admins
- [ ] Default-deny egress; port 53 allowed only to the cluster DNS Service
- [ ] Pod egress to external/rogue resolvers blocked
- [ ] Corefile has no open zone transfer and scoped `forward` upstreams
- [ ] Minimal/reviewed `rewrite`/`hosts`/`template` rules
- [ ] Apps use TLS/mTLS with hostname validation so DNS redirect alone fails
- [ ] Network segmentation limits on-path spoofing between pods
- [ ] CoreDNS ConfigMap protected by GitOps/admission against drift
- [ ] Alerts on CoreDNS ConfigMap changes and non-CoreDNS DNS egress
- [ ] IR playbook reverts Corefile and rotates exposed credentials

## 11. References

- CoreDNS documentation — plugins `kubernetes`, `forward`, `rewrite`, `transfer`, `hosts`, `template`, and the Corefile reference
- Kubernetes documentation — "DNS for Services and Pods" and "Customizing DNS Service"
- Kubernetes documentation — "NodeLocal DNSCache"
- NSA/CISA Kubernetes Hardening Guidance — network separation and DNS
- OWASP — DNS security and SSRF prevention guidance
- MITRE ATT&CK — T1557 (Adversary-in-the-Middle), T1071.004 (DNS), T1565.002
