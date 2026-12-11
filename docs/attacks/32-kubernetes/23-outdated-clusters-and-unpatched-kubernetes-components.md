# Outdated clusters and unpatched Kubernetes components

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Container escape](../14-cloud-container/05-container-escape.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Ingress controller vulnerabilities and annotation injection](../32-kubernetes/10-ingress-controller-vulnerabilities-and-annotation-injection.md), [Helm chart and manifest supply chain risks](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md), [Unsafe software update and patching gaps](../17-other/10-unsafe-software-update-and-patching-gaps.md)
> **Standards:** CWE-1104 (Use of Unmaintained Third Party Components) / MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1068 (Exploitation for Privilege Escalation), T1611 (Escape to Host) / OWASP Kubernetes Top 10 K10 Outdated and Vulnerable Kubernetes Components

## 1. Summary

A Kubernetes cluster is a stack of separately versioned components: control plane, kubelet, node OS and kernel, container runtime (containerd, runc, CRI-O), CNI and CSI plugins, CoreDNS, kube-proxy, ingress controllers, and operators installed by Helm. Upstream supports only the three most recent minor releases (roughly 14 months each), and every layer has had serious CVEs, from API server privilege escalation to runtime escapes and ingress controller remote code execution. Clusters fall behind because upgrades are disruptive, deprecated APIs block them, and add-ons are forgotten. The control that matters most is a funded, automated upgrade cadence: managed release channels or auto-upgrade for control plane and nodes, plus an inventory of every add-on version tracked against advisories, with deprecated-API checks wired into CI so upgrades are never blocked.

## 2. How the attack works

Attackers do not need to find new bugs in Kubernetes; they rely on clusters that never received fixes for published ones.

In depth:
- **Control-plane bugs.** Historic examples include CVE-2018-1002105 (API server request-upgrade handling that let authenticated users escalate to cluster-admin-level access on backends) and a series of issues in admission, aggregation and proxy handling. Managed services patch the control plane for supported versions, but only within the provider's support window.
- **Node and kubelet bugs.** Volume subPath and symlink issues (for example CVE-2021-25741) and Windows-node command injection issues (for example CVE-2023-3676 and CVE-2023-5528) let users with pod-create rights reach the host.
- **Container runtime bugs.** runc CVE-2019-5736 and CVE-2024-21626 ("Leaky Vessels") allowed container escape from a crafted image or workload; these are fixed only by updating node images. See [Container escape](../14-cloud-container/05-container-escape.md).
- **Kernel bugs.** Containers share the node kernel, so local privilege escalation CVEs in the node OS become cluster escapes unless nodes are rebuilt or patched.
- **Add-on and ingress bugs.** Ingress controllers, CNI plugins, CSI drivers, service meshes, dashboards and operators are internet-facing or highly privileged and ship their own CVEs; the ingress-nginx vulnerabilities disclosed in 2025 are a prominent example (see [Ingress controller vulnerabilities and annotation injection](../32-kubernetes/10-ingress-controller-vulnerabilities-and-annotation-injection.md)).
- **End-of-life drift.** Upstream releases receive patches for about 14 months. EKS offers 14 months of standard support followed by 12 months of paid extended support; AKS supports the latest GA minor versions with an N-2 policy and offers Long Term Support on the Premium tier; GKE offers Rapid, Regular, Stable and Extended release channels and auto-upgrades clusters that reach end of support. After those windows, fixes stop or upgrades are forced at inconvenient times.
- **Why clusters lag.** Removed APIs (for example the PodSecurityPolicy removal in 1.25) break manifests and charts; skew rules require stepping one minor version at a time; stateful workloads lack disruption budgets; add-ons pinned in Helm values are never revisited.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Public CVE in Kubernetes, runtime, kernel or add-on"] --> B["Attacker scans for vulnerable versions"]
    B --> C["Cluster still runs affected component"]
    C --> D["Exploit: escalation, escape or RCE"]
    D --> E["Cluster or node compromise"]
    R["Release channel or auto-upgrade"] -.blocks.-> C
    N["Node image auto-upgrade and replacement"] -.blocks.-> C
    I["Add-on inventory tracked against advisories"] -.blocks.-> C
    K["Deprecated API checks in CI"] -.blocks.-> C
    H["Hardening limits exploit preconditions"] -.blocks.-> D
    C --> D1["Alert: version past support or behind patch SLA"]
    D --> D2["Runtime and audit detections"]
```

## 4. Threat model

- **Preconditions:** a component version affected by a public vulnerability; an exploit precondition the attacker can satisfy (network reach to an ingress, pod-create rights, a malicious image pulled); no compensating mitigation.
- **Assets at risk / impact:** full cluster compromise through control-plane or kubelet bugs; host escape through runtime or kernel bugs; internet-facing RCE through ingress and add-ons; forced, unplanned upgrades when versions hit end of support; compliance findings.
- **Affected environments:** self-managed clusters carry the full patch burden. EKS: customer upgrades the control plane version, managed node groups, Fargate and add-ons (VPC CNI, CoreDNS, kube-proxy, EBS CSI); upgrade policy `STANDARD` or `EXTENDED` controls behavior at end of standard support. AKS: cluster auto-upgrade channels (`none`, `patch`, `stable`, `rapid`, `node-image`) and node OS upgrade channels (`None`, `Unmanaged`, `SecurityPatch`, `NodeImage`) with planned maintenance windows. GKE: release channels, node auto-upgrade, maintenance windows and exclusions; control-plane upgrades are automatic.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Lifecycle | Every cluster on a supported minor version with a defined upgrade cadence | Prevent | P1 |
| Managed | GKE release channel; AKS auto-upgrade and node OS `NodeImage` or `SecurityPatch`; EKS managed node groups and add-on updates on schedule | Prevent | P1 |
| Nodes | Node images rebuilt or auto-upgraded within patch SLA; nodes replaced, not patched in place | Prevent | P1 |
| Add-ons | Inventory and update policy for CNI, CSI, CoreDNS, ingress, mesh, operators and Helm releases | Prevent | P1 |
| CI | Deprecated and removed API detection on manifests and charts | Prevent | P2 |
| Vulnerability mgmt | Track Kubernetes, runtime and add-on advisories; patch SLAs by severity | Detect | P1 |
| Hardening | Pod Security, RBAC and network controls that remove exploit preconditions | Prevent | P2 |
| Response | Emergency patch and mitigation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a version inventory per cluster: control-plane version, kubelet versions per node pool, node OS image, kernel, containerd/runc versions, and every add-on and Helm release.

```bash
kubectl version -o json | jq -r .serverVersion.gitVersion
kubectl get nodes -o custom-columns=NAME:.metadata.name,\
KUBELET:.status.nodeInfo.kubeletVersion,OS:.status.nodeInfo.osImage,\
KERNEL:.status.nodeInfo.kernelVersion,RUNTIME:.status.nodeInfo.containerRuntimeVersion
helm list -A -o json | jq -r '.[] | [.namespace,.name,.chart,.app_version] | @tsv'
kubectl get pods -A -o jsonpath='{range .items[*]}{.spec.containers[*].image}{"\n"}{end}' \
  | grep -Ei 'coredns|kube-proxy|cni|csi|ingress|istio|cilium' | sort -u
```

- Managed views: `aws eks describe-cluster` and `aws eks list-insights --cluster-name <c>` (upgrade insights including deprecated API usage); `az aks get-upgrades` and the AKS deprecated API usage view; `gcloud container clusters describe` (release channel, versions) and GKE deprecation insights.
- Map each version to its end-of-support date and to open CVEs; record which clusters are in EKS extended support or past AKS/GKE support.
- Scan manifests and charts for deprecated APIs with tools such as `pluto` or `kubent`.

### Phase 2 — Implement

1. **Define the policy.** Production clusters stay within N-1 of the newest version supported by the provider, never in unplanned extended support; critical node and runtime CVEs patched within 7 days, high within 30 (adjust to your standard).
2. **GKE: enroll in a release channel** with maintenance windows and exclusions for change freezes.

```bash
gcloud container clusters update prod --location=us-central1 \
  --release-channel=regular
gcloud container clusters update prod --location=us-central1 \
  --maintenance-window-start=2026-01-03T02:00:00Z \
  --maintenance-window-end=2026-01-03T06:00:00Z \
  --maintenance-window-recurrence="FREQ=WEEKLY;BYDAY=SA"
```

3. **AKS: set auto-upgrade and node OS channels** plus planned maintenance.

```bash
az aks update -g rg-prod -n aks-prod --auto-upgrade-channel patch
az aks update -g rg-prod -n aks-prod --node-os-upgrade-channel NodeImage
az aks maintenanceconfiguration add -g rg-prod --cluster-name aks-prod \
  --name aksManagedNodeOSUpgradeSchedule --schedule-type Weekly \
  --day-of-week Saturday --interval-weeks 1 --start-time 02:00 --duration 4
```

4. **EKS: automate the upgrade path.** Keep the cluster version in IaC; upgrade the control plane one minor version at a time after checking upgrade insights, then managed node groups (`aws eks update-nodegroup-version`) to the latest EKS-optimized AMI or Bottlerocket, then managed add-ons (`aws eks update-addon`). Set the cluster `upgradePolicy` to `STANDARD` if you want forced upgrades instead of paid extended support, and alert well before standard support ends. Karpenter users should enable drift so nodes roll to new AMIs automatically.
5. **Nodes are cattle.** Rebuild node images on a schedule (weekly or on CVE), roll with PodDisruptionBudgets and surge settings; avoid in-place package updates on nodes.
6. **Add-on lifecycle.** Prefer provider-managed add-ons where available; for Helm-installed components, track versions with Renovate or Dependabot on chart versions and image digests, and subscribe owners to each project's security advisories (Kubernetes security announcements list, ingress-nginx, Cilium, Istio and similar).
7. **Deprecated API gate in CI** so upgrades are never blocked by manifests.

```yaml
# GitHub Actions step - fail if manifests use APIs removed in the target version
- name: Check for removed Kubernetes APIs
  run: |
    pluto detect-files -d ./deploy --target-versions k8s=v1.33.0 \
      -o wide --ignore-deprecations
    pluto detect-helm --target-versions k8s=v1.33.0 -o wide
```

8. **Reduce exploitability while patching.** Pod Security `restricted`, no pod-create for untrusted identities, runtime detection and network policy blunt most node and runtime CVEs during the patch window (see [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md)).

### Phase 3 — Roll out

- **Pilot:** put development clusters on a faster channel (GKE Rapid or Regular, AKS `rapid` or `patch`) so issues surface before production; run a full minor upgrade rehearsal including add-ons.
- **Broad:** move production to Regular/Stable or `patch`/`stable` with maintenance windows; publish the upgrade calendar to application teams; require PodDisruptionBudgets.
- **Enforce:** block new clusters on unsupported versions through IaC policy; report clusters breaching the patch SLA to owners and leadership. Risks: workload disruption during node rotation, incompatible add-ons, removed APIs in third-party charts. Mitigations: surge upgrades, blue-green node pools, pre-upgrade insight checks. Rollback: control-plane minor upgrades cannot be rolled back on managed services, so rehearse in staging and keep blue-green node pools for node-level rollback.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Version and add-on inventory | Kubernetes platform team | S |
| Upgrade policy and patch SLAs | Platform lead with security | S |
| Release channels, auto-upgrade, maintenance windows | Platform team | S |
| EKS upgrade automation and node AMI rotation | SRE | M |
| Add-on dependency tracking | Platform team | M |
| Deprecated API CI gate | DevOps / application teams | S |
| PodDisruptionBudgets and upgrade readiness | Application teams | M |

## 7. Verification and testing

- **Version compliance:** a scheduled job compares each cluster's `serverVersion` and kubelet versions with the provider's supported list and fails if any are out of support or beyond the agreed lag; the kubelet must also be within the supported skew of the API server (up to three minor versions older since Kubernetes 1.28).
- **Channel settings:** `gcloud container clusters describe prod --format="value(releaseChannel.channel)"`, `az aks show --query autoUpgradeProfile`, and `aws eks describe-cluster --query cluster.upgradePolicy` match the policy.
- **Node freshness:** no node older than the rotation interval (`kubectl get nodes` creation timestamps) and every node runs the current approved image.
- **Runtime patch level:** containerd and runc versions reported in node info are at or above the fixed versions for tracked CVEs.
- **CI gate:** a test branch that introduces a removed API version fails the pipeline.
- **Authorized scanning:** in-scope vulnerability scans (for example kube-bench for configuration and an image or cluster scanner for component CVEs) show no critical findings past SLA.

## 8. Detection and monitoring

- **Log sources:** API server metrics, cloud provider notifications (EKS cluster insights, AKS upgrade and retirement notices in Azure Advisor or Service Health, GKE upgrade and end-of-support notifications via Pub/Sub), vulnerability scanner findings, Kubernetes security announcement feeds.
- **Signals:** cluster within 60 days of end of standard support; cluster entered EKS extended support; nodes or add-ons behind the approved version; new critical CVE matching an inventoried component; exploitation indicators from runtime and audit detections (see [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md)).

```yaml
# Prometheus alerting rule - API server minor version below the approved floor
groups:
- name: k8s-version-hygiene
  rules:
  - alert: KubernetesVersionBelowFloor
    expr: |
      count by (git_version) (
        kubernetes_build_info{job="apiserver", minor!~"(3[3-9]|[4-9][0-9]).*"}
      ) > 0
    for: 1h
    labels: { severity: warning }
    annotations:
      summary: "API server runs {{ $labels.git_version }}, below the approved floor"
```

Adjust the `minor` regular expression to your floor (here 1.33); the trailing `.*` tolerates the `+` suffix some providers add to the minor label. Add a cluster label through relabeling if one Prometheus scrapes several clusters. Managed control planes may not expose this metric to your Prometheus, in which case run the same comparison from the provider's describe API.

- **Expected false positives:** sandbox clusters with a documented exception; brief alerts during in-progress upgrades; providers that report version strings with suffixes.

## 9. Incident response playbook

1. **Triage:** when a critical CVE is announced, identify affected clusters from the inventory, the exploit preconditions, and whether any exposure exists (internet-facing ingress, untrusted pod creators, Windows nodes).
2. **Contain:** apply interim mitigations from the advisory (disable the vulnerable feature or admission path, restrict network access to the component, tighten Pod Security), and look for exploitation in audit and runtime logs.
3. **Eradicate:** upgrade the affected component (control-plane patch, node image rotation, add-on update) starting with exposed clusters; if exploitation is suspected, follow the cluster compromise runbook and replace nodes.
4. **Recover:** validate workloads after upgrade; confirm versions in inventory; remove interim mitigations that hurt availability only after the fix is verified.
5. **Lessons learned:** measure time-to-patch against SLA, fix whatever slowed the upgrade (removed APIs, missing PDBs, pinned charts), and adjust the cadence.

## 10. Implementation checklist

- [ ] Inventory of control plane, kubelet, node OS, kernel, runtime and add-on versions for every cluster
- [ ] Upgrade policy with version lag limit and CVE patch SLAs approved
- [ ] GKE clusters enrolled in a release channel with maintenance windows
- [ ] AKS auto-upgrade and node OS upgrade channels set with planned maintenance
- [ ] EKS control plane, node groups and add-ons upgraded on a schedule; upgrade policy chosen deliberately
- [ ] Node images rotated on a fixed interval and on critical CVEs
- [ ] Helm releases and add-on images tracked by an automated dependency tool
- [ ] Deprecated API check runs in CI for manifests and charts
- [ ] Version-compliance job and end-of-support alerts in place
- [ ] Owners subscribed to Kubernetes and add-on security advisories
- [ ] Emergency patch runbook rehearsed

## 11. References

- Kubernetes documentation — "Version Skew Policy", "Releases", "Deprecated API Migration Guide", "Upgrading kubeadm clusters"; Kubernetes Security Response Committee announcements
- Amazon EKS User Guide — "Understand the Kubernetes version lifecycle on EKS", "Update existing cluster to new Kubernetes version", "Cluster insights"; Amazon EKS Best Practices Guide — Cluster Upgrades
- Microsoft Learn — "Supported Kubernetes versions in AKS", "Automatically upgrade an AKS cluster", "Auto-upgrade node OS images", "Planned maintenance"
- Google Cloud documentation — "About release channels", "GKE versioning and support", "Maintenance windows and exclusions"
- NIST SP 800-40 Rev. 4 (Guide to Enterprise Patch Management Planning); NIST SP 800-190
- OWASP Kubernetes Top 10 (K10); CIS Kubernetes Benchmark; NSA/CISA Kubernetes Hardening Guide
