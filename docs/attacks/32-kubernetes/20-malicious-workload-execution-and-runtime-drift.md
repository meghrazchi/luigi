# Malicious workload execution and runtime drift

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Container escape](../14-cloud-container/05-container-escape.md), [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md), [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md), [Cryptojacking](../11-malware-endpoint/11-cryptojacking.md), [Fileless malware](../11-malware-endpoint/08-fileless-malware.md)
> **Standards:** MITRE ATT&CK T1610 (Deploy Container) / T1204.003 (User Execution: Malicious Image) / T1496 (Resource Hijacking) / T1105 (Ingress Tool Transfer) / OWASP Kubernetes Top 10 K01 Insecure Workload Configurations, K02 Supply Chain Vulnerabilities

## 1. Summary

Attackers who can schedule pods, or who land code execution inside an existing container, run their own payloads in the cluster: miners, proxies, scanners, credential stealers and C2 agents. Two patterns dominate: deploying a new malicious workload from an untrusted image, and "runtime drift", where a legitimate container starts executing binaries or scripts that were never part of its image. Containers are meant to be immutable, so any new executable at runtime is a high-signal anomaly that is cheap to prevent. The control that matters most is a pair: admission that admits only signed images from approved registries, plus immutable containers (read-only root filesystem, minimal images) watched by a runtime sensor that detects or blocks drift.

## 2. How the attack works

Kubernetes runs whatever an authorized caller asks it to, from whatever registry the image reference points to. Once a payload is running it inherits the pod's network access, service-account token and node resources.

In depth:
- **Malicious workload deployment.** An attacker with pod-create rights (stolen kubeconfig, over-privileged SA token, exposed API or kubelet, compromised CI deploy credential) creates a Deployment, Job or DaemonSet from a public or attacker-controlled image, often named to blend in. Cost and resource abuse is covered in [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md); here the focus is what lets the workload start and run.
- **Malicious or trojaned images.** A typosquatted public image, a poisoned base image, or a tag overwritten in the internal registry brings the payload in through normal deployment (see [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md)). Mutable tags such as `latest` make the swap invisible.
- **Runtime drift inside legitimate containers.** After exploiting an application bug (RCE, SSRF chain, deserialization), the attacker downloads a tool into a writable path such as `/tmp`, makes it executable and runs it; installs packages with the image's package manager; or runs code entirely in memory (memfd-backed execution, interpreter one-liners). Writable root filesystems, shells, `curl`/`wget` and package managers in production images make this trivial.
- **Living off the image.** Even without new binaries, interpreters (Python, Node, shells) already in the image can run attacker scripts; this is why minimal or distroless images matter.
- **Outbound reach.** Most payloads need egress to download tools, reach mining pools or talk to C2; clusters without egress policy allow all of it.

Container cryptomining campaigns against exposed Docker and Kubernetes APIs have been widely reported for years, and managed runtime detection products now ship "new binary executed" style findings precisely because drift is such a reliable indicator.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains pod-create rights or app RCE"] --> B["Deploys workload from untrusted image"]
    A --> C["Drops new binary or script in running container"]
    B --> D["Payload runs with pod identity and node resources"]
    C --> D
    D --> E["Egress to C2, pool or tool download"]
    E --> F["Mining, lateral movement, data theft"]
    S["Signed images from approved registries only"] -.blocks.-> B
    R["RBAC least privilege on pod create"] -.blocks.-> A
    I["Read-only rootfs, distroless, non-root"] -.blocks.-> C
    K["Runtime drift prevention"] -.blocks.-> C
    N["Default-deny egress NetworkPolicy"] -.blocks.-> E
    C --> D1["Runtime alert: new executable in container"]
    B --> D2["Admission deny or audit: unsigned image"]
    E --> D3["DNS or flow alert: mining pool or rare domain"]
```

## 4. Threat model

- **Preconditions:** a path to schedule pods or execute inside one; admission does not restrict image source or signature; containers have writable root filesystems and tooling; no runtime sensor; unrestricted egress.
- **Assets at risk / impact:** compute cost and node capacity; Secrets and cloud credentials available to the pod (SA token, workload identity, node metadata); data the application can reach; foothold for escape and lateral movement (see [Container escape](../14-cloud-container/05-container-escape.md)).
- **Affected environments:** all Kubernetes distributions and container runtimes (containerd, CRI-O). Native image signature enforcement differs: GKE Binary Authorization; AKS Image Integrity (Ratify-based, check current availability) or Azure Policy; EKS has no built-in signature admission, so Kyverno, Sigstore policy-controller or Ratify with Gatekeeper are used.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Allow images only from approved registries, by digest, with valid signatures | Prevent | P1 |
| Admission | Enforce PSA `restricted` plus `readOnlyRootFilesystem: true` policy | Prevent | P1 |
| Image | Minimal or distroless images without shells, package managers or downloaders | Prevent | P2 |
| Identity | Pod create rights limited to pipelines; no app SA can create workloads | Prevent | P1 |
| Network | Default-deny egress; allowlisted destinations or egress gateway | Prevent | P1 |
| Runtime | Drift detection and blocking (Falco, Tetragon, Defender for Containers, GuardDuty Runtime Monitoring, GKE Container Threat Detection) | Detect/Prevent | P1 |
| Resources | Requests/limits and namespace quotas to cap abuse | Prevent | P2 |
| Response | Pod isolation, forensic capture and node replacement runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory running images and their registries: `kubectl get pods -A -o jsonpath='{range .items[*]}{.spec.containers[*].image}{"\n"}{end}' | sort | uniq -c`. Flag public registries, mutable tags and images without digests.
- Measure how many containers set `readOnlyRootFilesystem: true` and run as non-root; list images containing shells and package managers (image scanners such as Trivy or Grype report OS packages).
- Check whether a runtime sensor is deployed on every node pool, including Windows and GPU pools, and whether managed runtime monitoring is on (GuardDuty EKS Runtime Monitoring, Defender for Containers sensor, GKE Container Threat Detection).
- Review egress: namespaces without any NetworkPolicy of `policyTypes: [Egress]`.
- Identify every identity that can create pods or pod controllers.

### Phase 2 — Implement

1. **Signed images from approved registries.** On EKS or any cluster, use Kyverno `verifyImages` (or Sigstore policy-controller). Start in `Audit`.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-signed-images
spec:
  validationFailureAction: Audit   # move to Enforce after pilot
  webhookTimeoutSeconds: 15
  rules:
  - name: require-cosign-signature
    match:
      any:
      - resources:
          kinds: [Pod]
    verifyImages:
    - imageReferences: ["registry.example.com/*"]
      mutateDigest: true
      attestors:
      - entries:
        - keys:
            publicKeys: "-----BEGIN PUBLIC KEY-----\n...placeholder...\n-----END PUBLIC KEY-----"
```

Pair it with a validation rule that rejects any image outside `registry.example.com/` (placeholder). Newer Kyverno releases replace `validationFailureAction` with a per-rule `failureAction`; follow the version you run.

2. **GKE Binary Authorization.** Enable enforcement and require attestations from the build pipeline.

```bash
gcloud container clusters update prod --location=us-central1 \
  --binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE
gcloud container binauthz policy export > policy.yaml  # set requireAttestationsBy
```

3. **AKS.** Assign the built-in Azure Policy definitions for allowed container registries and immutable/read-only containers to the cluster scope, and evaluate AKS Image Integrity for signature checks.
4. **Immutable containers.** Default every workload to this securityContext; give writable `emptyDir` mounts only for paths the app needs.

```yaml
securityContext:
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities: { drop: ["ALL"] }
  seccompProfile: { type: RuntimeDefault }
```

5. **Minimal images.** Build on distroless or scratch bases; remove shells, package managers, `curl` and `wget` from production stages using multi-stage builds.
6. **Default-deny egress** per namespace, then allow DNS and named destinations.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny-egress, namespace: app }
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
  - to:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: kube-system }
    ports: [{ protocol: UDP, port: 53 }, { protocol: TCP, port: 53 }]
```

7. **Runtime drift detection and blocking.** Deploy a runtime sensor on all nodes. Enable GuardDuty EKS Runtime Monitoring (findings such as `Execution:Runtime/NewBinaryExecuted`), Defender for Containers binary drift detection and, after tuning, drift blocking, or GKE Container Threat Detection ("Added Binary Executed", "Added Library Loaded", "Reverse Shell"). For self-managed sensors, Falco's built-in "Drop and execute new binary in container" rule covers the core case; Tetragon can enforce by killing the process.
8. **Cap blast radius.** Require CPU and memory limits via LimitRange and ResourceQuota (see [Resource exhaustion and missing quotas](../32-kubernetes/14-resource-exhaustion-and-missing-quotas.md)).

### Phase 3 — Roll out

- **Pilot:** image verification and read-only rootfs in `Audit` for one team; runtime sensor in detect-only mode on one node pool to build an allowlist of legitimate runtime executables (init scripts, JIT, plugin loaders).
- **Broad:** sign all images in CI, roll out egress policies namespace by namespace, enable managed runtime monitoring on every cluster.
- **Enforce:** switch admission to `Enforce` and enable drift blocking for namespaces with clean history. Risks: third-party Helm charts with unsigned images, apps that write to their root filesystem, admission webhook latency or outage. Mitigations: mirror and sign third-party images, add `emptyDir` mounts, set webhook `failurePolicy` deliberately and keep a documented break-glass exemption. Rollback: set policies back to `Audit` and drift to alert-only.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Image inventory and registry consolidation | Platform team | M |
| CI signing and admission verification | DevSecOps | M |
| Read-only rootfs and minimal images | Application teams | L |
| Egress NetworkPolicies | App teams with platform support | L |
| Runtime sensor and managed detection | Security operations | M |
| Drift blocking tuning | Detection engineering | M |

## 7. Verification and testing

- **Admission:** a server-side dry run of a pod using an unsigned image, or an image from a public registry, is denied (or produces a policy report entry while in `Audit`); `kubectl get policyreport -A` shows no unexpected passes.
- **Binary Authorization:** `gcloud container clusters describe prod --format="value(binaryAuthorization.evaluationMode)"` returns the enforce mode; a deploy of an unattested test image fails.
- **Immutability:** in a test pod, an attempt by the app user to write to `/usr/local/bin` fails with a read-only filesystem error.
- **Egress:** from a test pod, connections to an arbitrary internet host time out while DNS and allowlisted services work.
- **Drift detection:** in a dedicated test namespace, copy a harmless system binary (for example `/bin/true`) to a writable `emptyDir` and execute it; the runtime sensor must raise a drift finding within its SLA. Run this as an authorized, scheduled control test.
- **CI:** policy tests (`kyverno test` or `gator verify`) run on every policy change.

## 8. Detection and monitoring

- **Log sources:** runtime sensor events (Falco, Tetragon), GuardDuty Runtime Monitoring and EKS audit findings, Defender for Containers alerts, GKE Container Threat Detection in Security Command Center, Kubernetes audit logs (pod creation), DNS and VPC/NSG flow logs.
- **Signals:** executable not present in the image layers; process launched from `/tmp`, `/dev/shm` or `emptyDir`; memfd execution; package manager runs in production; outbound connections to mining pools or newly registered domains; pods created from images outside approved registries; sudden CPU saturation of a namespace.

```yaml
- list: allowed_drift_namespaces
  items: []
- rule: Executable Launched From Writable Path In Container
  desc: Detect drift - a process started from a path that should never hold binaries
  condition: >
    spawned_process and container
    and (proc.exepath startswith "/tmp/" or proc.exepath startswith "/dev/shm/"
         or proc.exepath startswith "/var/tmp/" or proc.is_exe_upper_layer = true)
    and not k8s.ns.name in (allowed_drift_namespaces)
  output: >
    Drift: new executable in container (exe=%proc.exepath cmd=%proc.cmdline
    pod=%k8s.pod.name ns=%k8s.ns.name image=%container.image.repository)
  priority: CRITICAL
  tags: [container, drift, mitre_execution]
```

- **Expected false positives:** JIT runtimes and plugin systems that write executables at startup, CI runner pods, debugging sessions; scope exceptions by image and namespace, never globally.

## 9. Incident response playbook

1. **Triage:** identify the pod, image digest, node and process tree from the runtime alert; determine whether the payload came from a new workload (check audit logs for the creator identity) or from drift in an existing one (check application logs for the exploit).
2. **Contain:** apply a deny-all NetworkPolicy to the pod's labels, scale the controller to zero or label-isolate the pod; capture memory and filesystem first if the sensor supports it; cordon the node.
3. **Eradicate:** revoke the identity that created the workload; patch the exploited application; purge the malicious image and any overwritten tags from the registry; replace the node if the pod was privileged or escape is suspected.
4. **Recover:** redeploy from signed images by digest; rotate SA tokens, Secrets and workload-identity credentials the pod could access; confirm admission and drift controls are enforcing.
5. **Lessons learned:** close the image or path gap that allowed execution; add the observed indicators to detections; review cost impact with FinOps.

## 10. Implementation checklist

- [ ] Image inventory complete; public registries and mutable tags eliminated from production
- [ ] All production images signed in CI; admission verifies signatures and registry
- [ ] GKE Binary Authorization, AKS policy or Kyverno/policy-controller enforcing per platform
- [ ] `readOnlyRootFilesystem: true` and non-root enforced by policy
- [ ] Production images minimal or distroless; no package managers or downloaders
- [ ] Only pipelines can create pods and pod controllers in production
- [ ] Default-deny egress with explicit allowlists in every application namespace
- [ ] Runtime sensor or managed runtime monitoring on every node pool
- [ ] Drift detection alerting; drift blocking enabled where tuned
- [ ] LimitRange and ResourceQuota in every namespace
- [ ] Containment and forensic capture runbook tested

## 11. References

- Kubernetes documentation — "Pod Security Standards", "Network Policies", "Configure a Security Context for a Pod or Container", "Images"
- Sigstore documentation (cosign, policy-controller); Kyverno documentation — "Verify Images Rules"
- Google Cloud documentation — "Binary Authorization overview", "Container Threat Detection overview"
- Amazon GuardDuty User Guide — "Runtime Monitoring" and runtime finding types
- Microsoft Learn — "Binary drift detection" (Defender for Containers), "Azure Policy built-in definitions for AKS"
- Falco documentation — default rules; Cilium Tetragon documentation
- MITRE ATT&CK Containers matrix (T1610, T1204.003, T1496); OWASP Kubernetes Top 10; NSA/CISA Kubernetes Hardening Guide
