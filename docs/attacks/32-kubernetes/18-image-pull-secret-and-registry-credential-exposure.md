# Image pull secret and registry credential exposure

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md), [Weak namespace multi-tenancy isolation](../32-kubernetes/13-weak-namespace-multi-tenancy-isolation.md)
> **Standards:** CWE-522 / CWE-798 / MITRE ATT&CK T1552.007 (Unsecured Credentials: Container API), T1552.001 (Credentials In Files), T1525 (Implant Internal Image)

## 1. Summary

Clusters need credentials to pull private images. These live as `kubernetes.io/dockerconfigjson` Secrets referenced in `imagePullSecrets`, as node-level registry rights, or as credential files on nodes and CI runners. They are often long-lived, shared across every namespace and cluster, and have more rights than needed, sometimes push or admin. Anyone who can read one, by reading Secrets, mounting it into a pod, taking over a node or finding it in Git or CI logs, can download every private image and the secrets baked into them. With push rights, they can also replace images that the whole fleet runs. What matters most is to remove static registry secrets in favour of identity-based, short-lived, read-only pulls (kubelet credential providers and node or workload identity), and to scope any remaining credential to specific repositories.

## 2. How the attack works

Kubernetes passes registry credentials to the container runtime in three ways. These are `imagePullSecrets` on the pod or its service account, a kubelet credential provider plugin that fetches short-lived tokens with the node's cloud identity, or a static docker config file on the node. Each way has its own exposure pattern.

In depth:
- **Readable pull secrets.** A `dockerconfigjson` Secret is base64-encoded JSON that holds the registry hostname and a username and password or token. Any identity with `get` or `list` on Secrets in that namespace can decode it. Any identity that can create pods there can mount it as a volume and read it, because it is an ordinary Secret.
- **Copied everywhere.** Platforms commonly replicate one organisation-wide pull secret into every namespace (with reflector or replicator operators, or namespace templates) and attach it to every `default` service account. One credential then has as many readers as the cluster has namespaces.
- **Over-privileged credentials.** Teams reuse a CI push credential, the Azure Container Registry admin user, a personal access token with broad scopes (for example a GitHub classic PAT), a Google service account JSON key (`_json_key`), or a Docker Hub account token as the pull secret. Exposure then allows pushing or deleting images too (see [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md) for the impact of push access).
- **Node identity reach.** With node-identity pulls (EKS node role with an ECR read policy, AKS kubelet identity with `AcrPull`, GKE node service account with Artifact Registry reader), any pod that can reach the instance metadata service can get the node's token. That token is valid for every repository the node can pull. Blocking metadata access is covered in [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md).
- **Image cache reuse.** Once a private image is on a node, another pod on that node with `imagePullPolicy: IfNotPresent` or `Never` can run it without any credentials. Multi-tenant clusters historically used the `AlwaysPullImages` admission plugin to stop this. The newer kubelet behaviour from KEP-2535, the `KubeletEnsureSecretPulledImages` feature gate (alpha in Kubernetes 1.33), re-checks credentials for cached images.
- **Leaks outside the cluster.** Pull secrets appear in Git (plain Secret YAML, Helm values with `imageCredentials`), CI logs (`docker login` output or debug traces), `~/.docker/config.json` on build hosts and developer laptops, and node disk images and backups (`/var/lib/kubelet/config.json`).
- **Value of private images.** Private images often contain source code, internal endpoints and embedded secrets in layers. Reading them gives an attacker a map for later attacks, even without push rights.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains Secret read, pod create, node, Git or CI log access"] --> A2["Obtains dockerconfigjson or node registry token"]
    A2 --> A3["Pulls all private images and extracts embedded secrets"]
    A2 --> A4["Pushes or overwrites images if credential allows write"]
    A3 --> A5["Data and credential exposure across environments"]
    A4 --> A6["Fleet-wide poisoned deployments"]
    C1["Kubelet credential provider or node and workload identity - no static secrets"] -.blocks.-> A2
    C2["Short-lived read-only tokens scoped to repositories"] -.blocks.-> A4
    C3["No secrets read for apps, pull secrets not on default SA, metadata blocked"] -.blocks.-> A1
    C4["Secret scanning in Git and CI logs, ACR admin user disabled"] -.blocks.-> A1
    C5["Registry network restriction - private endpoints, VPC SC, endpoint policies"] -.blocks.-> A3
    D1["Registry login and pull logs from unexpected identities or IPs"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** static registry credentials exist in the cluster, on nodes or in tooling; or node identities can be borrowed from pods; and the registry accepts those credentials from wherever the attacker is.
- **Assets at risk / impact:** confidentiality of all private images (code, internal configuration, embedded secrets); integrity of images if credentials permit push; availability if delete is permitted; registry quota and egress cost.
- **Affected environments:** all Kubernetes distributions. EKS with ECR (node role pulls via `ecr-credential-provider`) or third-party registries. AKS with ACR (`--attach-acr` kubelet identity, ACR tokens, admin user). GKE with Artifact Registry (node service account, or JSON keys for external clusters). Also Docker Hub, GHCR, Quay and Harbor credentials, and self-managed or on-prem clusters that pull from cloud registries with static keys.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Mechanism | Identity-based pulls: EKS node role + ECR credential provider, AKS `--attach-acr`, GKE node SA with `roles/artifactregistry.reader` | Prevent | P1 |
| Scope | Pull-only policies (`AmazonEC2ContainerRegistryPullOnly`, `AcrPull`, Artifact Registry reader) scoped to needed repos | Prevent | P1 |
| Credential | Where static secrets remain: repository-scoped, read-only, short-lived, generated (ESO `ECRAuthorizationToken`, `ACRAccessToken`, `GCRAccessToken`) | Prevent | P1 |
| Credential | Disable ACR admin user and Google SA JSON keys for pulls; separate push identities used only by CI | Prevent | P1 |
| Cluster | No Secret read for app identities; pull secrets only in namespaces that need them; not on `default` SA | Prevent | P1 |
| Node | Block pod access to instance metadata; IMDSv2 hop limit 1 on EKS; Workload Identity on GKE | Prevent | P1 |
| Multi-tenancy | `imagePullPolicy: Always` enforced for tenant pods or credential re-verification for cached images | Prevent | P2 |
| Registry | Private endpoints and firewall (ACR), VPC endpoint policies (ECR), VPC Service Controls (Artifact Registry) | Prevent | P2 |
| Hygiene | Secret scanning for `.dockerconfigjson` and `auths` in Git, Helm values and CI logs | Detect | P1 |
| Monitoring | Registry auth and pull logs by identity and source IP | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Find all pull secrets and who references them.

```bash
kubectl get secrets -A --field-selector type=kubernetes.io/dockerconfigjson \
  -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name
kubectl get sa -A -o json | jq -r '.items[] | select(.imagePullSecrets)
  | "\(.metadata.namespace)/\(.metadata.name): \([.imagePullSecrets[].name] | join(","))"'
# Decode only in a secure session to identify the credential's owner, never print to CI logs
```

- For each credential, identify its type (cloud token, robot account, PAT, admin user, JSON key), its rights (pull, push, delete, which repos), lifetime, and how many namespaces and clusters hold it.
- Check node-level pulls: EKS node role policies; AKS `az aks show --query identityProfile.kubeletidentity` plus its ACR role assignments; GKE node pool service account and its Artifact Registry roles.
- Check `az acr show --query adminUserEnabled`, ACR anonymous pull, ECR repository policies with `Principal: "*"`, and Artifact Registry `allUsers` bindings.
- Run secret scanners (gitleaks, trufflehog, GitHub secret scanning) across GitOps, Helm values and CI logs for `.dockerconfigjson`, `"auths"` and `_json_key`.

### Phase 2 — Implement

1. **Switch to identity-based pulls.**

```bash
# AKS: grant the kubelet identity AcrPull on the registry
az aks update -n prod -g rg-prod --attach-acr myregistry
az acr update -n myregistry --admin-enabled false
# GKE: give the node service account read on a specific repository only
gcloud artifacts repositories add-iam-policy-binding app-images \
  --location=europe-west1 \
  --member="serviceAccount:gke-nodes@my-proj.iam.gserviceaccount.com" \
  --role="roles/artifactregistry.reader"
# EKS: attach the pull-only managed policy to the node role
aws iam attach-role-policy --role-name eks-prod-node-role \
  --policy-arn arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly
```

   On EKS, the optimized AMIs configure the kubelet `ecr-credential-provider` through `--image-credential-provider-config`. Self-managed clusters can use the same kubelet credential provider mechanism, which is stable since Kubernetes 1.26.
2. **Scope node pulls further** where clusters differ in trust. Use separate node roles or service accounts per cluster or environment, with repository-level policies, so a dev cluster cannot pull production images.
3. **Generate short-lived pull secrets where a static secret is unavoidable,** for example in clusters outside the cloud or for third-party registries.

```yaml
apiVersion: generators.external-secrets.io/v1alpha1
kind: ECRAuthorizationToken
metadata: { name: ecr-token, namespace: team-a }
spec:
  region: eu-west-1
  auth:
    jwt:
      serviceAccountRef: { name: ecr-puller }
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: { name: ecr-pull, namespace: team-a }
spec:
  refreshInterval: 6h
  target:
    name: ecr-pull
    template:
      type: kubernetes.io/dockerconfigjson
      data:
        .dockerconfigjson: '{"auths":{"{{ .proxy_endpoint }}":{"username":"{{ .username }}","password":"{{ .password }}"}}}'
  dataFrom:
    - sourceRef:
        generatorRef: { apiVersion: generators.external-secrets.io/v1alpha1, kind: ECRAuthorizationToken, name: ecr-token }
```

   The generator outputs `username`, `password` and `proxy_endpoint`; check the template keys against your ESO version. For ACR, use repository-scoped tokens (`az acr scope-map create` with `content/read` on named repositories, then `az acr token create`) or the ESO `ACRAccessToken` generator. For Docker Hub or GHCR, use organisation or robot tokens limited to read, not personal tokens.
4. **Narrow who can read them.** Put pull secrets only in namespaces that need them. Reference them from specific workload service accounts, not `default`. Stop replicating one organisation-wide secret into every namespace. Application roles get no `get`/`list` on Secrets (see [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md)).
5. **Separate push from pull.** Push rights belong only to CI workload identities, through OIDC federation, never to anything stored in the cluster.
6. **Protect cached images in shared clusters.** Where tenants share nodes, enforce `imagePullPolicy: Always` for tenant pods with a mutating policy. Managed services do not allow enabling the `AlwaysPullImages` plugin. Or evaluate the kubelet `KubeletEnsureSecretPulledImages` feature once it is available in your version, or use dedicated node pools per tenant.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: always-pull-tenant-images }
spec:
  rules:
    - name: set-always
      match:
        any:
          - resources: { kinds: ["Pod"], namespaceSelector: { matchLabels: { tier: tenant } } }
      mutate:
        patchStrategicMerge:
          spec:
            containers:
              - (name): "*"
                imagePullPolicy: Always
```

7. **Restrict where registries accept requests.** ACR: private endpoint plus `--public-network-enabled false` or firewall rules. ECR: an interface VPC endpoint policy, plus repository policies that require `aws:SourceVpce` for pulls where practical. Artifact Registry: a VPC Service Controls perimeter. A leaked token is then far less useful from the internet.
8. **Rotate and clean up.** Revoke legacy credentials as identity-based pulls replace them. Strip `auths` from node images and runner images. Add pre-commit and CI secret scanning rules for docker config formats.

### Phase 3 — Roll out

- **Pilot:** migrate one cluster per provider to identity-based pulls; remove `imagePullSecrets` from a test namespace and confirm that pods still pull.
- **Broad:** migrate cluster by cluster; replace replicated organisation-wide secrets with generated, namespace-specific ones where still needed; disable the ACR admin user and delete JSON keys.
- **Enforce:** admission policy denies new `dockerconfigjson` Secrets except in approved namespaces or from the ESO controller; registry network restrictions on.
- **Compatibility risks:** clusters outside the cloud cannot use node identity; registry network restrictions break pulls from CI or developer machines; `imagePullPolicy: Always` increases registry load and makes pods depend on registry availability. **Rollback:** re-attach a scoped, short-lived pull secret to the affected namespace; add the CI egress range to the registry firewall temporarily.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Pull credential inventory and classification | Platform security | S |
| Identity-based pulls on EKS, AKS, GKE | Kubernetes platform team | M |
| Short-lived generated secrets for remaining cases | Platform team | M |
| Push/pull separation and CI OIDC | DevOps | M |
| Registry network restrictions | Cloud network team | M |
| Secret scanning and log hygiene | AppSec / DevOps | S |

## 7. Verification and testing

- `kubectl get secrets -A --field-selector type=kubernetes.io/dockerconfigjson` returns only approved namespaces, each with a generator-managed secret.
- Pods in migrated namespaces start successfully with no `imagePullSecrets`, and events show no `ErrImagePull`.
- `az acr show -n myregistry --query adminUserEnabled` returns `false`; there are no user-managed keys for node or puller service accounts (`gcloud iam service-accounts keys list --managed-by=user`).
- Using the cluster's pull identity in a test, a push attempt to the registry is denied (authorized, in scope).
- From an address outside the allowed network, registry authentication or pulls are refused.
- `kubectl auth can-i get secrets -n team-a --as=system:serviceaccount:team-a:app` returns `no`.
- Secret-scanning CI fails on a fixture containing a docker config `auths` block.

## 8. Detection and monitoring

- **Log sources:** registry audit logs: CloudTrail for ECR (`GetAuthorizationToken`, `BatchGetImage`, `PutImage`), ACR diagnostic logs (`ContainerRegistryLoginEvents`, `ContainerRegistryRepositoryEvents`), and Artifact Registry Data Access audit logs. Also Kubernetes audit logs for Secret reads of type `dockerconfigjson`, secret-scanning alerts, and GuardDuty or Defender findings for anomalous credential use.

```kql
// ACR: logins from identities or IPs outside the expected cluster and CI ranges
let expected_ips = dynamic(["203.0.113.0/24"]);   // placeholder: cluster egress and CI ranges
ContainerRegistryLoginEvents
| where TimeGenerated > ago(1d)
| where not(ipv4_is_in_any_range(CallerIpAddress, expected_ips))
| summarize logins = count(), identities = make_set(Identity)
    by CallerIpAddress, LoginServer, ResultType
| order by logins desc
```

- **Key signals:** registry authentication from residential, VPN or foreign cloud addresses; bulk `BatchGetImage` or pulls across many repositories by one identity; pushes from non-CI identities; Kubernetes audit `get` or `list` on pull secrets by non-kubelet identities; new `dockerconfigjson` Secrets created outside the ESO controller.
- **Expected false positives:** developers pulling from laptops with personal credentials, DR or migration jobs, new CI runner ranges. Keep IP lists maintained.

## 9. Incident response playbook

1. **Triage:** identify the exposed credential, its rights and every place it is stored; query registry logs for its use from unexpected sources and for any pushes or deletes.
2. **Contain:** revoke or rotate the credential at the registry (delete the ACR token or disable the admin user, revoke the PAT or robot token, delete the SA key, restrict the IAM role); apply registry network restrictions if not already in place.
3. **Eradicate:** if pushes occurred, follow the image poisoning playbook. Identify changed digests, restore known-good images, and enforce digest pinning and signatures. Remove leaked copies from Git history, CI logs and node images.
4. **Recover:** treat secrets embedded in pulled private images as exposed and rotate them; deploy replacement short-lived or identity-based pulls; confirm workloads pull successfully.
5. **Lessons learned:** remove the static credential pattern that leaked; extend secret scanning to the source where it was found; add a registry detection for the access pattern seen.

## 10. Implementation checklist

- [ ] Inventory of all registry credentials in clusters, nodes, CI and Git
- [ ] Identity-based pulls on all cloud clusters (ECR credential provider, `--attach-acr`, GKE node SA)
- [ ] Pull identities read-only and scoped to needed repositories per environment
- [ ] ACR admin user disabled; no Google SA JSON keys or personal tokens used for pulls
- [ ] Remaining pull secrets generated, short-lived and namespace-specific
- [ ] Pull secrets not attached to `default` service accounts or replicated cluster-wide
- [ ] Push rights only for CI identities through OIDC
- [ ] Pod access to instance metadata blocked
- [ ] `imagePullPolicy: Always` or equivalent for tenant workloads on shared nodes
- [ ] Registry network restrictions (private endpoints, endpoint policies, VPC SC)
- [ ] Secret scanning for docker config formats in Git and CI logs
- [ ] Registry login and pull anomaly detections in place

## 11. References

- Kubernetes documentation — "Pull an Image from a Private Registry", "Images" (image pull policy and credential providers), "Kubelet image credential provider", admission plugin `AlwaysPullImages`
- KEP-2535 — Ensure secret pulled images
- Amazon ECR User Guide — private registry authentication and using ECR with Amazon EKS; AWS managed policy `AmazonEC2ContainerRegistryPullOnly`
- Microsoft Learn — "Authenticate with ACR from AKS", "Repository-scoped permissions in ACR (tokens and scope maps)", "ACR private endpoints"
- Google Cloud — "Configure authentication to Artifact Registry for Docker", "Artifact Registry access control", VPC Service Controls
- External Secrets Operator documentation — generators (ECRAuthorizationToken, ACRAccessToken, GCRAccessToken)
- CIS Kubernetes Benchmark; OWASP Kubernetes Top 10 — K08 Secrets Management Failures
