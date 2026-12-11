# Helm chart and manifest supply chain risks

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [GitOps controller compromise (Argo CD, Flux)](../32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md), [Operator and controller over-privilege](../32-kubernetes/15-operator-and-controller-over-privilege.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md)
> **Standards:** CWE-494 / CWE-1357 / MITRE ATT&CK T1195.001 (Compromise Software Dependencies and Development Tools), T1195.002 (Compromise Software Supply Chain)

## 1. Summary

A Helm chart, Kustomize base or raw YAML URL is code that runs with the installer's privileges. It decides which RBAC, webhooks, CRDs, DaemonSets, images and security settings land in the cluster, and it can run hook Jobs before anyone sees the result. Charts pulled from public repositories, unpinned versions, remote bases and `kubectl apply -f <url>` let a compromised or careless upstream change cluster configuration without review. This plan covers the deployment *packaging* layer. Image content is covered in [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md). What matters most is to mirror and pin every chart and base, verify its provenance, and review and policy-scan the fully *rendered* manifests before they reach a cluster.

## 2. How the attack works

Kubernetes packaging tools turn templates and values into API objects. Whoever controls the template, its dependencies or the repository index controls the objects.

In depth:
- **Chart repository and name risks.** Public chart repositories and indexes such as Artifact Hub host many unofficial charts. Abandoned charts, lookalike names and repositories whose hosting domain or GitHub Pages site lapses can be taken over. A classic Helm HTTP repository's `index.yaml` can be republished to point the same version at different content, and OCI tags are mutable unless pinned by digest.
- **Template power.** A chart can create anything the installer can: ClusterRoleBindings to `cluster-admin`, Mutating webhooks, privileged DaemonSets with hostPath, or Services of type LoadBalancer. Many trusted charts ship insecure defaults, such as broad RBAC, `privileged: true`, `hostNetwork`, `latest` image tags or disabled authentication, that users never override.
- **Hooks and lookup.** Helm hooks (`pre-install`, `pre-upgrade`) run Jobs before the main release objects are created, often with their own ServiceAccounts and RBAC. The template `lookup` function reads live cluster objects, including Secrets, using the installer's credentials during `helm install` or `upgrade`. Note that `lookup` returns nothing under `helm template`, so a reviewed render can differ from what is actually installed.
- **Transitive dependencies.** Subcharts in `Chart.yaml` `dependencies`, and Kustomize `resources` that point at remote Git URLs with a branch ref, pull in content at render time. That content is not in the reviewed repository.
- **Install-time code.** Helm plugins, `--post-renderer` executables, Kustomize exec plugins and KRM functions, and Argo CD Config Management Plugins execute code on the machine or controller doing the render.
- **Unreviewed one-liners.** Installation docs that say `kubectl apply -f https://.../install.yaml` or `curl | kubectl apply` apply whatever the URL serves at that moment, often including cluster-scoped RBAC and webhooks.
- **Helm release metadata.** Helm v3 stores each release, including rendered manifests and values, in Secrets of type `helm.sh/release.v1`. Exposure of those Secrets is covered in [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md).

The impact is a configuration-level backdoor: a chart update that adds one extra RoleBinding or webhook is far less visible than a malicious binary. It is also reapplied faithfully by GitOps on every reconcile.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Upstream chart, base or URL compromised or insecure"] --> A2["Team pulls unpinned version or remote base"]
    A2 --> A3["Render includes RBAC, webhooks, hooks, privileged pods"]
    A3 --> A4["Installer or GitOps applies with high privilege"]
    A4 --> A5["Persistent cluster backdoor or weakened security"]
    C1["Internal chart mirror, pinned versions and digests"] -.blocks.-> A2
    C2["Provenance - helm verify or cosign verify of OCI charts"] -.blocks.-> A2
    C3["Render-and-diff review plus policy scan in CI"] -.blocks.-> A3
    C4["Namespace-scoped install identity, no remote bases or plugins"] -.blocks.-> A4
    C5["Admission policy as backstop"] -.blocks.-> A5
    D1["Audit alert on Helm-managed cluster-scoped RBAC and webhooks"] -.detects.-> A5
```

## 4. Threat model

- **Preconditions:** charts, bases or manifests are pulled from sources the organization does not control, or are not pinned and verified; rendered output is not reviewed or scanned; the install identity has cluster-wide rights.
- **Assets at risk / impact:** cluster RBAC integrity; admission and security settings; secrets readable through `lookup` or hook Jobs; any workload the chart can create or modify; every cluster that the same chart is promoted to.
- **Affected environments:** Helm 3 (HTTP and OCI repositories), Kustomize, raw YAML, Argo CD and Flux rendering, Helm-based marketplace listings (AWS Marketplace for EKS add-ons, Azure Marketplace Kubernetes apps and AKS extensions, Google Cloud Marketplace Kubernetes apps), and Terraform `helm_release` resources.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Source | Approved chart catalogue; mirror charts into an internal OCI registry (ECR, ACR, Artifact Registry, Harbor) | Prevent | P1 |
| Pinning | Exact chart versions plus digests; lock files (`Chart.lock`) committed; no floating ranges | Prevent | P1 |
| Provenance | `helm verify` / `--verify` for provenance files; cosign verification of OCI charts in CI and Flux | Prevent | P1 |
| Review | Render with production values, diff against the current release, human review of RBAC/webhooks/hooks | Prevent | P1 |
| Scanning | Policy scan of rendered manifests (Kubescape, Checkov, kube-linter, Trivy config, Conftest) | Prevent | P1 |
| Rendering | Ban remote Kustomize bases, unreviewed Helm plugins, post-renderers and exec plugins | Prevent | P2 |
| Privilege | Install identity scoped to target namespace; cluster-scoped objects through a platform-owned path | Prevent | P2 |
| Admission | Policies rejecting privileged pods, cluster-admin bindings and unapproved webhooks | Prevent | P1 |
| Updates | Renovate or Dependabot for chart bumps, with full rendered diff in the PR | Prevent | P2 |
| Monitoring | Alerts on Helm-applied cluster-scoped security objects and on pulls from unapproved repos | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory releases and their sources: `helm list -A -o json`, Argo CD Applications with `helm.chart`, Flux `HelmRelease` and `HelmRepository`/`OCIRepository` objects, Terraform `helm_release` resources, and `kustomization.yaml` files with remote `resources`.
- For each chart, record the repo URL, whether the version is pinned, whether provenance or signatures exist, and the chart's maintainer and activity.
- Search repositories and runbooks for `kubectl apply -f http`, `helm repo add` with public URLs, `--post-renderer`, and Helm plugins installed in CI images.
- Render each production chart with its real values and list the cluster-scoped kinds it creates (ClusterRole, ClusterRoleBinding, MutatingWebhookConfiguration, ValidatingWebhookConfiguration, CRD, PriorityClass), plus hooks and privileged settings.

### Phase 2 — Implement

1. **Curate and mirror.** Keep an approved chart list. Pull each approved version once, verify it, scan the rendered output, and push it to an internal OCI registry. Deployments then reference only the mirror.

```bash
helm pull oci://upstream.example.org/charts/vendor-app --version 4.11.3
cosign verify-blob --bundle vendor-app-4.11.3.tgz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/vendor-org/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vendor-app-4.11.3.tgz   # use the upstream's documented verification method
helm push vendor-app-4.11.3.tgz oci://123456789012.dkr.ecr.eu-west-1.amazonaws.com/charts
# ACR: oci://myregistry.azurecr.io/helm   Artifact Registry: oci://REGION-docker.pkg.dev/PROJECT/charts
```

   For HTTP repositories that publish `.prov` files, use `helm pull --verify --keyring <upstream-public-keyring>`. Chart names, identities and URLs above are illustrative; use each upstream's published signing method.
2. **Sign internal charts and verify at deploy.** Sign the mirrored or internal chart digest with cosign in CI, and have Flux verify it.

```yaml
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: OCIRepository
metadata: { name: vendor-app, namespace: flux-system }
spec:
  url: oci://registry.example.com/charts/vendor-app
  ref: { digest: "sha256:<pinned-chart-digest>" }
  interval: 10m
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: "^https://token.actions.githubusercontent.com$"
        subject: "^https://github.com/example-org/chart-mirror/.*$"
```

   Argo CD can reference the mirror by exact `targetRevision`; enforce the allowed chart repos with AppProject `sourceRepos`.
3. **Render, diff and scan in CI.** Every chart change produces a rendered diff in the pull request and must pass policy checks.

```bash
set -euo pipefail
helm template rel oci://registry.example.com/charts/app --version 2.3.1 \
  -f values/prod.yaml --namespace team-a --include-crds > rendered.yaml
kubescape scan rendered.yaml --compliance-threshold 90
checkov -f rendered.yaml --framework kubernetes --quiet
conftest test rendered.yaml --policy policy/helm   # org rules below
helm diff upgrade rel oci://registry.example.com/charts/app --version 2.3.1 \
  -f values/prod.yaml -n team-a   # helm-diff plugin, read-only against the cluster
```

4. **Encode organisation rules** for things generic scanners miss: hooks, cluster-scoped security objects, and webhooks.

```rego
package main

deny contains msg if {
  input.kind == "ClusterRoleBinding"
  input.roleRef.name == "cluster-admin"
  msg := sprintf("chart binds cluster-admin: %s", [input.metadata.name])
}

deny contains msg if {
  input.kind in {"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"}
  not input.metadata.labels["platform.example.com/approved-webhook"]
  msg := sprintf("unapproved admission webhook: %s", [input.metadata.name])
}

warn contains msg if {
  input.metadata.annotations["helm.sh/hook"]
  msg := sprintf("Helm hook needs review: %s/%s", [input.kind, input.metadata.name])
}
```

5. **Remove render-time remote code.** Vendor remote Kustomize bases into the repo. Set Flux `--no-remote-bases=true`. Disallow Helm plugins and post-renderers in CI images except reviewed ones. Review Argo CD Config Management Plugins as privileged code.
6. **Separate cluster-scoped installs.** Application teams install charts with namespace-scoped identities. CRDs, ClusterRoles and webhooks come from a platform-owned repository with its own review. Overriding insecure chart defaults (`rbac.create`, `podSecurityContext`, `hostNetwork`) is part of the mirror step.
7. **Replace `kubectl apply -f <url>`** with a vendored, pinned copy of the manifest in Git, scanned like a chart.
8. **Prefer vetted managed add-ons** where they exist, such as EKS add-ons, AKS extensions and add-ons, and GKE managed components. Even then, review the RBAC they install.
9. **Keep admission policy as a backstop** for anything that bypasses CI: Pod Security Admission, and Kyverno, Gatekeeper or ValidatingAdmissionPolicy rules from [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md).

### Phase 3 — Roll out

- **Pilot:** mirror and pin the five most privileged charts (ingress, CNI, monitoring, cert-manager, policy engine) and add render-and-scan CI for their repos.
- **Broad:** move all releases to the internal mirror; turn on Renovate for chart updates with rendered diffs; vendor remote bases.
- **Enforce:** CI blocks unpinned charts, non-mirror sources and failing policy scans; GitOps restricts `sourceRepos` to the mirror; signature verification is required for production.
- **Compatibility risks:** upstreams without signatures or provenance need an internal sign-after-review step; `lookup`-dependent charts render differently in CI; mirrored charts may lag on security fixes. **Rollback:** temporarily allow a direct upstream source with a documented exception and expiry; keep the previous pinned version available in the mirror.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Approved chart catalogue and OCI mirror | Platform team | M |
| Render, diff and scan CI templates | DevOps / platform engineering | M |
| Organisation policy rules (Rego or Kyverno) | Platform security | S |
| Signing and verification of charts | Release engineering | M |
| Vendor remote bases and URL installs | Application teams | S |
| Chart update automation | DevOps | S |

## 7. Verification and testing

- CI test fixtures: a chart that binds `cluster-admin`, adds an unlabelled webhook or uses a floating version must fail the pipeline.
- `helm list -A` and GitOps sources show only mirror registry URLs, and every chart reference has an exact version or digest.
- Flux `OCIRepository` status reports a successful verification; altering the digest or using an unsigned chart causes a `SourceVerified` false condition.
- `grep -rE 'https?://' --include=kustomization.yaml` finds no remote resources in deployment repos.
- Spot-check: compare a deployed release's manifest (`helm get manifest`) with the reviewed render; differences must be explainable, for example `lookup` results.
- Admission: in a test namespace, applying a privileged DaemonSet from a chart is rejected.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs (Helm's user agent starts with `Helm/`; objects carry `app.kubernetes.io/managed-by: Helm`), GitOps controller events, registry pull logs for the chart mirror, egress proxy logs for chart pulls from public repositories, CI logs.

```yaml
title: Helm or GitOps creates cluster-wide privilege or admission webhook
logsource: { product: kubernetes, service: audit }
detection:
  selection_kind:
    objectRef.resource:
      - clusterrolebindings
      - mutatingwebhookconfigurations
      - validatingwebhookconfigurations
    verb: [create, update, patch]
  selection_actor:
    - userAgent|startswith: 'Helm/'
    - user.username|contains: ['argocd-application-controller', 'kustomize-controller', 'helm-controller']
  condition: selection_kind and selection_actor
level: medium
```

- **Key signals:** cluster-scoped RBAC or webhooks created during a chart upgrade; charts pulled from public repository hosts by clusters or CI; new Helm hook Jobs; image tags changed by chart bumps without a matching PR.
- **Expected false positives:** planned platform chart upgrades such as cert-manager, ingress and policy engines. Correlate with change tickets and the platform repo history.

## 9. Incident response playbook

1. **Triage:** identify the chart and version, where it came from, and every cluster and namespace where it is installed (`helm list -A`, GitOps inventories); diff it against the last known-good version.
2. **Contain:** pause GitOps sync or CI deploys for that chart; block the upstream repo at the proxy; remove the version from the internal mirror.
3. **Eradicate:** roll back to the known-good pinned version (`helm rollback`, or revert the GitOps commit); delete extra objects the bad version created, which a rollback may leave behind (CRDs, cluster-scoped RBAC, webhooks, hook resources).
4. **Recover:** rotate Secrets that hook Jobs or `lookup` could read, and credentials of identities the chart bound to; re-scan all clusters for the chart's indicators.
5. **Lessons learned:** add the abused pattern to the Rego or Kyverno rules; tighten the approved catalogue; report to the upstream maintainers and, if relevant, to the chart hub.

## 10. Implementation checklist

- [ ] Inventory of all charts, bases and URL-applied manifests per cluster
- [ ] Approved chart catalogue and internal OCI chart mirror
- [ ] Exact versions and digests pinned; `Chart.lock` committed
- [ ] Provenance or cosign signature verified at mirror time and at deploy
- [ ] Rendered manifests diffed and reviewed in every chart PR
- [ ] Policy scan of rendered output blocks merges on failure
- [ ] Organisation rules for cluster-admin bindings, webhooks and hooks
- [ ] Remote Kustomize bases vendored; Flux `--no-remote-bases` set
- [ ] Helm plugins and post-renderers restricted in CI
- [ ] App teams install with namespace-scoped identities
- [ ] `kubectl apply -f <url>` removed from runbooks
- [ ] Audit detection for Helm- or GitOps-applied cluster-scoped security objects

## 11. References

- Helm documentation — "Helm Provenance and Integrity", "Use OCI-based registries", "Chart Hooks", "Template Functions" (`lookup`), "Helm security"
- Kustomize documentation — remote targets
- Flux documentation — OCIRepository verification and multi-tenancy lockdown
- Sigstore cosign documentation — signing blobs and OCI artifacts
- SLSA specification (Supply-chain Levels for Software Artifacts)
- CNCF TAG Security — Software Supply Chain Best Practices
- CIS Software Supply Chain Security Guide
- OWASP Top 10 CI/CD Security Risks; OWASP Kubernetes Top 10 — K02 Supply Chain Vulnerabilities
