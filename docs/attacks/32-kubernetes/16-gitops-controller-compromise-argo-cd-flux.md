# GitOps controller compromise (Argo CD, Flux)

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Operator and controller over-privilege](../32-kubernetes/15-operator-and-controller-over-privilege.md), [Helm chart and manifest supply chain risks](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md), [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [Kubernetes dashboard and management UI exposure](../32-kubernetes/09-kubernetes-dashboard-and-management-ui-exposure.md)
> **Standards:** CWE-284 / CWE-345 / MITRE ATT&CK T1072 (Software Deployment Tools), T1195.002 (Compromise Software Supply Chain), T1610 (Deploy Container)

## 1. Summary

GitOps controllers such as Argo CD and Flux continuously apply whatever their Git, Helm or OCI sources say. They usually run with cluster-admin rights, and a central Argo CD often also holds credentials for many other clusters. Whoever can change a tracked source, or control the controller itself through its UI, API, repo credentials or pods, can deploy anything to every cluster it manages. That makes the GitOps plane a Tier-0 system on the same level as the clusters' own control planes. What matters most is to scope each source with a project or tenant boundary: Argo CD AppProjects with explicit source repos and destinations, or Flux impersonation with a service account per tenant. Protect and verify the source repositories with branch protection and signed commits or artifacts, and lock down controller access with SSO, no local admin and a private API.

## 2. How the attack works

In GitOps the deploy decision moves from a CI pipeline pushing to the cluster to an in-cluster controller pulling from a source of truth. Security then depends on three things: who can change the source, what the controller is allowed to apply, and who can control the controller.

In depth:
- **Write access to a tracked source equals deployment rights.** A merged pull request, a direct push to an unprotected branch, a compromised CI token with repo write, a takeover of a referenced repository, or a repointed Helm or OCI tag is reconciled automatically. Without per-application scoping, a manifest in a team repo can create ClusterRoleBindings or privileged DaemonSets in `kube-system`.
- **Over-broad Argo CD projects.** Argo CD's built-in `default` AppProject allows any source repo, any destination and any cluster-scoped resource. Applications left in it, or projects with `sourceRepos: ['*']` and `destinations: [{server: '*', namespace: '*'}]`, remove the boundary between teams.
- **Controller UI and API exposure.** An internet-facing `argocd-server` with the local `admin` account enabled, anonymous access (`users.anonymous.enabled`), a weak RBAC `policy.default`, or a long-lived API token lets an attacker create an Application that points at their own repo and targets the in-cluster destination. Past Argo CD vulnerabilities show how sensitive these components are. CVE-2022-24348 let a crafted Helm chart read files from other applications through the repo-server. CVE-2024-31989 involved the unauthenticated Redis cache.
- **Cluster credential theft.** Argo CD stores remote cluster credentials as Secrets labelled `argocd.argoproj.io/secret-type: cluster` in its namespace. Repository credentials are stored the same way. Read access to the `argocd` namespace in a hub cluster means credentials for every spoke cluster.
- **Render-time code execution.** The Argo CD repo-server runs Helm, Kustomize and Config Management Plugins (CMP) on repository content. Flux's kustomize-controller and helm-controller render similarly. Remote Kustomize bases, Helm post-renderers and plugins pull in code and manifests that were never reviewed (see [Helm chart and manifest supply chain risks](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md)).
- **Flux running as cluster-admin.** By default, Flux's kustomize-controller and helm-controller apply with their own cluster-admin service account. A tenant `Kustomization` can also reference sources in other namespaces. Without the multi-tenancy lockdown flags, any tenant's source can deploy cluster-wide.
- **Automation that writes back.** Image updaters, ApplicationSet pull-request generators and webhook receivers can create or change deployments in response to external events. If they trust unverified events, forked PRs or unsigned images, they become an entry point.

Supply chain incidents such as SolarWinds and 3CX showed how much damage a trusted delivery channel can do. In Kubernetes, GitOps is that channel. ATT&CK T1072 (Software Deployment Tools) applies directly.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains repo write, CI token, or Argo CD or Flux access"] --> A2["Changes tracked manifests or creates an Application"]
    A2 --> A3["Controller renders and applies with cluster-admin"]
    A3 --> A4["Privileged workloads and RBAC on every managed cluster"]
    A1 --> A5["Reads cluster and repo credentials in GitOps namespace"]
    A5 --> A4
    C1["Branch protection, CODEOWNERS, signed commits or OCI artifacts"] -.blocks.-> A2
    C2["Signature verification - Argo CD signatureKeys, Flux spec.verify"] -.blocks.-> A3
    C3["AppProjects or Flux tenant impersonation with namespace-scoped SAs"] -.blocks.-> A4
    C4["SSO only, admin disabled, private API, scoped Argo RBAC"] -.blocks.-> A1
    C5["Locked-down GitOps namespace, KMS-encrypted secrets, workload identity for clusters"] -.blocks.-> A5
    D1["Alerts on Application and AppProject changes, sync of cluster-scoped kinds, argocd secret reads"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** an attacker can change a tracked Git, Helm or OCI source; obtains Argo CD or Flux API, UI or receiver access; can read the GitOps namespace; or can exploit a controller vulnerability. The controller's effective rights exceed what each application needs.
- **Assets at risk / impact:** every cluster and namespace the controller manages; cluster and repository credentials stored by the controller; workloads' Secrets and cloud identities; integrity of the declared state, since an attacker who controls Git can also hide the change there.
- **Affected environments:** Argo CD, either self-hosted or as a managed offering, Flux v2, Azure's GitOps extension for AKS and Arc-enabled Kubernetes (Flux-based `microsoft.flux` extension), GKE Config Sync (`RootSync` cluster-scoped and `RepoSync` namespace-scoped), and Rancher Fleet. These run on any EKS, AKS, GKE or self-managed cluster.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Source | Branch protection, required reviews, CODEOWNERS on deploy paths, no direct pushes | Prevent | P1 |
| Source | Signed commits or signed OCI artifacts verified by the controller | Prevent | P1 |
| Scope | Argo CD AppProjects with explicit `sourceRepos`, `destinations`, resource allow/deny lists; nothing in `default` | Prevent | P1 |
| Scope | Flux `--default-service-account`, `--no-cross-namespace-refs`, `--no-remote-bases`; Config Sync `RepoSync` for tenants | Prevent | P1 |
| Access | SSO with groups, `admin.enabled: false`, no anonymous access, `policy.default` empty, short-lived tokens | Prevent | P1 |
| Network | Argo CD API and UI private or behind identity-aware proxy; webhook receivers authenticated with secrets | Prevent | P1 |
| Secrets | GitOps namespace locked down; cluster credentials via workload identity; Redis auth on | Prevent | P2 |
| Change control | Sync windows and manual sync for production cluster-scoped changes | Prevent | P2 |
| Patching | Track Argo CD and Flux advisories; upgrade on SLA | Prevent | P1 |
| Monitoring | Alerts on project and Application changes, out-of-band syncs, secret reads, Git protection changes | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Argo CD: list AppProjects and their `sourceRepos`, `destinations`, `clusterResourceWhitelist` and `namespaceResourceBlacklist`, and every Application in the `default` project. Review `argocd-cm` (`admin.enabled`, `users.anonymous.enabled`, local accounts and API keys) and `argocd-rbac-cm` (`policy.default`, `policy.csv`).
- Find how `argocd-server` is exposed (LoadBalancer, Ingress, public DNS) and the Argo CD version against published advisories.
- List cluster and repo credential Secrets: `kubectl get secrets -n argocd -l argocd.argoproj.io/secret-type`.
- Flux: check controller arguments for `--no-cross-namespace-refs`, `--no-remote-bases` and `--default-service-account`; list `Kustomization` and `HelmRelease` objects without `spec.serviceAccountName`, and sources without `spec.verify`.
- For every tracked repo, branch and registry: branch protection, required reviews, who has write access, and whether CI tokens can push to deployment branches.

### Phase 2 — Implement

1. **Protect the sources.** Require pull requests with reviews and CODEOWNERS for deploy directories, block force-pushes, require signed commits on deployment branches, and keep production config in a repository separate from application source.
2. **Scope Argo CD with AppProjects.** Stop using the `default` project for workloads, and deny cluster-scoped kinds to team projects.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: { name: team-a, namespace: argocd }
spec:
  sourceRepos: ["https://git.example.com/platform/team-a-deploy.git"]
  destinations:
    - server: https://kubernetes.default.svc
      namespace: team-a
  clusterResourceWhitelist: []
  namespaceResourceBlacklist:
    - { group: "rbac.authorization.k8s.io", kind: "*" }
    - { group: "", kind: "ResourceQuota" }
  signatureKeys:
    - keyID: "<release-signing-gpg-key-id>"
  syncWindows:
    - { kind: allow, schedule: "0 8 * * 1-5", duration: 10h, applications: ["*"] }
```

   Empty `sourceRepos` in the `default` project, so stray Applications cannot sync.
3. **Lock down Argo CD access.**

```yaml
# argocd-cm and argocd-rbac-cm data fragments
admin.enabled: "false"
users.anonymous.enabled: "false"
url: https://argocd.internal.example.com
---
policy.default: ""
policy.csv: |
  p, role:team-a, applications, *, team-a/*, allow
  g, sso-group-team-a, role:team-a
  g, sso-group-platform, role:admin
scopes: "[groups]"
```

   Use OIDC SSO (directly or through Dex). Delete `argocd-initial-admin-secret` after setup. Expose `argocd-server` only on a private load balancer or behind an identity-aware proxy. Set shared secrets for webhook receivers (for example `webhook.github.secret` in `argocd-secret`). Run a current version with Redis authentication enabled.
4. **Lock down Flux for multi-tenancy.** Patch controller arguments through the Flux bootstrap `kustomization.yaml`.

```yaml
# flux-system/kustomization.yaml patch targets
patches:
  - target: { kind: Deployment, name: "(kustomize-controller|helm-controller)" }
    patch: |
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --default-service-account=default
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --no-cross-namespace-refs=true
  - target: { kind: Deployment, name: "kustomize-controller" }
    patch: |
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --no-remote-bases=true
```

   Give each tenant `Kustomization` a `serviceAccountName` bound only to a namespace Role. Platform-owned objects keep explicit privileged service accounts.
5. **Verify what is applied.** In Flux, verify Git sources with `spec.verify.provider: gpg` and OCI sources with `provider: cosign`. In Argo CD, use AppProject `signatureKeys` for GPG-signed commits. Prefer signed OCI artifacts built by CI over raw Git, and enforce image signatures at admission as a backstop (see [Container image and registry poisoning](../23-supply-chain-cicd/07-container-image-and-registry-poisoning.md)).
6. **Protect cluster credentials.** Prefer workload-identity-based cluster access over static bearer tokens in Secrets: EKS IAM roles via access entries, AKS with Entra workload identity, GKE with Workload Identity Federation. Restrict who can read Secrets in the GitOps namespace to the controller itself, and encrypt etcd with KMS. Consider a pull model, with a controller per cluster or Flux per cluster, instead of one hub holding every spoke's keys.
7. **Harden the controller pods.** Make sure the repo-server pod has no service account token with API rights, since it only renders manifests; set PSA `restricted` on the GitOps namespace, apply egress NetworkPolicies limited to Git and registry hosts, and disable or tightly review CMP sidecars. Limit ApplicationSet PR generators to trusted branches, not forks.
8. **Separate duties.** Changes to AppProjects, Flux tenant objects, Config Sync `RootSync`, and the GitOps controllers' own manifests go through a platform-owned repo with stricter review than application repos.

### Phase 3 — Roll out

- **Pilot:** move one team into a scoped AppProject or Flux tenant in staging; check that out-of-scope manifests produce sync errors and not silent drops.
- **Broad:** migrate Applications off the `default` project; enable SSO and disable the local admin; turn on the Flux lockdown flags after giving every tenant `Kustomization` a service account.
- **Enforce:** require signature verification on production sources; set sync windows for production; make the API private.
- **Compatibility risks:** existing apps that create cluster-scoped objects will fail sync; remote Kustomize bases stop resolving; unsigned historical commits fail verification; SSO outages lock out operators. **Rollback:** temporarily allow-list specific kinds in the project; vendor remote bases into the repo; keep a sealed break-glass admin procedure with audit, not a standing local admin.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Repo protection and signed commits | DevOps / source control admins | M |
| AppProjects or Flux tenancy model | Kubernetes platform team | M |
| Argo CD SSO, RBAC and network exposure | Platform team + IAM | S |
| Signature verification of sources | Platform team + release engineering | M |
| Cluster credential migration to workload identity | Platform + cloud security | M |
| GitOps detections | Security operations | S |

## 7. Verification and testing

- `argocd proj get team-a` shows only the expected repos and destinations. An Application in `team-a` that points at `kube-system` or contains a ClusterRoleBinding fails with a project permission error.
- With an unauthenticated session, the Argo CD API returns 401; `argocd account list` shows no enabled local `admin`; the API is unreachable from the internet (authorized, in scope).
- Flux: `kubectl -n flux-system get deploy kustomize-controller -o jsonpath='{.spec.template.spec.containers[0].args}'` lists the lockdown flags. A tenant `Kustomization` that tries to create a ClusterRole is denied by RBAC.
- Push an unsigned commit to a staging deployment branch; Argo CD or Flux must refuse to sync and report a verification failure.
- Try to merge directly to a protected deploy branch with a CI token; the Git provider rejects it.
- `kubectl auth can-i get secrets -n argocd --as=<team identity>` returns `no` for all non-platform identities.

## 8. Detection and monitoring

- **Log sources:** Kubernetes audit logs for `applications.argoproj.io`, `appprojects.argoproj.io`, `kustomizations` and `helmreleases` changes and for Secret reads in GitOps namespaces; Argo CD server logs and events; Flux notification-controller events; Git provider audit logs (branch protection changes, force pushes, new deploy keys); IdP sign-in logs for Argo CD.

```kql
// AKS: changes to GitOps objects by identities other than the GitOps controllers
AKSAudit
| where ObjectRef.apiGroup in ("argoproj.io", "kustomize.toolkit.fluxcd.io", "helm.toolkit.fluxcd.io")
   or (ObjectRef.resource == "secrets" and ObjectRef.namespace in ("argocd", "flux-system"))
| where Verb in ("create", "update", "patch", "delete", "get", "list")
| extend user = tostring(User.username)
| where user !in ("system:serviceaccount:argocd:argocd-application-controller",
                  "system:serviceaccount:argocd:argocd-server",
                  "system:serviceaccount:flux-system:kustomize-controller")
| project TimeGenerated, user, Verb, ObjectRef.resource, ObjectRef.namespace, ObjectRef.name, SourceIps
```

- **Key signals:** new Applications or AppProject edits outside the platform repo; syncs that create cluster-scoped RBAC or webhooks; reads of cluster credential Secrets; Argo CD logins by local accounts; Git branch protection disabled or force-pushed on deploy branches; new repo or cluster credentials added.
- **Expected false positives:** platform team changes through `argocd-server` during onboarding; controller self-reads of its own Secrets. Confirm against change tickets.

## 9. Incident response playbook

1. **Triage:** decide which plane was compromised (Git source, controller UI or API, controller pod, or credentials). From Git history and audit logs, find the changed manifests and every cluster they synced to.
2. **Contain:** pause automated sync (disable auto-sync on affected Applications, or `flux suspend` the Kustomizations); revoke the compromised Git token or user; make the Argo CD API private if it is not already; rotate cluster credential Secrets held by the hub.
3. **Eradicate:** revert malicious commits on a clean branch; delete attacker-created Applications, projects, RBAC and workloads in each cluster; patch the controller; redeploy controllers from known-good manifests.
4. **Recover:** rotate repo credentials, webhook secrets, SSO client secrets and any workload Secrets that were deployed or read; resume sync gradually starting with non-production; verify the cluster state matches the reviewed Git state.
5. **Lessons learned:** close the access path used (branch protection gap, exposed UI, broad project); add signature verification where it was missing; add detections for the observed sequence.

## 10. Implementation checklist

- [ ] Deploy branches protected with reviews, CODEOWNERS and no force-push
- [ ] Production sources signed and verified by the controller
- [ ] No workloads in the Argo CD `default` project; project scopes explicit
- [ ] Team projects deny cluster-scoped kinds and RBAC objects
- [ ] Argo CD SSO only; local admin and anonymous access disabled
- [ ] Argo CD API and UI private or behind an identity-aware proxy
- [ ] Flux lockdown flags set; every tenant Kustomization uses its own service account
- [ ] Cluster credentials via workload identity; GitOps namespace Secrets restricted
- [ ] Repo-server and controllers hardened, egress-restricted and patched
- [ ] Sync windows or manual approval for production cluster-scoped changes
- [ ] Detections on GitOps object changes, secret reads and Git protection changes
- [ ] GitOps compromise runbook including sync pause and credential rotation

## 11. References

- Argo CD documentation — "Security", "RBAC Configuration", "Projects", "GnuPG verification", "Disaster recovery" and published security advisories
- Flux documentation — "Multi-tenancy lockdown", "Security", source verification (`spec.verify`) for GitRepository and OCIRepository
- OpenGitOps principles (CNCF)
- Microsoft Learn — "GitOps (Flux v2) in AKS and Azure Arc-enabled Kubernetes"
- Google Cloud — Config Sync documentation (RootSync and RepoSync)
- Amazon EKS Best Practices Guide — Security
- CISA/NSA "Defending Continuous Integration/Continuous Delivery (CI/CD) Environments"
- OWASP Top 10 CI/CD Security Risks
- MITRE ATT&CK T1072 Software Deployment Tools
