# Container image and registry poisoning

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Container escape](../14-cloud-container/05-container-escape.md), [Code signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md)
> **Standards:** CWE-494 / MITRE ATT&CK T1525, T1195.002, T1610

## 1. Summary

Container image poisoning is getting a workload to run an image the organization did not intend: a lookalike public image, a mutable tag silently repointed to new content, or a malicious image pushed into the organization's own registry. Because images bundle an entire user space, a poisoned image runs attacker code with whatever identity, secrets and network reach the workload has. The control that matters most is admission-time verification that every image is referenced by digest and carries a valid signature from your own build identity (cosign/Sigstore or Notation, enforced by Kyverno, Ratify/Gatekeeper or a cloud equivalent).

## 2. How the attack works

A container reference such as `team/api:1.4` is a name plus a mutable tag. Whoever controls the registry repository decides what that tag points to at pull time. Only a digest (`@sha256:...`) names immutable content.

In depth:
- **Public image lookalikes.** Public registries host millions of community images. Names that mimic official images, or abandoned images that are later updated, have been used to ship cryptominers and backdoors. Researchers have also found large volumes of "imageless" repositories on Docker Hub used to host malicious links in their descriptions.
- **Tag repointing.** If a tag is mutable, anyone with push rights (a compromised CI token, a careless engineer, a stolen registry credential) can replace `:latest` or `:1.4` with new content. Every node that pulls afterwards runs the new image without any manifest change.
- **Implanting internal images.** An attacker with cloud access pushes a backdoored image into the organization's private registry (MITRE T1525, Implant Internal Image), so it inherits trust and passes "only our registry" rules.
- **Base image poisoning.** A compromised upstream base image propagates into every image built `FROM` it.
- **Registry misconfiguration.** Anonymous push, overly broad repository policies, or pull-through caches pointed at untrusted upstreams let content in that was never reviewed.

It matters because Kubernetes and serverless platforms pull automatically and at scale, and the image runs with the pod's service account, mounted secrets and network position.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains push access or publishes lookalike image"] --> B["Malicious image or repointed tag in registry"]
    B --> C["Deployment references image by tag"]
    C --> D["Node pulls and runs image"]
    D --> E["Code runs with pod identity and secrets"]
    E --> F["Data theft, mining or lateral movement"]
    P1["Least-privilege push rights and OIDC-only CI push"] -.blocks.-> A
    P2["Immutable tags in registry"] -.blocks.-> B
    P3["Digest pinning in manifests"] -.blocks.-> C
    P4["Admission signature verification"] -.blocks.-> D
    P5["Approved registries and curated base images"] -.blocks.-> C
    B --> D1["Alert on push by non-CI principal"]
    D --> D2["Runtime alert on unexpected process or egress"]
```

## 4. Threat model

- **Preconditions:** workloads reference images by tag; any registry or public source is allowed; tags are mutable; push credentials are broad or long-lived; no admission control verifies signatures.
- **Assets at risk / impact:** secrets and service-account tokens mounted in pods, cloud identities attached to nodes or workloads, data reachable from the cluster network, compute (cryptomining), and customers if poisoned images are redistributed.
- **Affected environments:** Kubernetes (EKS, AKS, GKE, OpenShift, self-managed), ECS/Fargate, Cloud Run, Azure Container Apps, Docker hosts and CI runners that pull images, and private registries (ECR, ACR, Artifact Registry, Harbor, Artifactory, Quay).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Build | Sign images in CI with cosign (keyless Sigstore) or Notation | Prevent | P1 |
| Build | Attach SBOM and SLSA provenance attestations to the image | Prevent | P2 |
| Manifests | Reference images by digest `@sha256:` | Prevent | P1 |
| Registry | Immutable tags; push only from CI identities | Prevent | P1 |
| Registry | Curated base images and pull-through cache from vetted upstreams only | Prevent | P2 |
| Admission | Kyverno `verifyImages`, Ratify with Gatekeeper, or cloud binary authorization | Prevent | P1 |
| Admission | Restrict allowed registries | Prevent | P1 |
| Scanning | Vulnerability and malware scan on push and on schedule | Detect | P2 |
| Monitoring | Registry audit logs and runtime security (Falco or EDR for containers) | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Export every image reference running in each cluster (`kubectl get pods -A -o jsonpath` over `spec.containers[*].image`) and classify: tag vs digest, internal vs public registry.
- For each registry, list who can push: IAM policies on ECR repositories, ACR role assignments (`AcrPush`), Artifact Registry `roles/artifactregistry.writer`, Harbor project roles.
- Check tag mutability settings per repository and whether pull-through caches exist and which upstreams they mirror.
- Identify base images used in Dockerfiles (`FROM` lines) and their sources.

### Phase 2 — Implement

1. **Pin by digest** in Dockerfiles and manifests; let a bot (Renovate or Dependabot) propose digest updates as reviewed pull requests.

```dockerfile
# Base image pinned by digest; tag kept for readability only
FROM python:3.12-slim@sha256:<digest-from-your-curated-registry>
```

2. **Immutable tags and narrow push rights.** Make tags immutable and allow pushes only from the CI workload identity.

```bash
aws ecr put-image-tag-mutability \
  --repository-name prod/api --image-tag-mutability IMMUTABLE
# ACR: lock a released tag against overwrite and delete
az acr repository update --name myregistry --image prod/api:1.4.0 \
  --write-enabled false --delete-enabled false
```

3. **Sign in CI.** After the image is pushed, sign the digest with keyless cosign using the CI OIDC identity.

```bash
# In CI, after push; DIGEST is the pushed manifest digest
cosign sign --yes "registry.example.com/prod/api@${DIGEST}"
cosign attest --yes --type spdxjson --predicate sbom.spdx.json \
  "registry.example.com/prod/api@${DIGEST}"
```

4. **Verify at admission.** Enforce signatures and digest resolution with Kyverno.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-prod-images
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: require-ci-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences: ["registry.example.com/prod/*"]
          mutateDigest: true
          verifyDigest: true
          attestors:
            - entries:
                - keyless:
                    issuer: "https://token.actions.githubusercontent.com"
                    subject: "https://github.com/example-org/*/.github/workflows/release.yml@refs/heads/main"
```

5. **Restrict registries.** Add a second policy that denies any image not from approved registries (including curated mirrors of public images). Notation users can achieve the same with Ratify plus Gatekeeper; on GKE use Binary Authorization.
6. **Curate base images.** Mirror approved upstream images into an internal registry after scanning, and point pull-through caches only at those upstreams.
7. **Scan continuously.** Enable registry scanning on push and on a schedule; block deploys of images with critical findings via CI gates.

### Phase 3 — Roll out

- **Pilot:** run the Kyverno policy in `Audit` mode on one cluster and review policy reports for unsigned or tag-only images.
- **Broad:** sign all images in CI, migrate manifests to digests, then switch namespaces to `Enforce` one at a time, excluding system namespaces explicitly.
- **Enforce:** enforce cluster-wide; make tag immutability the registry default.
- **Compatibility risks:** third-party Helm charts reference public tags; admission webhooks add latency and can block deploys if unavailable. **Rollback:** switch the policy to `Audit` rather than deleting it; keep a documented break-glass namespace exclusion with approval.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Image inventory and registry access review | Platform engineering | M |
| CI signing and attestations | DevOps / release engineering | M |
| Admission policies and rollout | Platform / Kubernetes team | M |
| Base image curation and mirror | Platform engineering | M |
| Registry audit detections | Detection engineering | S |

## 7. Verification and testing

- Verify a released image's signature binds to the expected workflow identity:

```bash
cosign verify "registry.example.com/prod/api@${DIGEST}" \
  --certificate-identity-regexp '^https://github.com/example-org/api/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

- In a test namespace under enforcement, apply a pod using an unsigned image and one using an unapproved registry; both must be rejected with the policy name in the error.
- Attempt to overwrite an existing tag with a CI test identity; the registry must refuse.
- Confirm admitted pods show a digest in `spec.containers[*].image` (Kyverno `mutateDigest`).
- Review Kyverno `PolicyReport` resources for zero failures in enforced namespaces.

## 8. Detection and monitoring

**Log sources:** registry audit logs (AWS CloudTrail for ECR, Azure Activity and ACR diagnostic logs, Google Cloud Audit Logs), Kubernetes audit logs and admission policy reports, runtime security sensors.

**Key signals:**
- Image push (`PutImage` in CloudTrail for ECR) by a principal that is not the CI role, or from an unexpected network.
- Tag mutability changed back to mutable, or repository policy changed.
- Admission denials for signature failures in production namespaces.
- Pods running images not referenced by digest, or from unapproved registries.

```spl
index=aws_cloudtrail eventSource="ecr.amazonaws.com"
  eventName IN ("PutImage","PutImageTagMutability","SetRepositoryPolicy","BatchDeleteImage")
| search NOT userIdentity.arn IN ("*role/ci-image-publisher*")
| stats count values(eventName) AS actions values(requestParameters.repositoryName) AS repos
    BY userIdentity.arn sourceIPAddress
```

`index=aws_cloudtrail` and the CI role name are placeholders for your environment.

**Expected false positives:** break-glass pushes during incidents, new pipelines with not-yet-allowlisted roles, and registry replication service principals.

## 9. Incident response playbook

1. **Triage:** identify the image digest, repository and push principal; compare the digest against CI build records and signatures.
2. **Contain:** delete or quarantine the image (or revoke pull permissions), block the digest at admission, and revoke the push credential used.
3. **Scope:** list every cluster, node and pod that ran the digest (Kubernetes audit and runtime logs); review secrets and identities those pods could reach.
4. **Eradicate:** redeploy affected workloads from a verified signed digest; rotate secrets and service-account credentials exposed to the poisoned pods; rebuild images that used a poisoned base.
5. **Recover:** confirm enforcement policies are active and tags are immutable; monitor for re-push attempts.
6. **Lessons learned:** close the push path used, add the registry or principal to detections, and extend signature enforcement to any namespace that was exempt.

## 10. Implementation checklist

- [ ] Running images inventoried by registry and reference type
- [ ] Manifests and Dockerfiles reference images by `@sha256:` digest
- [ ] Registry tags immutable; push restricted to CI identities
- [ ] Images signed with cosign or Notation in CI
- [ ] SBOM and provenance attestations attached to images
- [ ] Admission policy verifies signatures and digests in Enforce mode
- [ ] Allowed-registries policy enforced
- [ ] Base images curated and mirrored internally
- [ ] Registry scanning on push and on schedule
- [ ] Alerts on non-CI pushes and policy changes
- [ ] Image quarantine and redeploy runbook tested

## 11. References

- Sigstore cosign documentation — signing and verifying containers, keyless signing
- Kyverno documentation — Verify Images rules
- Notary Project (Notation) and Ratify documentation
- Google Cloud Binary Authorization documentation
- SLSA specification v1.0 — Build track and provenance
- CIS Docker Benchmark and CIS Kubernetes Benchmark
- NIST SP 800-190 Application Container Security Guide
- MITRE ATT&CK T1525 Implant Internal Image, T1610 Deploy Container
