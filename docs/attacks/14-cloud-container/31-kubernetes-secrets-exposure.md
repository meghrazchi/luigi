# Kubernetes secrets exposure

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Exposed secrets / keys](../14-cloud-container/03-exposed-secrets-keys.md), [KMS key policy and encryption misconfiguration](../14-cloud-container/26-kms-key-policy-and-encryption-misconfiguration.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md)
> **Standards:** CWE-312 / CWE-522 / CWE-532 / MITRE ATT&CK T1552.007 (Unsecured Credentials: Container API)

## 1. Summary
A Kubernetes `Secret` is only base64-encoded, stored in etcd in plaintext unless encryption at rest is configured, and readable by anyone with `get` or `list` on secrets in its namespace. Beyond RBAC, secrets leak through many side channels: environment variables visible in pod specs and crash dumps, Helm release objects, GitOps repositories, etcd backups, CI logs, and legacy long-lived service account token secrets. The control that matters most is keeping secret material out of the cluster's general-purpose stores where possible (external secret managers with workload identity), and, for what must live in the cluster, KMS envelope encryption plus tightly scoped read access. RBAC escalation via secret read is covered in [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md); this page focuses on where secret values end up and how to contain them.

## 2. How the attack works
Kubernetes Secrets are a distribution mechanism, not a vault. The weaknesses come from where copies of the value end up:

- **etcd and its backups.** Without an `EncryptionConfiguration` (or managed envelope encryption), etcd stores secret values in plaintext. Anyone who obtains an etcd snapshot, a control-plane disk image, or a backup bucket (Velero, etcd snapshot jobs) gets every secret.
- **Over-broad read paths.** `list` and `watch` on secrets return full values, so a monitoring agent or operator with cluster-wide secret read is a single point of total compromise. Users who can create pods in a namespace can mount any secret in it, even without direct `get` permission.
- **Environment variables.** Secrets injected via `env` or `envFrom` are visible to anything that can read `/proc/<pid>/environ`, appear in crash reports, debug endpoints (`/env`, `/actuator/env`), APM traces and child processes, and are copied into the pod spec when using literal values instead of `secretKeyRef`.
- **Misplaced storage.** Credentials put in ConfigMaps or annotations (for example `kubectl.kubernetes.io/last-applied-configuration` containing the full secret manifest), plaintext Secret manifests committed to Git, Helm values files, and Helm v3 release Secrets that hold the rendered chart including secret values.
- **Long-lived service account tokens.** Before projected tokens, every service account had a non-expiring token stored as a `kubernetes.io/service-account-token` Secret. Legacy and manually created token secrets still exist in many clusters and work indefinitely if leaked.
- **Logs and tooling.** `kubectl get secret -o yaml` or `helm get values` output in CI logs, support bundles, and diagnostic dumps.
- **Node compromise.** Secrets mounted into pods are stored on the node's tmpfs; an attacker on a node can read secrets of pods scheduled there (and kubelet credentials can read only those, thanks to the Node authorizer and NodeRestriction).

Because secrets typically include database passwords, cloud keys, TLS private keys and API tokens, exposure quickly turns into data access far outside the cluster.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker gains a foothold - pod, CI log, Git repo or backup"] --> A2["Finds secret copies - etcd, env vars, manifests, Helm releases"]
    A2 --> A3["Decodes base64 values"]
    A3 --> A4["Uses DB passwords, cloud keys, TLS keys, SA tokens"]
    A4 --> A5["Data access and lateral movement outside cluster"]
    C1["KMS envelope encryption and encrypted backups"] -.blocks.-> A2
    C2["External secret manager plus workload identity"] -.blocks.-> A2
    C3["Volume mounts not env vars, no secrets in Git or ConfigMaps"] -.blocks.-> A3
    C4["Narrow secret RBAC, no cluster-wide list or watch"] -.blocks.-> A2
    C5["Short-lived credentials and rotation"] -.blocks.-> A4
    D1["Audit log alerts on secret list and watch"] -.detects.-> A2
    D2["Secret scanning in Git and CI logs"] -.detects.-> A1
```

## 4. Threat model
- **Preconditions:** any of: read access to secrets via RBAC or pod creation, access to etcd or its backups, access to Git repos, Helm releases or CI logs, a debug endpoint exposing environment, or node-level access.
- **Assets at risk / impact:** database and API credentials, cloud access keys, TLS private keys, registry pull credentials, service account tokens; downstream data stores and cloud accounts.
- **Affected environments:** all Kubernetes distributions. Managed control planes (EKS, AKS, GKE) protect etcd from direct access but still require choices on envelope encryption keys, RBAC, backup tooling and how apps consume secrets.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Storage | KMS envelope encryption of Secrets (EKS KMS, AKS Key Vault KMS, GKE application-layer encryption) | Prevent | P1 |
| Source of truth | External secret manager (AWS Secrets Manager, Azure Key Vault, Google Secret Manager, Vault) via CSI driver or External Secrets Operator | Prevent | P1 |
| Access | No cluster-wide `list`/`watch` on secrets outside platform controllers; `resourceNames` where possible | Prevent | P1 |
| Consumption | Mount secrets as files; avoid `env`/`envFrom` for high-value secrets | Prevent | P2 |
| Git and CI | Sealed Secrets or SOPS for GitOps; secret scanning; mask CI output | Prevent | P1 |
| Tokens | Projected, bound SA tokens only; remove legacy token Secrets | Prevent | P1 |
| Backups | Encrypt etcd and Velero backups; restrict backup bucket access | Prevent | P2 |
| Rotation | Short-lived or dynamic credentials; automated rotation | Respond | P2 |
| Detection | Audit secrets read and list patterns; scan for secrets in ConfigMaps | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Confirm encryption at rest per cluster:
  - EKS: `aws eks describe-cluster --name prod --query cluster.encryptionConfig`.
  - AKS: `az aks show -g rg -n prod --query securityProfile.azureKeyVaultKms`.
  - GKE: `gcloud container clusters describe prod --region europe-west1 --format='value(databaseEncryption.state)'`.
- List who can read secrets: `kubectl auth can-i list secrets -A --as=system:serviceaccount:NS:SA` per SA, or an RBAC analysis tool.
- Find legacy token secrets, env-based secrets and suspicious ConfigMaps:
```bash
kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token \
  -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name
kubectl get pods -A -o json | jq -r '.items[] | . as $p
  | .spec.containers[] | select(.envFrom[]?.secretRef or .env[]?.valueFrom.secretKeyRef)
  | "\($p.metadata.namespace)/\($p.metadata.name) \(.name)"'
kubectl get configmaps -A -o json | jq -r '.items[]
  | select((.data // {}) | tostring | test("(?i)password|secret_key|BEGIN .*PRIVATE KEY"))
  | "\(.metadata.namespace)/\(.metadata.name)"'
```
- Run secret scanning (gitleaks, trufflehog, GitHub secret scanning) over GitOps and Helm repos and recent CI logs; check where etcd or Velero backups are stored and how they are encrypted.

### Phase 2 — Implement
1. **Enable envelope encryption with a customer-managed key.**
```bash
# EKS: associate a KMS key for secrets encryption
aws eks associate-encryption-config --cluster-name prod \
  --encryption-config '[{"resources":["secrets"],"provider":{"keyArn":"arn:aws:kms:eu-west-1:111122223333:key/KEY_ID"}}]'
# AKS: Key Vault KMS for etcd encryption
az aks update -g rg -n prod --enable-azure-keyvault-kms \
  --azure-keyvault-kms-key-id "https://kv-prod.vault.azure.net/keys/etcd/VERSION"
# GKE: application-layer secrets encryption with Cloud KMS
gcloud container clusters update prod --region europe-west1 \
  --database-encryption-key projects/P/locations/europe-west1/keyRings/gke/cryptoKeys/etcd
```
   Recent EKS versions also apply default envelope encryption with an AWS-owned key; a customer-managed key adds control over key policy, rotation and revocation. After enabling on an existing cluster, rewrite existing secrets so they are re-encrypted (`kubectl get secrets -A -o json | kubectl replace -f -`, run during a change window).
2. **Self-managed clusters:** configure `--encryption-provider-config` with the `kms` v2 provider first and `identity` last only as a fallback for reading old data.
```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      - kms:
          apiVersion: v2
          name: cloud-kms
          endpoint: unix:///var/run/kmsplugin/socket.sock
          timeout: 3s
      - identity: {}
```
3. **Move high-value secrets to an external manager.** Use the Secrets Store CSI Driver (with the AWS, Azure or GCP provider) to mount secrets as files, authenticated by workload identity (see [Kubernetes workload identity misconfiguration](../14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md)); or External Secrets Operator to sync narrowly scoped values. Avoid syncing everything into native Secrets when a file mount is enough.
```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: { name: payments-db, namespace: payments }
spec:
  provider: aws
  parameters:
    objects: |
      - objectName: "prod/payments/db"
        objectType: "secretsmanager"
```
4. **Consume as files, not env vars,** with read-only mounts and `defaultMode: 0400`; mark static secrets `immutable: true` to prevent tampering and reduce API watch load.
5. **Tighten RBAC.** Application SAs get `get` on named secrets only (`resourceNames`), never `list`/`watch`; review operators that request cluster-wide secret access and scope them by namespace where the chart allows it.
6. **Remove legacy SA token secrets.** Use projected, audience-bound, expiring tokens (`serviceAccountToken` volume projection); delete unused `kubernetes.io/service-account-token` Secrets and rely on the LegacyServiceAccountTokenCleanUp feature in supported versions; block creation of new ones with admission policy unless approved.
7. **Keep secrets out of Git and CI.** Use Sealed Secrets or SOPS with KMS for GitOps; block plaintext `kind: Secret` manifests in CI with a policy check; mask secret values in CI logs; use `kubectl apply --server-side` or avoid `last-applied-configuration` annotations on Secrets.
8. **Protect backups.** Encrypt etcd snapshots and Velero backups with KMS keys; restrict bucket access to the backup role; exclude secrets from backups where an external manager is the source of truth.

### Phase 3 — Roll out
- **Pilot:** enable envelope encryption and the CSI driver on a staging cluster; migrate one service from env-var secrets to mounted external secrets.
- **Broad:** enable encryption on all clusters; migrate high-value credentials (cloud keys, DB admin, TLS keys) first; clean up legacy token secrets namespace by namespace.
- **Enforce:** admission policies (Kyverno, Gatekeeper or ValidatingAdmissionPolicy) deny secret values in `env` literals, ConfigMaps flagged by pattern, and new legacy token secrets; CI blocks plaintext secret manifests.
- **Compatibility risks:** apps that only read env vars (use a small entrypoint wrapper or file-based config); KMS key unavailability can block API server reads of secrets — protect the key from deletion and monitor KMS errors. **Rollback:** revert a workload to its previous native Secret; do not disable encryption without first confirming the fallback provider can read data.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Encryption-at-rest enablement and key management | Platform + cloud security | S |
| External secret manager integration | Platform team | M |
| App migration to file-mounted secrets | App teams | L |
| RBAC tightening for secret access | Platform security | M |
| Legacy token cleanup and admission policies | Platform team | S |
| Git, CI and backup hygiene | DevOps | M |

## 7. Verification and testing
- Managed-service describe commands show encryption configured with the intended key; on self-managed clusters, reading a test secret directly from etcd shows the `k8s:enc:kms:v2:` prefix rather than plaintext (performed by platform admins on a test cluster).
- `kubectl auth can-i list secrets -A --as=system:serviceaccount:payments:app` returns `no`; only approved controllers have cluster-wide secret read.
- Phase 1 queries return no legacy token secrets, no env-var secrets for high-value credentials, and no ConfigMaps matching secret patterns.
- Admission tests: creating a pod with a literal password in `env` or a plaintext Secret manifest in CI is rejected.
- Secret scanning on repos and CI logs runs on every push with zero open high-confidence findings.
- Backup restore test confirms backups are encrypted and accessible only to the backup role.

## 8. Detection and monitoring
- **Log sources:** API server audit logs (`secrets` resource at Metadata level), cloud KMS audit logs (CloudTrail, Azure Key Vault diagnostics, Cloud KMS audit logs), secret-manager access logs, Git and CI secret scanning alerts.
- **Key signals:** `list` or `watch` on secrets across namespaces by non-controller identities; bursts of `get` on many distinct secrets; secret reads from new source IPs or user agents; access to Velero or etcd backup buckets; KMS decrypt spikes or key disable/schedule-deletion events.

```kql
// AKS kube-audit: broad secret enumeration by non-system identities
AzureDiagnostics
| where Category == "kube-audit"
| extend e = parse_json(log_s)
| where tostring(e.objectRef.resource) == "secrets"
| extend user = tostring(e.user.username), verb = tostring(e.verb)
| where user !startswith "system:node:" and user !in ("system:kube-controller-manager")
| summarize verbs = make_set(verb), secrets = dcount(tostring(e.objectRef.name)),
            namespaces = dcount(tostring(e.objectRef.namespace)) by user, bin(TimeGenerated, 10m)
| where verbs has_any ("list", "watch") or secrets > 20 or namespaces > 3
```
- **Expected false positives:** cert-manager, External Secrets Operator, ingress controllers and backup tools that legitimately watch secrets; allow-list them by service account and alert on any new identity.

## 9. Incident response playbook
1. **Triage:** identify which secrets were exposed and how (RBAC read, etcd/backup, env leak, Git, CI log); use audit logs to list every secret accessed by the suspect identity.
2. **Contain:** revoke the identity's access; make the leaking repo, log or bucket private; remove debug endpoints exposing environment.
3. **Eradicate:** rotate every exposed credential at its source (database, cloud IAM, third-party API, certificate authority), not only the Kubernetes object; delete leaked legacy token secrets; purge secrets from Git history where required.
4. **Scope downstream use:** review cloud, database and SaaS logs for use of the exposed credentials during the window.
5. **Recover:** redeploy workloads with rotated secrets; enable missing encryption or external-manager integration for affected namespaces.
6. **Lessons learned:** add admission and CI checks for the leak path; reduce the set of identities with secret read.

## 10. Implementation checklist
- [ ] Envelope encryption with a customer-managed KMS key on every cluster
- [ ] Existing secrets re-encrypted after enabling encryption
- [ ] High-value credentials served from an external secret manager via workload identity
- [ ] Application SAs limited to `get` on named secrets; no cluster-wide list/watch
- [ ] High-value secrets mounted as files, not env vars
- [ ] No credentials in ConfigMaps or annotations
- [ ] Legacy `kubernetes.io/service-account-token` secrets removed
- [ ] Sealed Secrets or SOPS for GitOps; plaintext Secret manifests blocked in CI
- [ ] Secret scanning on repos and CI logs
- [ ] etcd and Velero backups encrypted and access-restricted
- [ ] Audit alerts on secret enumeration and KMS key changes
- [ ] Rotation runbook covering source systems for each secret type

## 11. References
- Kubernetes documentation — Secrets; Good practices for Kubernetes Secrets; Encrypting Confidential Data at Rest; Using a KMS provider for data encryption
- Kubernetes documentation — Service Accounts and bound service account tokens
- Amazon EKS Best Practices Guide — Security: encryption at rest and secrets management
- Microsoft — AKS: Key Management Service etcd encryption; Azure Key Vault provider for Secrets Store CSI Driver
- Google Cloud — GKE: encrypt secrets at the application layer; Secret Manager add-on
- Secrets Store CSI Driver and External Secrets Operator documentation
- OWASP Kubernetes Security Cheat Sheet and OWASP Secrets Management Cheat Sheet
- CIS Kubernetes Benchmark — secrets management and encryption controls
