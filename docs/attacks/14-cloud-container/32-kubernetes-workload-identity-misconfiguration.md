# Kubernetes workload identity misconfiguration

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Cloud identity federation trust abuse](../14-cloud-container/21-cloud-identity-federation-trust-abuse.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md)
> **Standards:** CWE-284 / CWE-863 / MITRE ATT&CK T1078.004 (Valid Accounts: Cloud Accounts), T1552.005 (Unsecured Credentials: Cloud Instance Metadata API)

## 1. Summary
Workload identity maps a Kubernetes service account to a cloud identity: IAM Roles for Service Accounts (IRSA) and EKS Pod Identity on AWS, Microsoft Entra Workload ID on AKS, and Workload Identity Federation for GKE. When the mapping is too broad (wildcard subjects, shared service accounts, project-wide identity pools) or bypassed (pods still able to use the node's identity through instance metadata), any pod that can run under a matching name, or any pod on the node, inherits powerful cloud permissions. The control that matters most is a one-to-one binding between a specific namespace/service-account pair and a least-privilege cloud role, combined with blocking pod access to node credentials and controlling who can create pods under privileged service accounts.

## 2. How the attack works
Workload identity is a federation trust: the cluster's OIDC issuer (or an agent on the node) vouches that a pod runs as `system:serviceaccount:<namespace>:<name>`, and the cloud trusts that claim. Misconfiguration breaks the chain at several points:

- **Over-broad trust conditions.** An IRSA role trust policy that checks only the audience, or uses `StringLike` with `system:serviceaccount:*:*` or a namespace wildcard, lets any service account in the cluster assume the role. An Entra federated identity credential or a GKE IAM binding written for a shared or generic service account (for example `default`) grants the identity to every workload using it.
- **Identity sameness across clusters.** In GKE, the workload identity pool is per project (`PROJECT_ID.svc.id.goog`): every cluster in the project that has a namespace and KSA with the same name gets the same identity. A less-trusted dev cluster in the same project can therefore obtain a production identity. Trust policies keyed on one EKS cluster's OIDC provider are cluster-scoped, but reused role names and copy-pasted trust policies spanning several providers recreate the same problem.
- **Who can become the service account.** In Kubernetes, anyone who can create pods (or Deployments, Jobs, CronJobs) in a namespace can run a pod as any service account in that namespace, and anyone who can create namespaces and service accounts can create a matching name. Cloud permissions therefore extend to every subject with workload-creation rights there (see [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md)).
- **Fallback to node identity.** If pods can reach the instance metadata service (`169.254.169.254`), they can use the node's IAM role, AKS kubelet or node managed identity, or GKE node service account, often far more powerful than the workload identity (for example the Compute Engine default service account with Editor, or an EKS node role with ECR and EC2 permissions). Workload identity adds nothing if the node path stays open.
- **Over-permissioned target roles.** The mapped cloud role has `*` permissions, administrative rights or cross-account trust, so a single compromised pod reaches the whole account.
- **Deprecated mechanisms.** AKS pod-managed identity (aad-pod-identity) relied on intercepting metadata traffic and had known bypasses; it is deprecated in favour of Entra Workload ID. Static cloud keys in Kubernetes Secrets are the anti-pattern workload identity replaces.

Token theft after a correct binding is covered in [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md); this page covers the mapping itself.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker controls a pod or can create pods in a namespace"] --> A2["Runs as a service account mapped to a cloud identity"]
    A1 --> A3["Reaches node metadata for node identity"]
    A2 --> A4["Exchanges projected token for cloud credentials"]
    A3 --> A4
    A4 --> A5["Uses broad cloud role - data, IAM, other accounts"]
    C1["Exact namespace and SA subject in trust, no wildcards"] -.blocks.-> A2
    C2["RBAC and admission limit who runs privileged SAs"] -.blocks.-> A1
    C3["IMDS hop limit 1, GKE_METADATA, metadata egress blocked"] -.blocks.-> A3
    C4["Least-privilege role per workload"] -.blocks.-> A5
    C5["Separate projects or pools per trust level"] -.blocks.-> A2
    D1["CloudTrail, Entra sign-in and GCP audit on token exchange"] -.detects.-> A4
    D2["Node credentials used outside node alerts"] -.detects.-> A3
```

## 4. Threat model
- **Preconditions:** a workload identity binding broader than one workload, or pods able to reach node metadata; and attacker code execution in a pod or rights to create pods or service accounts.
- **Assets at risk / impact:** whatever the mapped or node cloud identity can reach: storage buckets, databases, secret managers, KMS keys, container registries, IAM itself, and other accounts through role chaining.
- **Affected environments:** EKS (IRSA, EKS Pod Identity, node instance roles), AKS (Entra Workload ID, deprecated pod-managed identity, kubelet and node managed identities), GKE (Workload Identity Federation for GKE, node service accounts), and self-managed clusters federated to a cloud via their OIDC issuer.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Trust policy | Exact `sub` (namespace and SA) and `aud` conditions; no wildcards | Prevent | P1 |
| Mapping | One dedicated SA per workload; never map `default` SAs | Prevent | P1 |
| Cloud IAM | Least-privilege role per workload; permission boundaries | Prevent | P1 |
| Node | Block pod access to IMDS (EKS hop limit 1, GKE `GKE_METADATA`, network policy for AKS) | Prevent | P1 |
| Node | Minimal node identity; no Editor or admin roles on node service accounts | Prevent | P1 |
| Kubernetes RBAC | Restrict pod and SA creation in namespaces holding privileged mappings | Prevent | P1 |
| Admission | Policy allows identity annotations only in approved namespaces | Prevent | P2 |
| Isolation | Separate GCP projects per environment; do not share pools across trust levels | Prevent | P2 |
| Detection | Alert on unexpected subjects and node credentials used off-node | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- **EKS:** list roles trusting the cluster OIDC provider and inspect `sub` conditions; list Pod Identity associations (`aws eks list-pod-identity-associations --cluster-name prod`); check node IMDS settings (`HttpTokens`, `HttpPutResponseHopLimit`) on launch templates.
- **AKS:** list federated identity credentials per user-assigned identity (`az identity federated-credential list --identity-name ID --resource-group RG`) and their `subject`; check whether pod-managed identity is still enabled; review role assignments of the kubelet identity.
- **GKE:** list IAM bindings with `roles/iam.workloadIdentityUser` and `principal://` or `principalSet://` members referencing the pool; check node pools for `workloadMetadataConfig.mode: GKE_METADATA` and node service accounts with primitive roles; list all clusters sharing the project pool.
- **Kubernetes:** find SAs carrying identity annotations and who can create pods in their namespaces.
```bash
kubectl get sa -A -o json | jq -r '.items[]
  | select(.metadata.annotations // {} | keys[]
      | test("eks.amazonaws.com/role-arn|azure.workload.identity/client-id|iam.gke.io/gcp-service-account"))
  | "\(.metadata.namespace)/\(.metadata.name)"' | sort -u
```

### Phase 2 — Implement
1. **EKS IRSA: pin the subject exactly.**
```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE:sub": "system:serviceaccount:payments:payments-api",
      "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE:aud": "sts.amazonaws.com"
    }
  }
}
```
2. **EKS Pod Identity** (preferred for new workloads): create one association per namespace/SA; the role trusts `pods.eks.amazonaws.com`, and session tags (for example `kubernetes-namespace`, `eks-cluster-name`) can be used in ABAC conditions to keep a shared role from crossing namespaces or clusters.
```bash
aws eks create-pod-identity-association --cluster-name prod \
  --namespace payments --service-account payments-api \
  --role-arn arn:aws:iam::111122223333:role/payments-api
```
3. **EKS nodes: cut the node-identity path.** Require IMDSv2 with hop limit 1 in node launch templates so containers in pod networking cannot reach IMDS; keep the node role minimal (`AmazonEKSWorkerNodePolicy`, `AmazonEC2ContainerRegistryReadOnly`, and the CNI policy moved to IRSA or Pod Identity for `aws-node`).
```bash
aws ec2 modify-instance-metadata-options --instance-id i-0123456789abcdef0 \
  --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled
```
4. **AKS: Entra Workload ID with exact subjects.** Enable the OIDC issuer and workload identity, create one federated credential per SA, annotate the SA with `azure.workload.identity/client-id` and label pods `azure.workload.identity/use: "true"`; disable and remove pod-managed identity.
```bash
az aks update -g rg -n prod --enable-oidc-issuer --enable-workload-identity
ISSUER=$(az aks show -g rg -n prod --query oidcIssuerProfile.issuerUrl -o tsv)
az identity federated-credential create --name payments-api \
  --identity-name id-payments-api --resource-group rg \
  --issuer "$ISSUER" --subject system:serviceaccount:payments:payments-api \
  --audiences api://AzureADTokenExchange
```
   Keep the kubelet identity limited to image pull (AcrPull on the needed registry) and block pod egress to `169.254.169.254` with NetworkPolicy for namespaces that do not need it.
5. **GKE: bind one KSA to one GSA, and hide node credentials.**
```bash
gcloud container node-pools update default-pool --cluster prod \
  --region europe-west1 --workload-metadata=GKE_METADATA
gcloud iam service-accounts add-iam-policy-binding \
  payments-api@PROJECT_ID.iam.gserviceaccount.com \
  --role roles/iam.workloadIdentityUser \
  --member "serviceAccount:PROJECT_ID.svc.id.goog[payments/payments-api]"
```
   Use a custom minimal node service account instead of the Compute Engine default; put clusters of different trust levels in separate projects so identity sameness cannot cross them; prefer granting roles directly to the `principal://` identifier of the KSA where supported, scoped to the needed resources.
6. **Control who can become a privileged SA.** Limit `create` on pods and workload controllers, and on `serviceaccounts`, in namespaces holding identity-mapped SAs; set `automountServiceAccountToken: false` on SAs without cloud or API needs.
7. **Admission guardrail.** Only approved namespaces may carry identity annotations.
```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: { name: restrict-cloud-identity-annotations }
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["serviceaccounts"]
  validations:
  - expression: >-
      !has(object.metadata.annotations) ||
      !object.metadata.annotations.exists(k, k in ['eks.amazonaws.com/role-arn',
        'azure.workload.identity/client-id', 'iam.gke.io/gcp-service-account']) ||
      namespaceObject.metadata.labels['identity-approved'] == 'true'
    message: "Cloud identity annotations are allowed only in approved namespaces"
```
   Bind it with a `ValidatingAdmissionPolicyBinding`; protect the `identity-approved` label by restricting who can update namespaces.
8. **Least-privilege target roles.** Scope each role to named resources; apply permission boundaries (AWS), custom roles with resource scopes (Azure, GCP); never map workloads to roles that can modify IAM.

### Phase 3 — Roll out
- **Pilot:** fix trust conditions and metadata blocking for one namespace; run IAM Access Analyzer / Policy Analyzer and the Phase 1 queries to confirm no remaining wildcard subjects.
- **Broad:** migrate workloads from node identity and static keys to per-workload identities; apply IMDS hop limit and `GKE_METADATA` through node pool rotation; enable admission policy in Audit.
- **Enforce:** admission policy in Deny; IaC checks fail trust policies with wildcard `sub`; org guardrails (SCPs, Azure Policy, GCP org policies) prevent primitive roles on node service accounts.
- **Compatibility risks:** pods using `hostNetwork` or agents that legitimately need node identity (CNI, CSI drivers, logging agents) — give them their own workload identity; SDK versions too old for web identity or Pod Identity credentials. **Rollback:** temporarily raise hop limit on one node group or add a specific federated subject; never reintroduce wildcards.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Inventory of identity mappings and node identities | Cloud security | M |
| Trust policy and federated credential fixes | Cloud IAM / platform | M |
| Node metadata blocking and node role reduction | Platform team | M |
| Workload migration to per-SA identities | App teams | L |
| Admission and RBAC guardrails | Platform security | S |
| Detection rules | Detection engineering | S |

## 7. Verification and testing
- IaC or scheduled checks find no IRSA trust policies using wildcard or missing `sub` conditions, and no federated credentials or GKE bindings for `default` service accounts.
- From a test pod without an identity mapping, requests to `169.254.169.254` time out (EKS hop limit, AKS NetworkPolicy) or return only the GKE metadata server's workload view without node credentials.
- A pod running under SA `payments/other` cannot obtain the `payments-api` cloud identity (integration test in staging).
- `kubectl auth can-i create pods -n payments --as=<developer>` reflects only intended subjects.
- Admission test: creating an annotated SA in an unapproved namespace is rejected.
- Cloud policy simulators (IAM policy simulator, Azure effective permissions, GCP Policy Troubleshooter) confirm each mapped role reaches only its intended resources.

## 8. Detection and monitoring
- **Log sources:** AWS CloudTrail (`AssumeRoleWithWebIdentity`, `AssumeRoleForPodIdentity`), GuardDuty (for example `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`), Entra ID workload identity / service principal sign-in logs, GCP Cloud Audit Logs and STS token exchange logs, Kubernetes audit logs for SA and pod creation.
- **Key signals:** web-identity role assumptions with an unexpected `sub`; a role assumed from a cluster or namespace that does not own it; node role credentials used from outside the node or from unusual APIs; new identity annotations or federated credentials created outside change windows.

```spl
index=aws_cloudtrail eventName=AssumeRoleWithWebIdentity
| spath path=userIdentity.userName output=subject
| lookup approved_workload_identities role_arn as requestParameters.roleArn OUTPUT approved_subject
| where isnull(approved_subject) OR subject!=approved_subject
| stats count earliest(_time) as first latest(_time) as last by requestParameters.roleArn, subject, sourceIPAddress
```
  The index and the `approved_workload_identities` lookup are placeholders; populate the lookup from IaC.
- **Expected false positives:** new workloads deployed before the lookup is updated, SA renames during migrations, and blue/green clusters with new OIDC issuers.

## 9. Incident response playbook
1. **Triage:** identify which cloud identity was used, from which pod, namespace and node, and whether the path was a broad mapping or node metadata.
2. **Contain:** tighten or remove the trust condition, federated credential or IAM binding; revoke active sessions (AWS role session revocation via an inline deny on `aws:TokenIssueTime`, Entra token revocation, GCP disable SA keys and bindings); cordon the affected nodes.
3. **Scope:** review cloud audit logs for everything done with the identity during the window, including role chaining into other accounts.
4. **Eradicate:** remove attacker workloads and any SAs or annotations they created; rotate data-store credentials reachable via the identity; remove persistence created in the cloud (new keys, roles, functions).
5. **Recover:** redeploy with exact one-to-one mappings and metadata blocking; reduce role permissions to the observed legitimate set.
6. **Lessons learned:** add the misconfiguration pattern to IaC checks and admission policy; add a detection for the observed subject mismatch.

## 10. Implementation checklist
- [ ] Inventory of all SA-to-cloud-identity mappings per cluster
- [ ] IRSA trust policies use exact `sub` and `aud` with `StringEquals`
- [ ] EKS Pod Identity associations one per namespace/SA, ABAC on session tags where roles are shared
- [ ] AKS federated credentials name exact subjects; pod-managed identity removed
- [ ] GKE bindings name exact `[namespace/ksa]`; trust levels separated by project
- [ ] No mappings for `default` service accounts
- [ ] IMDSv2 hop limit 1 on EKS nodes; `GKE_METADATA` on all GKE node pools; metadata egress blocked on AKS where not needed
- [ ] Node identities minimal; no Editor/Owner/admin roles
- [ ] Pod and SA creation restricted in identity-mapped namespaces
- [ ] Admission policy restricts identity annotations to approved namespaces
- [ ] Each mapped role scoped to named resources
- [ ] Alerts on unexpected subjects and node credential misuse
- [ ] Runbook for session revocation per cloud

## 11. References
- AWS — Amazon EKS User Guide: IAM roles for service accounts; EKS Pod Identity; Amazon EKS Best Practices Guide — Identity and Access Management
- AWS — EC2 User Guide: instance metadata options (IMDSv2, hop limit)
- Microsoft — Use Microsoft Entra Workload ID with AKS; migrate from pod-managed identity to workload identity
- Google Cloud — Workload Identity Federation for GKE (including identity sameness); GKE hardening guide: protecting cluster metadata
- Kubernetes documentation — Service Accounts; Validating Admission Policy
- CIS Amazon EKS, AKS and GKE Benchmarks — identity and node metadata sections
- MITRE ATT&CK — T1078.004, T1552.005
