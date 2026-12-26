# Kubeconfig and cluster credential sprawl

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md), [Service account token abuse and automounting](../32-kubernetes/03-service-account-token-abuse-and-automounting.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Exposed secrets and keys](../14-cloud-container/03-exposed-secrets-keys.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Impersonation and authenticating proxy header abuse](../32-kubernetes/25-impersonation-and-authenticating-proxy-header-abuse.md)
> **Standards:** CWE-522 Insufficiently Protected Credentials / CWE-798 Use of Hard-coded Credentials / MITRE ATT&CK T1552.001 Unsecured Credentials: Credentials In Files, T1078 Valid Accounts / OWASP Kubernetes Top 10 K06 Broken Authentication Mechanisms

## 1. Summary

A kubeconfig file holds everything needed to reach a cluster's API server: the endpoint, the CA, and a credential such as a client certificate, a bearer token or an exec plugin. Kubeconfigs copied to laptops, CI variables, chat messages and repositories become a sprawl of standing credentials, often with `cluster-admin` rights. The worst case is the client certificate: Kubernetes cannot revoke an individual certificate, so a leaked admin certificate stays valid until it expires, commonly a year or more. The control that matters most is to give humans and pipelines short-lived, identity-provider-backed credentials (OIDC or cloud IAM exec plugins) mapped to least-privilege RBAC, and to keep certificate-based admin kubeconfigs offline as break-glass only.

## 2. How the attack works

Kubernetes authenticates API clients through several methods; each has a failure mode when the kubeconfig leaves its intended place.

In depth:
- **Client certificates.** Installers (kubeadm, many distributions) generate an `admin.conf` with a certificate in the `system:masters` group, which bypasses RBAC entirely. The API server has no certificate revocation list support, so the only way to cut off a leaked certificate is to rotate the cluster CA or wait for expiry. Certificates issued through the CSR API (see [Kubernetes certificate and CSR API abuse](../32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md)) have the same property.
- **Static and long-lived tokens.** Legacy service-account token Secrets and static token files give non-expiring bearer tokens that are easy to paste into a kubeconfig and share.
- **Exec credential plugins.** Kubeconfigs can run a local command to fetch a credential (`users[].user.exec`). Cloud-generated kubeconfigs use this for IAM-based tokens. A kubeconfig obtained from an untrusted source can name any command, so loading it runs that command on the user's machine.
- **Where kubeconfigs end up.** Developer home directories (`~/.kube/config`) are a standard target for infostealers; CI systems store kubeconfigs as secrets readable by any job; kubeconfigs are committed to Git, attached to tickets, baked into container images or left in Terraform state.
- **Over-privilege.** Shared kubeconfigs are typically admin because they are created once at cluster build time and reused for everything.

Why it matters: a stolen admin kubeconfig is direct, authenticated control of the cluster, with no exploit and often no alert, because the API calls look like normal administration.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Kubeconfig on laptop, CI secret or repository"] --> B["Infostealer, leak or insider copies it"]
    B --> C["Attacker authenticates to API server"]
    C --> D["Cluster-admin actions, secrets read, workloads deployed"]
    P1["OIDC or cloud IAM short-lived credentials"] -.blocks.-> C
    P2["No system:masters certificates in daily use"] -.blocks.-> D
    P3["Least-privilege RBAC per person and pipeline"] -.blocks.-> D
    P4["Private API endpoint and source IP restriction"] -.blocks.-> C
    P5["Secret scanning for kubeconfig content"] -.blocks.-> B
    D1["Audit alert on certificate identity or unknown source IP"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** a kubeconfig with a long-lived credential exists outside a protected vault; the API server is reachable from where the attacker is; the credential maps to broad RBAC or `system:masters`.
- **Assets at risk / impact:** every workload and secret in the cluster, cloud identities federated to service accounts, and the nodes through privileged pods; persistence that survives password resets because the credential is not tied to the user's identity provider account.
- **Affected environments:** self-managed clusters (kubeadm, k3s, RKE2), managed clusters where certificate or static token authentication is still enabled, CI/CD and GitOps tooling that holds cluster credentials, developer workstations.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | OIDC or cloud IAM exec-plugin authentication for humans | Prevent | P1 |
| Authentication | Workload identity federation for pipelines instead of stored kubeconfigs | Prevent | P1 |
| Authentication | `system:masters` certificates kept offline as break-glass only | Prevent | P1 |
| Authorization | Least-privilege RBAC per person, group and pipeline | Prevent | P1 |
| Authentication | Disable static token files and remove legacy token Secrets | Prevent | P2 |
| Network | Private API endpoint or authorized source networks | Prevent | P2 |
| Endpoint | Secret scanning for kubeconfigs in repos, images and tickets | Detect | P2 |
| Endpoint | Only load kubeconfigs from trusted sources; review exec entries | Prevent | P3 |
| Monitoring | Audit alerts on certificate-authenticated admin use and unknown IPs | Detect | P1 |
| Response | CA rotation runbook for leaked certificates | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Read-only review of API server flags for enabled authentication methods (`--client-ca-file`, `--token-auth-file`, OIDC flags or structured authentication configuration); for managed services, check whether local accounts or certificate authentication are disabled (for example AKS `--disable-local-accounts`, EKS access entries instead of the `aws-auth` ConfigMap).
- From the audit log, list identities that authenticate with certificates (usernames without an OIDC prefix, groups including `system:masters`).
- Find kubeconfigs in CI secrets, repositories and images with secret scanning (for example the `client-certificate-data` and `token:` keys in YAML).
- Record certificate expiry for admin certificates: `kubeadm certs check-expiration`.

### Phase 2 — Implement

1. **Human access through an identity provider.** Configure OIDC (structured authentication configuration or `--oidc-*` flags) or use the managed provider's IAM integration, with groups mapped to RBAC roles. A kubeconfig then contains no secret:

```yaml
users:
- name: oidc-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: kubectl
      args: ["oidc-login", "get-token",
             "--oidc-issuer-url=https://idp.example.com",
             "--oidc-client-id=kubernetes"]
      interactiveMode: IfAvailable
```

2. **Pipelines without stored kubeconfigs.** Use CI OIDC federation to the cloud provider and a short-lived token, or run a GitOps controller inside the cluster so CI never holds cluster credentials (see [GitOps controller compromise](../32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md)).
3. **Break-glass only for `system:masters`.** Store `admin.conf` in a vault with access approval and logging; nobody uses it day to day. On managed services, disable local accounts where supported.
4. **Least privilege.** Bind people to namespaced roles; use a separate, time-bound elevation process for cluster-admin.
5. **Remove static credentials.** Delete `kubernetes.io/service-account-token` Secrets not in use and drop `--token-auth-file`.
6. **Restrict the endpoint** to private networks or authorized source ranges.
7. **Workstation hygiene.** Keep kubeconfig files at mode 0600, do not merge kubeconfigs from untrusted sources, and review `exec` entries before use.

### Phase 3 — Roll out

- **Pilot:** one cluster with OIDC access for the platform team, certificate kubeconfigs retained as fallback.
- **Broad:** all users and pipelines migrate; shared kubeconfigs are deleted from CI secrets.
- **Enforce:** alert on any certificate-authenticated request outside the break-glass procedure; rotate admin certificates so copies made before migration stop working.
- **Compatibility risks:** older tools that cannot run exec plugins; automation that relied on the shared admin kubeconfig. **Rollback:** break-glass kubeconfig from the vault, with an incident ticket.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Authentication method and kubeconfig inventory | Platform security | S |
| OIDC or IAM integration and RBAC mapping | Platform team | M |
| Pipeline migration to federation or GitOps | DevOps | M |
| Break-glass vaulting and certificate rotation | Platform team | M |
| Secret scanning rules | AppSec | S |
| Audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- `kubectl auth whoami` (Kubernetes 1.28+) with each standard kubeconfig shows an identity-provider username and groups, never `system:masters`.
- `kubectl auth can-i --list` for each human group and pipeline identity matches the intended role.
- Secret scanning in CI flags a test file containing kubeconfig credential fields.
- After admin certificate rotation, a pre-rotation copy of the kubeconfig is rejected (test in a staging cluster).
- Confirm the API endpoint is not reachable from an unauthorized network.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (`user.username`, `user.groups`, `sourceIPs`, `userAgent`), managed control-plane logs, secret-scanning alerts, EDR on workstations.

**Key signals:** requests authenticated as a `system:masters` member; certificate-based identities from IPs outside admin networks; a user agent or source IP never seen for that identity; reads of many Secrets by a human identity.

```kql
kube_audit   // placeholder table
| where user_groups has "system:masters"
| where not(ipv4_is_in_any_range(tostring(sourceIPs[0]), dynamic(["10.20.0.0/16"])))
| summarize requests = count(), verbs = make_set(verb) by user_username, tostring(sourceIPs[0]), userAgent, bin(TimeGenerated, 1h)
```

**Expected false positives:** control-plane components that authenticate with certificates, and break-glass use during incidents.

## 9. Incident response playbook

1. **Triage:** identify the leaked kubeconfig, its credential type and RBAC rights, and audit-log activity from that identity.
2. **Contain:** for tokens, delete the Secret or revoke at the identity provider; for certificates, restrict the API endpoint to known networks immediately while preparing CA rotation.
3. **Eradicate:** rotate the cluster CA if a certificate in a privileged group leaked; remove workloads, RBAC bindings and webhooks the attacker created.
4. **Recover:** rotate Secrets and cloud credentials reachable from the cluster; reissue kubeconfigs through the identity provider.
5. **Lessons learned:** remove the path that let the kubeconfig leave its intended location and complete migration away from static credentials.

## 10. Implementation checklist

- [ ] Inventory of authentication methods and kubeconfig locations
- [ ] Humans authenticate through OIDC or cloud IAM exec plugins
- [ ] Pipelines use federation or in-cluster GitOps, not stored kubeconfigs
- [ ] `system:masters` kubeconfigs vaulted as break-glass only
- [ ] Local accounts disabled on managed clusters where supported
- [ ] Static token files and unused legacy token Secrets removed
- [ ] Least-privilege RBAC for each group and pipeline
- [ ] API endpoint restricted to private or authorized networks
- [ ] Secret scanning detects kubeconfig credentials
- [ ] Audit alerts for certificate-based admin use
- [ ] CA rotation runbook tested

## 11. References

- Kubernetes documentation — Authenticating (X509 client certificates, static tokens, OpenID Connect, client-go credential plugins)
- Kubernetes documentation — Organizing Cluster Access Using kubeconfig Files (security note on untrusted kubeconfigs)
- Kubernetes documentation — Certificate Management with kubeadm
- CIS Kubernetes Benchmark — Authentication and Authorization (client certificate use for users)
- NSA/CISA Kubernetes Hardening Guide — Authentication and Authorization
- OWASP Kubernetes Top 10 — K06 Broken Authentication Mechanisms
