# Kubernetes dashboard and management UI exposure

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Service account token abuse and automounting](03-service-account-token-abuse-and-automounting.md), [Service exposure via NodePort, LoadBalancer and externalIPs](11-service-exposure-via-nodeport-loadbalancer-and-externalips.md), [GitOps controller compromise (Argo CD, Flux)](16-gitops-controller-compromise-argo-cd-flux.md), [Default credentials](../09-authentication-session/12-default-credentials.md)
> **Standards:** CWE-306 Missing Authentication for Critical Function / CWE-284 Improper Access Control / MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1610 (Deploy Container), T1613 (Container and Resource Discovery)

## 1. Summary

The Kubernetes Dashboard and other cluster management UIs (Argo CD, Rancher, Lens, Kubeapps, Weave GitOps, Portainer, the Kubernetes API's own aggregated UIs) are powerful front-ends: whoever can use them can usually read Secrets, exec into pods, and create workloads. The classic incident (Tesla, 2018) was an internet-exposed dashboard with no authentication, which attackers used to run cryptomining in the cluster. The risks are the same today: UIs reached without authentication, backed by an over-privileged ServiceAccount, or exposed to the internet via a LoadBalancer/NodePort/Ingress. The controls that matter most are never exposing the UI publicly, requiring real user authentication (never a shared admin token), and running the UI under a least-privilege identity so the UI's own permissions are not a shortcut to cluster-admin.

## 2. How the attack works

A management UI is a web application plus a backend that talks to the Kubernetes API. Two things determine the blast radius: who can reach the UI, and what identity the UI uses to call the API.

- **No authentication / skipped login.** The Kubernetes Dashboard can be deployed with arguments that disable the login screen or enable "skip" login. If reachable, anyone gets whatever the dashboard's ServiceAccount can do.
- **Over-privileged backing ServiceAccount.** A common bad pattern binds the dashboard (or Argo CD, Rancher agent, etc.) ServiceAccount to `cluster-admin`. Then even a low-privileged or anonymous user driving the UI acts as cluster-admin, and the UI becomes a confused deputy (see [Cross-tenant / confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md)).
- **Internet exposure.** A UI placed behind a public LoadBalancer, a NodePort, `externalIPs`, or an Ingress without authentication (see [Service exposure via NodePort, LoadBalancer and externalIPs](11-service-exposure-via-nodeport-loadbalancer-and-externalips.md)) is scannable and discoverable; attackers crawl for Kubernetes Dashboard and Argo CD login pages.
- **Default or weak credentials.** Some UIs ship with default admin accounts (Argo CD's initial `admin`, Rancher's `admin`, Portainer setup) that are left unchanged or with weak passwords (see [Default credentials](../09-authentication-session/12-default-credentials.md)).
- **Known UI vulnerabilities.** Management UIs have had authentication-bypass and RBAC-bypass CVEs (Argo CD path/auth issues, Rancher privilege bugs, older Dashboard token-exposure). Unpatched UIs give pre-auth or cross-tenant access.
- **Token and kubeconfig leakage.** Some UIs ask users to paste a bearer token or kubeconfig; these can be logged, cached in the browser, or phished via a lookalike login page (see [Browser-in-the-browser phishing](../24-browser-client-side/03-browser-in-the-browser-phishing.md)).

Why it matters: a management UI collapses many API calls into point-and-click; exposing one without strong auth and least privilege hands an attacker the same capabilities as a stolen admin kubeconfig, often with a friendly interface for exec, secret-read, and workload deployment.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker scans for exposed UI"] --> B["Reach dashboard or Argo CD login"]
    B --> C["No auth or default creds or auth-bypass CVE"]
    C --> D["Drive UI backed by cluster-admin SA"]
    D --> E["Read Secrets, exec into pods, deploy workloads"]
    E --> F["Cryptomining, lateral movement, data theft"]
    M["No public exposure; private/VPN/IP allowlist"] -.blocks.-> B
    N["Enforce SSO/OIDC auth; disable skip-login"] -.blocks.-> C
    O["Change default creds; strong MFA"] -.blocks.-> C
    P["Least-privilege backing ServiceAccount"] -.blocks.-> D
    Q["Patch UI to fix known CVEs"] -.blocks.-> C
    B --> R["Alert on external hits to UI endpoints"]
    D --> S["Audit: UI SA performing exec/secret reads"]
```

## 4. Threat model

- **Preconditions:** a management UI reachable by the attacker (internet, shared network, or phished session) AND weak/no authentication OR an over-privileged backing identity OR an unpatched auth-bypass vulnerability.
- **Assets at risk / impact:** Secrets, workloads, and exec access across every namespace the UI's identity can reach; resource hijacking (cryptomining), data theft, and full cluster takeover.
- **Affected environments:** any cluster running Kubernetes Dashboard, Argo CD, Flux UIs, Rancher, Portainer, Kubeapps, Lens Spaces/agents, or vendor consoles. Managed clusters (EKS/AKS/GKE) do not ship the Kubernetes Dashboard by default, but teams add it and other UIs; cloud consoles themselves are protected by cloud IAM, which shifts the risk to self-hosted UIs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | No public exposure; private endpoint, VPN, or IP allowlist | Prevent | P1 |
| Auth | Enforce SSO/OIDC + MFA; disable anonymous/skip-login | Prevent | P1 |
| Auth | Remove/rotate default admin accounts; strong passwords | Prevent | P1 |
| RBAC | Least-privilege backing ServiceAccount; per-user impersonation not shared admin | Prevent | P1 |
| Edge | Authenticating reverse proxy (oauth2-proxy) in front of the UI | Prevent | P2 |
| Patch | Keep UI versions current; track CVEs | Prevent | P1 |
| Monitoring | Alert on external access and privileged actions via UI identity | Detect | P2 |
| Response | Revoke UI sessions/tokens and rotate on compromise | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all management UIs running in clusters: `kubectl get svc,ingress -A | grep -Ei 'dashboard|argocd|rancher|portainer|kubeapps|weave'` and check Deployments/namespaces.
- Determine exposure of each: Service type (`LoadBalancer`/`NodePort`), Ingress host, `externalIPs`, and whether it is internet-reachable (test from outside the trusted network — authorized).
- Check authentication mode: Kubernetes Dashboard args for `--enable-skip-login`/`--enable-insecure-login`; Argo CD for anonymous access and SSO config; Rancher/Portainer for default accounts.
- Review backing RBAC: what ClusterRole/Role the UI's ServiceAccount binds to (`kubectl get clusterrolebinding -o wide | grep -i <ui-sa>`). Flag any `cluster-admin` binding.
- Record UI versions and compare against vendor security advisories.

### Phase 2 — Implement

1. **Remove public exposure.** Change UI Services to `ClusterIP`, front them with an internal-only Ingress, and require VPN or an IP allowlist. Do not use NodePort/externalIPs for admin UIs. See [Service exposure via NodePort, LoadBalancer and externalIPs](11-service-exposure-via-nodeport-loadbalancer-and-externalips.md).

2. **Put an authenticating proxy in front** of UIs that lack strong native auth (for example oauth2-proxy with your IdP), and enforce MFA at the IdP.

```yaml
# Ingress annotation pattern: require external auth before reaching the UI
metadata:
  annotations:
    nginx.ingress.kubernetes.io/auth-url: "https://oauth2-proxy.internal/oauth2/auth"
    nginx.ingress.kubernetes.io/auth-signin: "https://oauth2-proxy.internal/oauth2/start?rd=$scheme://$host$request_uri"
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
```

3. **Disable anonymous/skip login.** For the Kubernetes Dashboard, do not pass `--enable-skip-login` or `--enable-insecure-login`; require users to present their own OIDC-backed credentials.

4. **Use real user identities, not a shared admin token.** Configure the UI for SSO/OIDC and have it impersonate the signed-in user so Kubernetes RBAC applies per person. For Argo CD, enable SSO (Dex/OIDC) and RBAC policy; disable the local `admin` after creating SSO roles.

5. **Least-privilege backing ServiceAccount.** Never bind the UI SA to `cluster-admin`. Grant only what the UI needs (often read-mostly, plus narrowly scoped write) and scope to namespaces where possible. See [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md).

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dashboard-readonly
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view   # built-in read-only role, not cluster-admin
subjects:
  - kind: ServiceAccount
    name: kubernetes-dashboard
    namespace: kubernetes-dashboard
```

6. **Rotate/remove default accounts** (Argo CD initial admin secret, Rancher admin, Portainer setup) and store any remaining local credentials in a secret manager.

7. **Patch and pin versions.** Track vendor advisories for Dashboard, Argo CD, Rancher, etc., and keep images current; subscribe to their security channels.

### Phase 3 — Roll out

- **Pilot:** move one UI to private + SSO + least-privilege SA; confirm operators can still do their jobs via per-user RBAC.
- **Broad:** apply to all UIs; remove internet-facing Services and default accounts fleet-wide.
- **Enforce:** admission/policy checks that block `LoadBalancer`/`NodePort` on known UI namespaces and flag `cluster-admin` bindings to UI SAs; CI check that UI versions are patched.
- **Compatibility risks:** switching to per-user RBAC can surface missing grants (operators lose a capability they relied on via the shared admin SA) — pilot and fill gaps. An auth proxy adds a redirect step to automation; provide service-account tokens for CI paths. **Rollback:** keep prior manifests; the auth proxy can be bypassed via an internal-only route during a controlled window if needed.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remove public exposure of UIs | Platform / network | S |
| SSO/OIDC + MFA integration | Platform / IdP team | M |
| Least-privilege backing RBAC | Platform / security | M |
| Default-account removal | Platform operators | S |
| Patching and version tracking | Platform / security | S |

## 7. Verification and testing

- From outside the trusted network (authorized), confirm UI endpoints are not reachable; from inside, confirm they require SSO + MFA.
- Confirm the Dashboard shows a login screen and has no skip-login (inspect its Deployment args).
- Verify the backing SA cannot do admin actions: `kubectl auth can-i '*' '*' --as=system:serviceaccount:<ns>:<ui-sa>` returns `no`; confirm `view`-level only where intended.
- For Argo CD, confirm the local `admin` is disabled and SSO RBAC policy is enforced; test that an unauthenticated request is rejected.
- Confirm UI versions match patched releases per vendor advisories.

## 8. Detection and monitoring

**Log sources:** Ingress/reverse-proxy access logs, auth-proxy (oauth2-proxy) logs, the UI's own audit logs (Argo CD, Rancher), and Kubernetes API audit filtered to the UI ServiceAccount.

**Key signals:** external source IPs hitting UI login paths; successful access without an auth-proxy session; the UI SA performing `pods/exec`, `secrets` reads, or workload creation outside normal patterns; logins to default accounts.

```spl
index=ingress (uri_path="*/argocd*" OR uri_path="*dashboard*" OR host="argocd.*")
| where NOT src_ip IN ("10.0.0.0/8","100.64.0.0/10")
| stats count values(uri_path) AS paths BY src_ip status
| where count > 5
```

**Expected false positives:** authorized operators on VPN, monitoring/uptime checks hitting health endpoints, and internal automation — baseline source ranges and the UI SA's normal verbs.

## 9. Incident response playbook

1. **Triage:** identify which UI was exposed, whether auth was enforced, the backing SA's privileges, and what actions were taken via the UI (audit logs).
2. **Contain:** make the UI private immediately (ClusterIP, firewall), invalidate UI sessions/tokens, and disable the affected account.
3. **Eradicate:** rebind the UI SA to least privilege, rotate any tokens/kubeconfigs the UI used or exposed, patch the UI, and remove attacker-created workloads (for example cryptominers) and persistence.
4. **Recover:** restore legitimate workloads, re-enable access through SSO + MFA, and validate cluster integrity (bindings, webhooks, images).
5. **Lessons learned:** add policy to prevent public UI exposure and `cluster-admin` bindings, and ensure version/CVE tracking covers all UIs.

## 10. Implementation checklist

- [ ] No management UI reachable from the internet (ClusterIP + VPN/IP allowlist)
- [ ] SSO/OIDC + MFA enforced; anonymous/skip-login disabled
- [ ] Default admin accounts removed or rotated with strong secrets
- [ ] Backing ServiceAccount bound to least privilege, never `cluster-admin`
- [ ] UIs impersonate the signed-in user so per-user RBAC applies
- [ ] Authenticating reverse proxy in front of UIs lacking strong native auth
- [ ] UI versions current against vendor security advisories
- [ ] Policy blocks LoadBalancer/NodePort on UI namespaces
- [ ] Alerts on external UI access and privileged UI-SA actions
- [ ] IR playbook revokes UI sessions and rotates UI tokens

## 11. References

- Kubernetes documentation — "Web UI (Dashboard)" deployment and access-control guidance
- Argo CD documentation — "User Management", "RBAC", and "Security" (disable local admin, SSO)
- Rancher and Portainer hardening/security documentation
- NSA/CISA Kubernetes Hardening Guidance — authentication, authorization, and network separation
- CIS Kubernetes Benchmark — authorization and exposed-service controls
- OWASP Kubernetes Top 10 — "Overly permissive RBAC" and "Broken authentication"
- MITRE ATT&CK — T1190, T1610, T1613
