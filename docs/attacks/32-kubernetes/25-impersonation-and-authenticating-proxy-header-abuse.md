# Impersonation and authenticating proxy header abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Kubernetes dashboard and management UI exposure](../32-kubernetes/09-kubernetes-dashboard-and-management-ui-exposure.md), [Operator and controller over-privilege](../32-kubernetes/15-operator-and-controller-over-privilege.md), [Kubeconfig and cluster credential sprawl](../32-kubernetes/24-kubeconfig-and-cluster-credential-sprawl.md), [API aggregation and extension API server abuse](../32-kubernetes/27-api-aggregation-and-extension-api-server-abuse.md), [Kubernetes audit logging gaps](../32-kubernetes/22-kubernetes-audit-logging-gaps.md)
> **Standards:** CWE-269 Improper Privilege Management / CWE-290 Authentication Bypass by Spoofing / MITRE ATT&CK T1078 Valid Accounts / OWASP Kubernetes Top 10 K03 Overly Permissive RBAC, K06 Broken Authentication Mechanisms

## 1. Summary

Kubernetes lets an authenticated client act as another user or group through impersonation headers, and lets a trusted front proxy assert the identity of a user through request headers. Both are legitimate features used by dashboards, multi-cluster managers and access brokers. Both also mean that whoever holds the `impersonate` permission, or whoever can send requests with the proxy's client certificate, can become any identity, including `system:masters`. The control that matters most is treating `impersonate` as equivalent to the highest identity it can reach: grant it only to specific brokers, restricted with `resourceNames` to specific users and groups, and lock request-header authentication to a dedicated CA and allowed proxy names.

## 2. How the attack works

The API server supports two related mechanisms.

**User impersonation.** A client sends `Impersonate-User`, `Impersonate-Group`, `Impersonate-Uid` and `Impersonate-Extra-*` headers (or `kubectl --as` / `--as-group`). The API server checks that the caller has the `impersonate` verb on the `users`, `groups`, `uids` or `userextras` resources, then authorizes the request as the impersonated identity.

**Request-header (authenticating proxy) authentication.** The API server can be configured with `--requestheader-client-ca-file`, `--requestheader-allowed-names`, `--requestheader-username-headers` (typically `X-Remote-User`), `--requestheader-group-headers` and `--requestheader-extra-headers-prefix`. A client presenting a certificate signed by that CA, and with an allowed common name, may assert any username and groups in those headers. The same mechanism is how the API server passes identity to aggregated API servers (front-proxy).

In depth:
- **Over-broad impersonation grants.** A ClusterRole with `verbs: ["impersonate"]` on `users` and `groups` without `resourceNames` lets the holder impersonate `system:masters` or `system:admin`, bypassing RBAC entirely. Tools and charts sometimes grant this to make "view as" features work.
- **Compromised access brokers.** Dashboards, cluster managers and access proxies hold the impersonate permission for everyone. A vulnerability or weak authentication in the broker turns into full cluster control (see [dashboard exposure](../32-kubernetes/09-kubernetes-dashboard-and-management-ui-exposure.md)).
- **Header passthrough.** An HTTP proxy or ingress in front of the API server or a broker that forwards client-supplied `Impersonate-*` or `X-Remote-*` headers lets end users choose their own identity.
- **Front-proxy CA misuse.** If `--requestheader-allowed-names` is empty, any certificate from the request-header CA is accepted as a proxy. If that CA is shared with the cluster CA or used to issue other client certificates, unrelated clients can assert identities.
- **Aggregated servers trusting headers.** Extension API servers that accept `X-Remote-User` without verifying the front-proxy client certificate trust anyone who can reach them directly (see [API aggregation and extension API server abuse](../32-kubernetes/27-api-aggregation-and-extension-api-server-abuse.md)).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls broker, proxy or identity with impersonate"] --> B["Sends request asserting privileged user or group"]
    B --> C["API server authorizes as impersonated identity"]
    C --> D["Cluster-admin actions"]
    P1["impersonate restricted by resourceNames"] -.blocks.-> C
    P2["Dedicated request-header CA and allowed names"] -.blocks.-> B
    P3["Proxies strip client-supplied identity headers"] -.blocks.-> B
    P4["Brokers isolated, patched and strongly authenticated"] -.blocks.-> A
    D1["Audit alert on impersonation of privileged identities"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** an identity holds unrestricted `impersonate`; or request-header authentication accepts any certificate from a shared CA; or a proxy forwards identity headers from clients; and the attacker controls one of these.
- **Assets at risk / impact:** full cluster control, bypass of RBAC and admission policies that key on user or group, misleading audit trails where actions appear to come from another user.
- **Affected environments:** clusters with dashboards, Rancher-style managers, access brokers (for example Teleport, Pinniped, kube-oidc-proxy), multi-cluster tooling, and any aggregated API server.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | `impersonate` granted only to named brokers, restricted with `resourceNames` | Prevent | P1 |
| RBAC | Never allow impersonation of `system:masters` or other admin groups | Prevent | P1 |
| API server | Dedicated request-header CA, not shared with the cluster CA | Prevent | P1 |
| API server | `--requestheader-allowed-names` set to the exact proxy CN | Prevent | P1 |
| Proxy | Strip client-supplied `Impersonate-*` and `X-Remote-*` headers at every hop | Prevent | P1 |
| Brokers | Strong authentication, patching and network isolation for brokers | Prevent | P2 |
| Admission | Policy blocking new RBAC rules that grant `impersonate` without review | Prevent | P2 |
| Monitoring | Audit alerts on impersonation, especially of privileged identities | Detect | P1 |
| Response | Remove impersonate grants and rotate proxy certificates | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List roles granting `impersonate` and who is bound to them:

```bash
kubectl get clusterroles,roles -A -o json | jq -r '
  .items[] | select(any(.rules[]?; (.verbs // []) | index("impersonate") or index("*")))
  | "\(.kind)/\(.metadata.namespace // "-")/\(.metadata.name)"'
```

- Read-only review of API server `--requestheader-*` flags and whether the request-header CA differs from `--client-ca-file`.
- Map every proxy, ingress and broker in front of the API server or aggregated servers and check header handling.
- Query the audit log for requests that carry an `impersonatedUser` field.

### Phase 2 — Implement

1. **Restrict impersonation** to the identities a broker legitimately needs:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: broker-impersonate-developers
rules:
- apiGroups: [""]
  resources: ["groups"]
  verbs: ["impersonate"]
  resourceNames: ["team-a-developers", "team-b-developers"]
- apiGroups: [""]
  resources: ["users"]
  verbs: ["impersonate"]
  resourceNames: ["svc-reporting"]
```

2. **Remove wildcards.** Replace roles with `verbs: ["*"]` on core resources, which include `impersonate`.
3. **Harden request-header authentication.** Use a separate front-proxy CA (kubeadm creates `front-proxy-ca` by default), set `--requestheader-allowed-names=front-proxy-client`, and protect the front-proxy key like the cluster CA.
4. **Strip headers at the edge.** Configure every reverse proxy to drop incoming `Impersonate-*`, `X-Remote-User`, `X-Remote-Group` and `X-Remote-Extra-*` headers before setting its own.
5. **Guard RBAC changes** with an admission policy (Kyverno, Gatekeeper or a ValidatingAdmissionPolicy) that denies new `impersonate` rules unless the role carries an approved label.
6. **Harden brokers:** SSO with MFA, current versions, network policy limiting who can reach them.

### Phase 3 — Roll out

- **Pilot:** restrict one broker's impersonation scope in staging and verify its user features.
- **Broad:** apply to all clusters; enable the admission policy in audit mode, then enforce.
- **Enforce:** alert on any impersonation of privileged groups.
- **Compatibility risks:** brokers that need to impersonate arbitrary groups (dynamic SSO groups) may need a group prefix convention instead of a fixed list. **Rollback:** reapply the previous ClusterRole from Git.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Impersonate grant inventory | Platform security | S |
| RBAC restriction with `resourceNames` | Platform team | S |
| Request-header CA and allowed names review | Platform team | S |
| Proxy header stripping | Network / platform | S |
| Admission policy for RBAC changes | Platform security | M |
| Audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- `kubectl auth can-i impersonate groups/system:masters --as=system:serviceaccount:<ns>:<broker-sa>` returns `no`.
- A request through each proxy with a client-supplied `Impersonate-User` header arrives at the API server without it (check audit log in staging).
- A client certificate signed by the cluster CA (not the front-proxy CA) cannot authenticate with `X-Remote-User`.
- The admission policy rejects a test ClusterRole granting unrestricted `impersonate`.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (`impersonatedUser.username`, `impersonatedUser.groups`, `user.username`), RBAC change events, broker logs.

**Key signals:** impersonation of `system:masters`, `system:admin` or cluster-admin-bound users; impersonation by an identity not on the broker list; new roles or bindings granting `impersonate`.

```kql
kube_audit   // placeholder table
| where isnotempty(impersonatedUser_username)
| extend privileged = impersonatedUser_groups has "system:masters"
    or impersonatedUser_username in ("system:admin", "kubernetes-admin")
| where privileged or user_username !in ("system:serviceaccount:access:broker")
| project TimeGenerated, user_username, impersonatedUser_username, impersonatedUser_groups, verb, objectRef_resource, sourceIPs
```

**Expected false positives:** administrators using `kubectl --as` for troubleshooting with an approved role, and brokers during onboarding of new groups.

## 9. Incident response playbook

1. **Triage:** from the audit log, list impersonated requests, the real caller and the resources touched.
2. **Contain:** remove the impersonate binding or take the broker offline; restrict API endpoint access.
3. **Eradicate:** remove RBAC, workloads and webhooks created under impersonated identities; rotate the front-proxy CA if its key may be exposed.
4. **Recover:** rotate Secrets read during the window; restore the broker from a known-good version with restricted RBAC.
5. **Lessons learned:** add the abused path to the admission policy and audit alerts.

## 10. Implementation checklist

- [ ] All `impersonate` grants inventoried
- [ ] Impersonation restricted with `resourceNames`; no privileged groups reachable
- [ ] No wildcard verbs on core resources
- [ ] Dedicated front-proxy CA with exact `--requestheader-allowed-names`
- [ ] Proxies strip client-supplied identity headers
- [ ] Brokers use SSO with MFA and are network isolated
- [ ] Admission policy guards new `impersonate` rules
- [ ] Audit alerts on privileged impersonation

## 11. References

- Kubernetes documentation — Authenticating: User impersonation and Authenticating Proxy
- Kubernetes documentation — Configure the Aggregation Layer (front-proxy and request-header flags)
- Kubernetes documentation — Role Based Access Control Good Practices (impersonate verb as a privilege escalation risk)
- CIS Kubernetes Benchmark — RBAC and Service Accounts section
- OWASP Kubernetes Top 10 — K03 Overly Permissive RBAC
