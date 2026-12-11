# Kubernetes certificate and CSR API abuse

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Kubernetes RBAC escalation](../14-cloud-container/12-kubernetes-rbac-escalation.md), [Service account token abuse and automounting](03-service-account-token-abuse-and-automounting.md), [Node compromise and kubelet credential abuse](04-node-compromise-and-kubelet-credential-abuse.md), [etcd compromise and backup exposure](07-etcd-compromise-and-backup-exposure.md), [Certificate validation flaws](../15-cryptography-data/09-certificate-validation-flaws.md), [Certificate mis-issuance and rogue certificates](../25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md)
> **Standards:** CWE-295 Improper Certificate Validation / CWE-269 Improper Privilege Management / MITRE ATT&CK T1649 (Steal or Forge Authentication Certificates), T1098.006 (Account Manipulation: Additional Cloud Roles)

## 1. Summary

Kubernetes authenticates clients by client certificate as well as by token, and the built-in `CertificateSigningRequest` (CSR) API lets principals request certificates that the cluster CA signs. If RBAC lets the wrong principal create and approve CSRs, or if a controller auto-approves broadly, an attacker can mint a client certificate for any identity — including `system:masters` (cluster-admin) or a node identity — without touching an existing credential. Because the cluster CA is trusted by the API server and certificates cannot be revoked (Kubernetes has no CRL/OCSP for client certs), a forged or over-scoped certificate is durable persistence. The controls that matter most are tight RBAC on the `certificatesigningrequests` resource and its `approval` subresource, a signer policy that pins allowed subjects and usages, and short-lived certificates with CA key protection.

## 2. How the attack works

The CSR workflow has two privileged steps: creating a CSR object, and approving it so a signer issues the certificate. Kubernetes trusts the Subject's Common Name (CN) as the username and the Organization (O) fields as groups. So a certificate with `CN=attacker, O=system:masters` authenticates as a cluster-admin.

- **Approve-your-own-CSR escalation.** A principal with `create` on `certificatesigningrequests` plus `update` on `certificatesigningrequests/approval` (and the `approve` permission on the relevant signer) can submit a CSR with a privileged subject and approve it themselves. The signer then issues a client cert with admin group membership.
- **Over-broad auto-approval.** The kubelet-serving/client flow uses the `kubernetes.io/kube-apiserver-client-kubelet` signer with an auto-approving controller. If a custom controller or a misconfigured RBAC auto-approves arbitrary `kubernetes.io/kube-apiserver-client` CSRs, any requester gets a signed client cert for whatever subject they asked for.
- **Node-identity forgery.** A node bootstrap token or a compromised kubelet can request a client cert as `system:node:<name>` in group `system:nodes`. Combined with the NodeRestriction weaknesses, this can be leveraged for broader access (see [Node compromise and kubelet credential abuse](04-node-compromise-and-kubelet-credential-abuse.md)).
- **CA key theft.** If the cluster CA private key leaks (from etcd, a control-plane disk, or a backup — see [etcd compromise and backup exposure](07-etcd-compromise-and-backup-exposure.md)), an attacker signs arbitrary client certs offline, for any identity, with no CSR object and no audit trail, until the CA is rotated.
- **No revocation.** Kubernetes does not check a CRL or OCSP for client certs, so a mis-issued or stolen certificate remains valid until it expires; the only remedy is rotating the CA, which is disruptive.

Why it matters: certificate-based identities bypass token-centric controls (bound tokens, token audit) and cannot be individually revoked, so a single over-scoped issuance is long-lived, admin-equivalent persistence that is easy to miss.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Principal can create CSRs"] --> B["Submit CSR with CN attacker O system:masters"]
    B --> C["Approve own CSR or hit auto-approver"]
    C --> D["Signer issues admin client certificate"]
    D --> E["Authenticate as cluster-admin, no revocation"]
    F["CA private key leaked"] --> G["Sign arbitrary certs offline"]
    G --> E
    R["RBAC: deny approval subresource broadly"] -.blocks.-> C
    S["Signer policy pins allowed CN, O, usages"] -.blocks.-> D
    T["No wildcard auto-approval controllers"] -.blocks.-> C
    U["Protect and rotate CA key"] -.blocks.-> G
    V["Short cert TTL and CA rotation plan"] -.blocks.-> E
    C --> W["Audit: alert on privileged CSR subjects"]
```

## 4. Threat model

- **Preconditions:** RBAC granting `create` on CSRs and `update`/`approve` on the approval subresource/signer to a non-admin; OR an auto-approval controller that is too permissive; OR access to the cluster CA private key.
- **Assets at risk / impact:** forged admin or node identities, durable persistence that survives token rotation, and full cluster control. Loss of authentication integrity cluster-wide.
- **Affected environments:** all clusters use the CSR API and a cluster CA. Self-managed clusters expose the CA key on control-plane nodes/etcd. Managed clusters (EKS, AKS, GKE) hold the CA key on the provider side (reducing key-theft risk) but still expose the CSR API and RBAC, and still trust CN/O for client-cert auth. GKE and EKS use the CSR flow for kubelet bootstrap; custom auto-approvers are a common footgun.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| RBAC | Restrict `create` on CSRs and `approve`/`update` on approval subresource to platform admins | Prevent | P1 |
| Signer | Signer policy pinning allowed CN/O/usages per signer | Prevent | P1 |
| Controller | No wildcard CSR auto-approval; scope kubelet approver to node client signer only | Prevent | P1 |
| Admission | Policy (OPA/Kyverno) rejecting CSRs with privileged O (`system:masters`, `system:nodes`) from non-system requesters | Prevent | P2 |
| Key mgmt | Protect CA private key; HSM/KMS where supported; least access to control plane | Prevent | P1 |
| Lifecycle | Short certificate TTLs; documented CA rotation procedure | Prevent/Respond | P2 |
| Monitoring | Audit alerts on CSR creation/approval with privileged subjects | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List who can create and approve CSRs: `kubectl auth can-i create certificatesigningrequests --as=<subject>` and review bindings for verbs on `certificatesigningrequests` and `certificatesigningrequests/approval`, plus the `approve` verb on `signers`.
- Inventory existing CSRs and issued subjects: `kubectl get csr -o custom-columns=NAME:.metadata.name,SIGNER:.spec.signerName,REQUESTOR:.spec.username,CN:.spec.request`.
- Identify any auto-approving controllers and what signers/subjects they approve.
- Confirm where the cluster CA key lives and who can read it (self-managed: `/etc/kubernetes/pki/ca.key`); confirm disk/etcd encryption from [etcd compromise and backup exposure](07-etcd-compromise-and-backup-exposure.md).
- Review certificate TTLs (API server `--cluster-signing-duration`) and whether any human-issued admin certs are long-lived.

### Phase 2 — Implement

1. **Restrict CSR approval in RBAC.** Grant approval only to the platform-admin group and only for the signers it must handle.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: csr-approver-nodeclient
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests/approval"]
    verbs: ["update"]
  - apiGroups: ["certificates.k8s.io"]
    resources: ["signers"]
    verbs: ["approve"]
    resourceNames: ["kubernetes.io/kube-apiserver-client-kubelet"]
```

2. **Pin a signer policy.** Ensure signers only issue the intended usages and reject privileged subjects. If you run a custom signer, enforce an allowlist of CN/O and `keyUsage: client auth` only; never sign a CSR requesting `O=system:masters` from a non-admin.

3. **Scope the kubelet auto-approver** to the node-client signer and to requests from the `system:bootstrappers` group only. Remove any controller that approves `kubernetes.io/kube-apiserver-client` broadly.

4. **Add admission policy** to reject dangerous CSRs defensively.

```yaml
# Kyverno ClusterPolicy (excerpt): block privileged groups in CSRs from non-system users
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: deny-privileged-csr
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-system-masters-csr
      match:
        any:
          - resources:
              kinds: ["CertificateSigningRequest"]
      validate:
        message: "CSRs for system:masters or system:nodes are not allowed here"
        deny:
          conditions:
            any:
              - key: "{{ request.object.spec.groups }}"
                operator: AnyIn
                value: ["system:masters", "system:nodes"]
```

5. **Protect the CA key.** Restrict read access to the control plane, keep disks/etcd encrypted, and where the distribution supports it, back the signing key with a KMS/HSM. On managed clusters the provider holds the key — keep control-plane access tight.

6. **Shorten certificate lifetimes** and prefer short-lived, bound ServiceAccount tokens for workloads instead of long-lived client certs. Set a modest `--cluster-signing-duration` and avoid issuing multi-year admin certs.

### Phase 3 — Roll out

- **Pilot:** apply the RBAC and admission policy in a non-prod cluster; confirm legitimate kubelet bootstrap and cert-manager flows still work.
- **Broad:** roll the signer/approver scoping and admission policy to all clusters; inventory and re-issue any over-scoped human certs as short-lived.
- **Enforce:** make "no non-admin CSR approval" and "no privileged-subject issuance" conformance checks; schedule CA rotation rehearsals.
- **Compatibility risks:** tightening the auto-approver can stall node joins if scoping is wrong — test bootstrap first. Admission rules may block legitimate automation that mints certs; allowlist those service accounts explicitly. **Rollback:** keep prior RBAC and policy manifests; policies can be set to `Audit`/`DetectionOnly` while tuning.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| RBAC scoping of CSR create/approve | Platform / security | S |
| Signer and auto-approver scoping | Platform operators | M |
| Admission policy for privileged CSRs | Security / platform | S |
| CA key protection and rotation plan | Security / infrastructure | M |
| Cert TTL reduction and audit alerts | Platform / SOC | S |

## 7. Verification and testing

- Confirm a non-admin cannot approve a CSR: `kubectl auth can-i update certificatesigningrequests/approval --as=<non-admin>` returns `no`.
- Authorized test: as a limited service account, submit a CSR requesting `O=system:masters` and confirm admission or the signer rejects it and it is never issued.
- Verify the auto-approver only handles the node-client signer and bootstrapper group (review its RBAC and logs).
- Check issued-cert TTL: decode a freshly issued client cert and confirm `notAfter` matches the configured short duration.
- Confirm CA key permissions (self-managed) are root-only and the file is on an encrypted disk.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (`certificatesigningrequests` create/update and `/approval` subresource), controller-manager logs for the approver, cert-manager logs.

**Key signals:** CSRs whose request subject contains `O=system:masters` or `system:nodes` from non-system requesters; a principal creating and approving its own CSR; a surge of auto-approved client CSRs; approval by an unexpected user.

```json
// Kubernetes audit policy snippet: capture CSR approval at RequestResponse
{
  "level": "RequestResponse",
  "resources": [{
    "group": "certificates.k8s.io",
    "resources": ["certificatesigningrequests", "certificatesigningrequests/approval"]
  }]
}
```

Alert (SIEM pseudo-query): CSR `verb=create` or `/approval verb=update` where the decoded request Organization includes `system:masters`/`system:nodes` and `user.username` is not in the platform-admin allowlist.

**Expected false positives:** kubelet bootstrap CSRs (node client signer), cert-manager/service-mesh issuance, and legitimate admin-issued certs during cluster setup — baseline these requesters and signers.

## 9. Incident response playbook

1. **Triage:** identify the issued certificate's subject (CN/O), signer, requester, and approver from audit logs; determine what access it grants.
2. **Contain:** remove the RBAC that allowed self-approval; disable or re-scope the offending auto-approver; block the requester.
3. **Eradicate:** because client certs cannot be revoked, rotate the affected signing CA (and dependent certs) if a privileged cert was issued or the CA key may be compromised; delete attacker-created objects (bindings, SAs, webhooks).
4. **Recover:** re-issue legitimate certs/tokens, rejoin nodes if node identities were rotated, and validate cluster health.
5. **Lessons learned:** add admission policy for privileged subjects, tighten approver scope, and ensure CSR audit alerting is in place.

## 10. Implementation checklist

- [ ] `create` on CSRs and `approve`/`update` on approval limited to platform admins
- [ ] Signer policy pins allowed CN/O and client-auth usage only
- [ ] No wildcard CSR auto-approvers; kubelet approver scoped to node-client signer and bootstrappers
- [ ] Admission policy rejects `system:masters`/`system:nodes` CSRs from non-system requesters
- [ ] Cluster CA private key access restricted; disks/etcd encrypted
- [ ] CA key backed by KMS/HSM where supported
- [ ] Short certificate TTLs; CA rotation procedure documented and rehearsed
- [ ] Workloads use bound SA tokens rather than long-lived client certs
- [ ] Audit log captures CSR create and approval subresource
- [ ] Alerts on privileged CSR subjects and self-approval

## 11. References

- Kubernetes documentation — "Certificate Signing Requests", "Signer names", and "Certificates and Certificate Signing Requests"
- Kubernetes documentation — "Managing TLS in a Cluster" and "PKI certificates and requirements"
- Kubernetes documentation — "Kubelet TLS bootstrapping"
- CIS Kubernetes Benchmark — certificate and API server authentication controls
- NSA/CISA Kubernetes Hardening Guidance — authentication and certificate management
- MITRE ATT&CK — T1649 (Steal or Forge Authentication Certificates)
