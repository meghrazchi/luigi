# etcd compromise and backup exposure

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Kubernetes secrets exposure](../14-cloud-container/31-kubernetes-secrets-exposure.md), [KMS key policy and encryption misconfiguration](../14-cloud-container/26-kms-key-policy-and-encryption-misconfiguration.md), [Kubernetes API server and kubelet exposure](../14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md), [Node compromise and kubelet credential abuse](04-node-compromise-and-kubelet-credential-abuse.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md)
> **Standards:** CWE-312 Cleartext Storage of Sensitive Information / CWE-306 Missing Authentication / MITRE ATT&CK T1552.007 (Unsecured Credentials: Container API), T1530 (Data from Cloud Storage), T1555 (Credentials from Password Stores)

## 1. Summary

etcd is the single source of truth for a Kubernetes cluster: it holds every object, including Secrets, ServiceAccount tokens, and ConfigMaps. By default those values are stored at rest in etcd without application-layer encryption, so anyone who reads the etcd database — over an unauthenticated client port, from a disk image, or from a snapshot backup — obtains cluster-admin-equivalent material without touching the API server or its RBAC. The controls that matter most are mutual-TLS client authentication on etcd, encryption of Secrets at rest with an external KMS, and treating etcd snapshots as crown-jewel data with their own encryption and access control. Managed clusters (EKS, AKS, GKE) run etcd for you, which removes the client-port exposure but makes at-rest encryption configuration the customer's main lever.

## 2. How the attack works

etcd is a distributed key-value store reached over a gRPC/HTTP API, normally on TCP 2379 (client) and 2380 (peer). Kubernetes writes serialized API objects into it under keys like `/registry/secrets/<namespace>/<name>`. Because RBAC is enforced by the API server and not by etcd, any principal that can talk directly to etcd bypasses RBAC entirely.

- **Unauthenticated or weakly authenticated client port.** Self-managed clusters that start etcd without `--client-cert-auth` and TLS, or that bind it to `0.0.0.0`, allow any host on the network to run `etcdctl get /registry/... --prefix` and read all objects. A compromised pod with host-network access or a flat cluster network (see [Missing east-west segmentation](../14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md)) can reach it.
- **Secrets stored unencrypted.** Even with the client port locked down, a `Secret` sits in the etcd data directory (`/var/lib/etcd`) as base64 — not encrypted — unless an `EncryptionConfiguration` is set on the API server. An attacker who reads the data files from a compromised control-plane node, a stolen disk, or a VM snapshot recovers every secret.
- **Snapshot and backup exposure.** Operators take periodic snapshots with `etcdctl snapshot save` or via a backup operator, then copy them to object storage. A snapshot is a full dump of cluster state; if it lands in a world-readable bucket, an unencrypted backup volume, or a Git repository, it is equivalent to leaking all Secrets at once. See [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md) and [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md).
- **Peer and restore abuse.** An attacker who can add an etcd peer, or who can restore a tampered snapshot, can inject or overwrite objects — for example adding a `cluster-admin` binding or a backdoor ServiceAccount token — and thereby achieve persistence that survives API-server restarts.

Why it matters: a single read of etcd or one leaked snapshot yields every credential in the cluster, so the blast radius is total and often silent — API audit logs do not record a direct etcd read.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker reaches etcd data or client port"] --> B["Read registry keys over 2379"]
    A --> C["Read data dir on node or disk image"]
    A --> D["Obtain snapshot from backup storage"]
    B --> E["Recover Secrets and tokens"]
    C --> E
    D --> E
    E --> F["Mint cluster-admin or impersonate workloads"]
    M["mTLS and client-cert-auth on etcd"] -.blocks.-> B
    N["Bind etcd to localhost or control-plane subnet"] -.blocks.-> B
    O["KMS encryption at rest for Secrets"] -.blocks.-> E
    P["Encrypted backup target with tight IAM"] -.blocks.-> D
    Q["Full-disk encryption on control-plane nodes"] -.blocks.-> C
    B --> R["Detect direct etcd client connections"]
    D --> S["Alert on snapshot download from storage"]
```

## 4. Threat model

- **Preconditions:** direct network path to etcd without mutual TLS, OR read access to a control-plane node disk / VM snapshot, OR access to a snapshot backup artifact; Secrets not encrypted at rest with an external KMS.
- **Assets at risk / impact:** every Kubernetes Secret (DB passwords, cloud credentials, TLS private keys, registry pull secrets), all ServiceAccount tokens, and the ability to tamper with any object. Loss of confidentiality and integrity of the entire cluster and anything those credentials reach.
- **Affected environments:** self-managed clusters (kubeadm, kops, Rancher, bare metal) expose the etcd client/peer ports and data directory directly. Managed control planes (EKS, AKS, GKE) hide etcd from customers but still store Secrets — here the exposure is backup/disk at the provider boundary and, chiefly, whether customer-managed KMS encryption is enabled.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | etcd bound to loopback / control-plane subnet only, firewalled 2379-2380 | Prevent | P1 |
| Auth | Mutual TLS with `--client-cert-auth` and peer cert auth | Prevent | P1 |
| Data | `EncryptionConfiguration` with KMS provider for Secrets (and ConfigMaps) | Prevent | P1 |
| Host | Full-disk encryption on control-plane nodes | Prevent | P2 |
| Backup | Encrypt snapshots; store in access-controlled, versioned, object-locked storage | Prevent | P1 |
| Backup | Separate KMS key and IAM role for snapshot read/write | Prevent | P2 |
| Monitoring | Alert on direct etcd client connections and snapshot downloads | Detect | P2 |
| Response | Rotate all Secrets and SA tokens after suspected etcd exposure | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Determine cluster type. Managed (EKS/AKS/GKE): confirm whether envelope/KMS encryption of Secrets is enabled and which key is used. Self-managed: inventory etcd flags.
- Check etcd listeners: `ss -tlnp | grep -E '2379|2380'` on control-plane nodes; confirm they are not bound to `0.0.0.0` and are firewalled to the control-plane subnet.
- Verify client-cert auth: inspect the etcd process for `--client-cert-auth=true`, `--trusted-ca-file`, `--cert-file`, `--key-file`, and matching peer flags.
- Check at-rest encryption: on self-managed, look for `--encryption-provider-config` on `kube-apiserver`; read the config and confirm a `kms` (not only `aesgcm`/`identity`) provider is first in the list.
- Audit snapshot handling: where snapshots are written, whether they are encrypted, who can read the bucket/share, and whether access is logged.
- Confirm control-plane node disks (and any snapshot volumes) are encrypted.

### Phase 2 — Implement

1. **Lock down the etcd client/peer ports (self-managed).** Enable mutual TLS and restrict listeners.

```yaml
# etcd static pod / flags (excerpt) — enforce client and peer cert auth
--listen-client-urls=https://127.0.0.1:2379,https://10.0.0.10:2379
--advertise-client-urls=https://10.0.0.10:2379
--client-cert-auth=true
--trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
--cert-file=/etc/kubernetes/pki/etcd/server.crt
--key-file=/etc/kubernetes/pki/etcd/server.key
--peer-client-cert-auth=true
--peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
```

2. **Firewall the ports** so only control-plane nodes reach 2379/2380 (security group, host firewall, or NetworkPolicy if etcd runs as a pod). No worker or application subnet should reach etcd.

3. **Encrypt Secrets at rest with a KMS provider.** Prefer the KMS v2 provider so data-encryption keys are wrapped by an external key (cloud KMS or HashiCorp Vault via a KMS plugin). See [KMS key policy and encryption misconfiguration](../14-cloud-container/26-kms-key-policy-and-encryption-misconfiguration.md).

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets", "configmaps"]
    providers:
      - kms:
          apiVersion: v2
          name: cluster-kms
          endpoint: unix:///var/run/kmsplugin/socket.sock
      - identity: {}   # read legacy plaintext during migration only
```

4. **Re-encrypt existing objects** after enabling encryption (otherwise old writes stay plaintext): `kubectl get secrets --all-namespaces -o json | kubectl replace -f -`.

5. **Enable managed KMS encryption (managed clusters).**
   - EKS: enable envelope encryption with a customer-managed KMS key (`--encryption-config` at or after cluster creation).
   - GKE: enable Application-layer Secrets Encryption with a Cloud KMS key.
   - AKS: enable KMS etcd encryption backed by Azure Key Vault.

6. **Harden snapshots.** Encrypt at creation, write to storage with object lock/versioning and a dedicated restricted IAM role, and never commit snapshots to source control.

```bash
# Take an authenticated snapshot, then encrypt before upload
ETCDCTL_API=3 etcdctl --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  snapshot save /secure/etcd-$(date +%F).db
# Upload to encrypted, versioned, access-logged object storage (SSE-KMS)
```

7. **Encrypt control-plane node disks** (and backup volumes) with cloud disk encryption or LUKS so a stolen disk or VM snapshot does not reveal `/var/lib/etcd`.

### Phase 3 — Roll out

- **Pilot:** enable KMS encryption on a non-production cluster; confirm API server stays healthy and the KMS plugin is reachable (a down KMS blocks reads/writes). Rehearse snapshot restore.
- **Broad:** apply the EncryptionConfiguration and etcd TLS flags across clusters via your provisioning tool; migrate snapshot storage to encrypted, locked buckets.
- **Enforce:** make KMS-backed encryption and private etcd a conformance check that fails provisioning. Rotate KMS keys on a schedule.
- **Compatibility risks:** a KMS outage makes Secrets unreadable — size KMS availability and request limits, and keep the `identity` provider only until migration completes. Changing etcd TLS requires a rolling control-plane restart. **Rollback:** keep the previous EncryptionConfiguration and etcd manifest; the `identity` provider allows reading older plaintext during cutover.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| etcd mTLS and port lockdown | Platform / cluster operators | M |
| KMS-backed Secret encryption | Platform / security | M |
| Snapshot encryption and storage hardening | Platform / backup team | M |
| Disk encryption on control plane | Infrastructure | S |
| Detection and alerting | SOC / detection engineering | S |

## 7. Verification and testing

- Confirm encryption actually applied: read the raw value from etcd and verify it is not plaintext.

```bash
ETCDCTL_API=3 etcdctl --endpoints=https://127.0.0.1:2379 \
  --cacert=.../ca.crt --cert=.../server.crt --key=.../server.key \
  get /registry/secrets/default/test-secret | hexdump -C | head
# Expect a provider prefix like k8s:enc:kms:v2:cluster-kms, not readable text
```

- Verify the client port rejects anonymous/non-mTLS connections (authorized test): a plain `curl https://<node>:2379/health` without a client cert should fail the handshake.
- Confirm firewall rules: from a worker/app node, a connection to a control-plane node on 2379 should be refused.
- Managed clusters: confirm the KMS key ID is bound (EKS `aws eks describe-cluster` encryptionConfig; GKE databaseEncryption state `ENCRYPTED`; AKS KMS profile enabled).
- Restore test: restore a snapshot into an isolated cluster and confirm it works and that the snapshot file at rest is encrypted.

## 8. Detection and monitoring

**Log sources:** etcd server logs (client connection peers), host network flow logs for 2379/2380, cloud storage access logs for the snapshot bucket, KMS decrypt call logs, API audit log for `EncryptionConfiguration` and KMS-plugin pod changes.

**Key signals:** direct etcd client connections from unexpected source IPs; snapshot objects downloaded by an unusual principal; a spike or absence of KMS `Decrypt` calls from the API server; creation of new etcd peers.

```spl
index=cloud sourcetype=storage_access_log bucket="etcd-snapshots"
| where operation="GET" OR operation="GetObject"
| stats count values(key) AS objects BY principal src_ip
| where NOT principal IN ("backup-operator-role")
| sort - count
```

**Expected false positives:** backup jobs reading snapshots on schedule, legitimate restore drills, and monitoring probes hitting etcd health — baseline these principals and source IPs.

## 9. Incident response playbook

1. **Triage:** determine the exposure path (open client port, leaked snapshot, stolen disk) and what etcd data was reachable. Treat any direct etcd read or snapshot leak as full Secret compromise.
2. **Contain:** block the network path (firewall 2379/2380), revoke access to the snapshot storage, and isolate the affected control-plane node.
3. **Eradicate:** rotate every Secret and credential stored in the cluster — DB passwords, cloud keys, TLS private keys, registry pull secrets — and rotate/revoke all ServiceAccount tokens (bound tokens shorten this window). Rotate the KMS key.
4. **Recover:** re-issue credentials to workloads, re-enable traffic, and verify no backdoor objects were injected (unexpected ClusterRoleBindings, SA tokens, webhooks).
5. **Lessons learned:** enable KMS encryption if it was off, lock down etcd and snapshot storage, and add the direct-etcd-connection detection.

## 10. Implementation checklist

- [ ] etcd client/peer ports bound to control-plane only and firewalled
- [ ] `--client-cert-auth=true` and peer cert auth enabled (self-managed)
- [ ] Secrets encrypted at rest via a KMS v2 provider (or managed KMS on EKS/AKS/GKE)
- [ ] Existing Secrets re-encrypted after enabling encryption
- [ ] Control-plane node disks and backup volumes encrypted
- [ ] Snapshots encrypted at creation and stored with object lock + restricted IAM
- [ ] Snapshots never written to source control or public storage
- [ ] KMS availability and rotation planned; `identity` fallback removed post-migration
- [ ] Alerts on direct etcd connections and snapshot downloads
- [ ] Restore drill validated on an isolated cluster
- [ ] IR playbook rotates all Secrets and SA tokens on suspected exposure

## 11. References

- Kubernetes documentation — "Encrypting Confidential Data at Rest" and "Using a KMS provider for data encryption"
- Kubernetes documentation — "Operating etcd clusters for Kubernetes" (TLS and security)
- CIS Kubernetes Benchmark — etcd section (2.x) and API server encryption-provider controls
- NSA/CISA Kubernetes Hardening Guidance — secrets and etcd protection
- AWS EKS, Azure AKS, and Google GKE documentation — Secrets encryption with KMS / Key Vault / Cloud KMS
- MITRE ATT&CK — T1552.007, T1530, T1555
