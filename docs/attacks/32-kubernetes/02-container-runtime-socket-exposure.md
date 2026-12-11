# Container runtime socket exposure

> **Category:** Kubernetes & container orchestration · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Privileged and hostPath pod abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md), [Container escape (cloud/container view)](../14-cloud-container/05-container-escape.md), [Container escape (kernel mechanics)](../05-os-kernel/07-container-escape.md), [Node compromise and kubelet credential abuse](../32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Admission controller bypass and policy gaps](../32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md)
> **Standards:** CWE-668 Exposure of Resource to Wrong Sphere / CWE-732 Incorrect Permission Assignment / MITRE ATT&CK T1610 Deploy Container, T1611 Escape to Host / OWASP Kubernetes Top 10 K01 Insecure Workload Configurations

## 1. Summary

The container runtime's control socket — `/var/run/docker.sock`, containerd's `/run/containerd/containerd.sock`, or CRI-O's `/var/run/crio/crio.sock` — is an unauthenticated root API for the node. Any process that can write to it can start a new, privileged container with the host filesystem mounted, and so gains root on the node without a kernel bug. Exposure happens when a pod mounts the socket via `hostPath` (common in CI runners, build tools, "Docker-in-Docker" setups and some monitoring agents) or when the socket's file permissions are loose on the host. The control that matters most is never mounting the runtime socket into a workload, enforced by admission policy, and using a socket-free build approach (Kaniko, Buildah, BuildKit rootless) where image builds are needed. This is a specific, high-impact case of [hostPath abuse](../32-kubernetes/01-privileged-and-hostpath-pod-abuse.md).

## 2. How the attack works

A container runtime exposes a local API over a Unix domain socket. The API is powerful by design — it creates, starts and deletes containers and configures their mounts, namespaces and privileges — and it authenticates by nothing more than file-system access to the socket. The socket is owned by root (often group `docker`), so a process that can talk to it acts as the runtime, which acts as root.

- **Socket mounted into a pod.** A workload with a `hostPath` volume of the socket path can issue runtime API calls. It can request a new container that is privileged, mounts the host root at a path, and runs an attacker-controlled command — breaking out of the original container's isolation entirely. This is the classic escape used by CI/CD runners that mount the Docker socket to build images.
- **Docker-in-Docker and build tooling.** Pipelines that build images inside the cluster often mount the socket for convenience; the build job then has node root, and a malicious build definition or dependency inherits it (see supply-chain concerns in [GitOps and Helm supply chain pages](../32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md)).
- **Loose host permissions.** On the node, adding a user to the `docker` group, or a socket with world-writable permissions, is equivalent to passwordless root; this is a node-hardening failure independent of Kubernetes.
- **containerd/CRI-O sockets.** The same applies beyond Docker: the containerd CRI socket and CRI-O socket, and the `ctr`/`crictl` clients, give equivalent node control; dockershim's removal did not remove the risk, only moved the socket.

Why it matters: this is one of the most reliable container escapes because it requires no exploit, only a mount or a permission. It is frequently introduced deliberately for a legitimate reason (building images, mounting for a monitoring sidecar) and then forgotten. The blast radius is the whole node and every tenant on it, plus the node's kubelet credentials.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Workload or user can reach the runtime socket"] --> B["Socket mounted via hostPath or loose node permissions"]
    B --> C["Call runtime API to create a container"]
    C --> D["New container is privileged with host root mounted"]
    D --> E["Execute as root on the node"]
    E --> F["Steal node credentials and reach co-tenants"]
    POL["Admission policy blocks socket hostPath mounts"] -.blocks.-> B
    BUILD["Socket-free builders Kaniko Buildah BuildKit rootless"] -.blocks.-> A
    PERM["Host hardening tight socket permissions no docker group"] -.blocks.-> B
    RUN["Runtime sensor on socket access from a container"] -.detects.-> C
    AUD["Audit alert on socket hostPath in pod spec"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** a pod can mount the runtime socket (admission allows the `hostPath`), or the socket has loose permissions / the identity is in the `docker` group; the attacker controls a process in that pod or a build definition that runs there.
- **Assets at risk / impact:** immediate root on the node, bypassing container isolation, seccomp and the pod's security context; theft of kubelet credentials and all co-located tokens and secrets; use of the node for cryptomining ([cryptojacking](../11-malware-endpoint/11-cryptojacking.md)) or as a pivot into the control plane.
- **Affected environments:** upstream Kubernetes and all managed distributions with Docker, containerd or CRI-O runtimes. CI/CD runners, GitLab/Jenkins/Tekton build pods, and some logging/monitoring agents are the usual carriers. GKE Autopilot blocks hostPath mounts of system paths; standard EKS/AKS/GKE and self-managed nodes do not unless policy is configured.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Policy engine blocks hostPath mounts of runtime socket paths | Prevent | P1 |
| Admission | Pod Security Admission `restricted` (forbids hostPath) | Prevent | P1 |
| Build | Socket-free image builders (Kaniko, Buildah, BuildKit rootless) | Prevent | P1 |
| Node | Tight socket file permissions; no users in `docker` group | Prevent | P1 |
| Workload | Rootless/sandboxed runtime for untrusted build jobs | Prevent | P2 |
| Runtime | Sensor alert on container access to the runtime socket | Detect | P2 |
| Audit | Alert on pod specs referencing socket paths | Detect | P2 |
| Response | Node quarantine and credential-rotation playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every pod mounting a runtime socket:

```bash
kubectl get pods -A -o json | jq -r '.items[] |
  select((.spec.volumes // [])[].hostPath.path
    | test("docker.sock|containerd.sock|crio.sock")?)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

- Inventory CI/CD systems that build images in-cluster and how they build (socket mount, DinD, or socket-free).
- On nodes, check socket ownership and permissions (`ls -l /run/containerd/containerd.sock`, `/var/run/docker.sock`) and who is in the `docker` group.
- Confirm whether Pod Security Admission and a policy engine are enforced.

### Phase 2 — Implement

1. **Block socket mounts by admission.** Add a Kyverno/Gatekeeper rule that rejects any pod with a `hostPath` pointing at a runtime socket, in addition to PSA `restricted` which forbids `hostPath` entirely.

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: { name: disallow-runtime-sockets }
spec:
  validationFailureAction: Enforce
  rules:
  - name: no-socket-mount
    match: { any: [{ resources: { kinds: ["Pod"] } }] }
    validate:
      message: "Mounting the container runtime socket is not allowed"
      foreach:
      - list: "request.object.spec.volumes[]"
        deny:
          conditions:
            any:
            - key: "{{ element.hostPath.path || '' }}"
              operator: AnyIn
              value: ["/var/run/docker.sock","/run/containerd/containerd.sock","/var/run/crio/crio.sock"]
```

2. **Switch image builds to a socket-free builder.** Kaniko, Buildah or rootless BuildKit build images without the daemon socket, as an unprivileged pod.

```yaml
# Kaniko build step (no docker.sock, no privileged)
containers:
- name: build
  image: gcr.io/kaniko-project/executor:latest
  args: ["--dockerfile=Dockerfile","--context=git://example/repo","--destination=registry/app:tag"]
  securityContext: { runAsNonRoot: true, allowPrivilegeEscalation: false }
```

3. **Harden the node.** Keep the socket root-owned and mode `0660`/`0600`, remove interactive users from the `docker` group, and avoid node images that grant broad socket access.
4. **Sandbox untrusted build jobs.** Run them under gVisor (`runsc`) or a dedicated, tainted, short-lived node pool so a build escape does not reach shared nodes.
5. **Remove legacy socket mounts** from monitoring/agent DaemonSets; modern agents read runtime data over the CRI or node stats API without the control socket.

### Phase 3 — Roll out

- **Pilot:** run the admission rule in `Audit` and migrate one build pipeline to a socket-free builder; measure build time and compatibility.
- **Broad:** enforce the rule in new and low-risk namespaces; migrate all pipelines off the socket; remove socket mounts from agents.
- **Enforce:** rule in `Enforce` cluster-wide; node images hardened by default; periodic scan for socket mounts.
- **Compatibility risks:** some tools assume a Docker daemon; Kaniko/Buildah differ in cache and multi-stage behaviour. **Rollback:** scope an exception to the specific namespace and service account while migrating, never a cluster-wide carve-out; keep the old pipeline definition for a fast revert.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Admission rule blocking socket mounts | Platform security | S |
| Migrate CI/CD to socket-free builders | DevOps / build team | M |
| Node socket permission hardening | Platform / infra | S |
| Sandbox untrusted build pods | Platform security | M |
| Remove socket mounts from agents | Observability team | S |
| Runtime and audit detections | SOC / detection engineering | S |

## 7. Verification and testing

- Attempt to create a pod mounting `/var/run/docker.sock` in an enforced namespace and confirm admission rejects it.
- Confirm no running pod mounts a socket path (re-run the Phase 1 `jq` query; expect no results).
- On a sample node, confirm socket permissions are restrictive and no interactive user is in the `docker` group.
- Build a test image with the socket-free builder in CI and confirm the build pod runs non-root without the socket.
- Run a posture scan (kubescape/Polaris) and confirm no "sensitive host mount / docker socket" findings.

## 8. Detection and monitoring

**Log sources:** Kubernetes API audit log (pod specs), runtime security sensor (Falco, Tetragon), node file-access auditing (auditd), cloud container threat detection (GuardDuty, Defender for Containers).

**Key signals:** a container process opening or writing to a runtime socket; a pod spec referencing a socket `hostPath`; a new container created outside the kubelet/API path.

Falco ships a "Launch Sensitive Mount Container" rule; an auditd rule on the containerd socket:

```text
-a always,exit -F arch=b64 -S connect -F path=/run/containerd/containerd.sock -k runtime_socket
```

**Expected false positives:** legitimate node agents that still (wrongly) mount the socket and should be migrated — baseline and track them to zero rather than permanently allowlisting.

## 9. Incident response playbook

1. **Triage:** identify the pod/process that accessed the socket and the node, from runtime and audit logs.
2. **Contain:** cordon the node, delete the offending pod, and revoke the workload's service-account token and any CI credential it held.
3. **Scope:** treat the node as root-compromised; enumerate containers the runtime created, co-located tokens/secrets, and whether kubelet credentials were taken.
4. **Eradicate:** drain and reimage the node; remove any attacker containers and host persistence.
5. **Recover:** rotate all reachable tokens, secrets and node credentials; move the build pipeline to a socket-free builder before reinstating it.
6. **Lessons learned:** add the admission rule, remove remaining socket mounts, and review why the mount was introduced.

## 10. Implementation checklist

- [ ] Inventory of all pods mounting a runtime socket and all in-cluster build methods
- [ ] Admission policy rejects hostPath mounts of docker/containerd/crio sockets
- [ ] Pod Security Admission `restricted` enforced (forbids hostPath)
- [ ] CI/CD image builds migrated to Kaniko/Buildah/rootless BuildKit
- [ ] Node sockets root-owned with tight permissions; no users in `docker` group
- [ ] Untrusted build jobs sandboxed or on isolated node pools
- [ ] Legacy socket mounts removed from monitoring/agent DaemonSets
- [ ] Runtime sensor alerts on container access to the runtime socket
- [ ] Audit alert on socket hostPath in pod specs
- [ ] Node quarantine and credential-rotation playbook documented

## 11. References

- Kubernetes documentation — Container Runtimes, CRI, and dockershim removal
- OWASP Kubernetes Top 10 — K01 Insecure Workload Configurations
- CIS Kubernetes Benchmark — worker node and runtime configuration
- NSA/CISA Kubernetes Hardening Guide
- Kaniko, Buildah and BuildKit (rootless) project documentation
- MITRE ATT&CK for Containers — T1610 Deploy Container, T1611 Escape to Host
