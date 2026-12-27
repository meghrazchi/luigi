# Self-hosted CI runner compromise

> **Category:** Software supply chain & CI/CD · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [CI cache and cross-workflow artifact poisoning](../23-supply-chain-cicd/14-ci-cache-and-cross-workflow-artifact-poisoning.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Container runtime socket exposure](../32-kubernetes/02-container-runtime-socket-exposure.md)
> **Standards:** CWE-668 / MITRE ATT&CK T1195.002 / T1552 / OWASP Top 10 CI/CD Security Risks CICD-SEC-5 Insufficient PBAC (Pipeline-Based Access Controls) and CICD-SEC-7 Insecure System Configuration

## 1. Summary

Self-hosted CI runners are machines an organization operates to run pipeline jobs, often inside the corporate network or a cloud account with an attached identity. Any job that lands on a runner executes arbitrary code there by design. If runners are persistent, shared between trust levels, or placed on networks with broad reach, one malicious or compromised job can leave a backdoor for later jobs, read other projects' secrets, or pivot into internal systems and the cloud account. The control that matters most is ephemeral, single-job runners isolated per trust level, with no standing credentials and restricted egress.

## 2. How the attack works

A runner agent polls the CI service, receives a job, and executes its steps as a local user. Code reaches a runner through any path that lets someone run a job: pull requests from forks on public repositories, a compromised developer account, a poisoned dependency or action, or workflow injection.

In depth:
- **Persistence across jobs.** A non-ephemeral runner keeps its filesystem, tool caches, Docker images and background processes between jobs. A malicious job can replace a cached toolchain, modify the runner's hooks or environment files, or leave a process running that observes later jobs and their secrets.
- **Shared runners across trust levels.** A runner group shared by public and private repositories, or by untrusted PR jobs and release jobs, lets low-trust code reach high-trust jobs on the same host.
- **Host-level privileges.** Runners that run as root, have the Docker socket mounted, or run privileged containers give a job control of the host and of other containers.
- **Network and identity reach.** Runners placed on flat internal networks can reach internal services; runners in a cloud account can read instance metadata credentials with whatever IAM role the host has.
- **Runner registration abuse.** Leaked registration tokens or weakly scoped runner tokens let an attacker register a rogue runner that receives jobs, and therefore secrets, intended for legitimate runners.

Public research in 2023 and 2024 (for example on misconfigured self-hosted runners in major open-source projects) showed that a single fork pull request could gain persistent access to runners with release and cloud privileges. Platform documentation for GitHub, GitLab and Azure DevOps warns against using self-hosted runners with public repositories.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Untrusted job reaches runner - fork PR, injected step"] --> B["Code runs on runner host"]
    B --> C["Persistence in tool cache or runner process"]
    C --> D["Later privileged job observed - secrets stolen"]
    B --> E["Pivot to internal network or cloud metadata"]
    P1["Ephemeral single-job runners"] -.blocks.-> C
    P2["Runner groups per trust level, no public repos"] -.blocks.-> A
    P3["Egress allowlist and IMDS hop limit or block"] -.blocks.-> E
    P4["Non-root, no Docker socket, isolated VM or pod"] -.blocks.-> B
    DT["Runner EDR, registration and egress alerts"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** someone outside the high-trust group can schedule a job on the runner; the runner is reused between jobs or shared across trust levels; it has network or cloud reach beyond what jobs need.
- **Assets at risk / impact:** secrets of every job that runs on the host, release artifacts and caches, the cloud identity attached to the runner, internal services reachable from its network.
- **Affected environments:** GitHub Actions self-hosted runners and Actions Runner Controller (ARC), GitLab runners (shell, Docker and Kubernetes executors), Azure Pipelines self-hosted agents, Jenkins agents, Buildkite agents.

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| Lifecycle | Ephemeral runners destroyed after one job (ARC, `--ephemeral`, autoscaled VMs) | Prevent | P1 |
| Assignment | Runner groups restricted to specific repos and workflows; never for public repos | Prevent | P1 |
| Host | Run as non-root; no Docker socket; isolate jobs in VMs or sandboxed pods | Prevent | P1 |
| Network | Egress allowlist; no route to sensitive internal ranges | Prevent | P1 |
| Identity | No standing cloud credentials; block or limit instance metadata; use OIDC per job | Prevent | P1 |
| Registration | Short-lived registration tokens; alert on new runner registration | Detect | P2 |
| Image | Hardened, versioned runner images rebuilt regularly | Prevent | P2 |
| Monitoring | EDR or runtime sensor on runner hosts; ship runner logs centrally | Detect | P2 |
| Response | Runbook to drain, deregister and rebuild runners | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all self-hosted runners and agents: platform, executor type, host OS, whether ephemeral, runner group, repositories allowed, network location, attached cloud role.
- Flag runners attached to public repositories or used by fork PR jobs.
- Check host configuration: runner user, sudo rights, Docker socket access, privileged containers, shared caches.
- Test from a benign job whether the runner can reach instance metadata, internal ranges and the internet.

### Phase 2 — Implement

1. **Make runners ephemeral.** Use Actions Runner Controller with ephemeral runner scale sets, or register VM runners with `--ephemeral` and an autoscaler that destroys the VM after the job. For GitLab use autoscaling executors with one job per instance.
2. **Separate trust levels.** Create runner groups per trust tier (for example `release`, `internal-ci`), restrict each to selected repositories and, where supported, selected workflows, and disable "allow public repositories".
3. **Harden the job environment.** Run the agent as an unprivileged user, avoid mounting the host Docker socket (use rootless builders or isolated VM-level builds), and run Kubernetes-based runners under the restricted Pod Security Standard where possible:

```yaml
# ARC runner scale set values (excerpt)
template:
  spec:
    securityContext:
      runAsNonRoot: true
      seccompProfile: { type: RuntimeDefault }
    containers:
      - name: runner
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: { drop: ["ALL"] }
    automountServiceAccountToken: false
```

4. **Restrict the network.** Place runners in a dedicated subnet or namespace with an egress allowlist (CI service, package mirrors, registries) and a NetworkPolicy that denies cluster-internal and metadata traffic:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: runner-egress, namespace: arc-runners }
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.169.254/32"]
      ports: [{ port: 443, protocol: TCP }]
```

5. **Remove standing identity.** Do not attach broad instance roles; require IMDSv2 with hop limit 1 on VM runners; give jobs short-lived OIDC credentials scoped to the repository and environment (see [CI/CD OIDC trust misconfiguration](../14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md)).
6. **Control registration.** Generate registration tokens just in time from automation, never store them in repositories, and restrict who can add runners at organization level.

### Phase 3 — Roll out

- **Pilot:** move release and deploy workloads to ephemeral, isolated runner groups first.
- **Broad:** migrate remaining persistent runners; remove self-hosted runners from public repositories entirely.
- **Enforce:** organization policy that only listed runner groups exist, each with explicit repository lists.
- **Compatibility risks:** slower builds without warm caches (use a read-only, controlled cache or mirror instead); jobs that relied on Docker socket access. **Rollback:** keep a persistent runner pool only for trusted internal repositories while fixing builds, with a removal date.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Runner inventory and exposure review | Platform engineering | S |
| Ephemeral runner platform (ARC or autoscaler) | Platform / SRE | L |
| Runner groups and repository restrictions | SCM administrators | S |
| Network and identity isolation | Cloud and network engineering | M |
| Runner monitoring and EDR | Security operations | M |

## 7. Verification and testing

- **Ephemerality:** run two consecutive benign jobs that write and then look for a marker file; the second job must not see it.
- **Group policy:** a workflow in a non-listed repository targeting a restricted group stays queued or fails with a policy error.
- **Network:** from a benign job, connections to `169.254.169.254`, internal ranges and non-allowlisted domains fail.
- **Privilege:** the job runs as a non-root user with no Docker socket available (`id`, socket presence check in a test job).
- **Stand-in:** run a Gitea Actions runner in kind with the NetworkPolicy above and confirm the same results.

## 8. Detection and monitoring

**Log sources:** CI audit log (runner registration, group changes), runner diagnostic logs, host EDR or Falco events, VPC flow or egress proxy logs, cloud audit logs for the runner identity.

**Key signals:**
- New runner registrations or group membership changes outside automation.
- Processes that persist after a job ends on a runner host.
- Runner identity calling cloud APIs outside its normal set; metadata endpoint access from job processes.

```yaml
# Falco rule: outbound connection to cloud metadata from CI runner pods
- rule: CI Runner Contacts Cloud Metadata
  desc: Runner job process connects to the instance metadata endpoint
  condition: >
    outbound and fd.sip = "169.254.169.254"
    and k8s.ns.name = "arc-runners"
  output: "Runner pod reached metadata (pod=%k8s.pod.name proc=%proc.cmdline)"
  priority: WARNING
  tags: [ci, runner, credential_access]
```

**Expected false positives:** legitimate cloud SDK credential lookups on runners that are still migrating to OIDC; autoscaler registration bursts.

## 9. Incident response playbook

1. **Triage:** identify the job and repository that introduced code, the runners it touched, and every later job that ran on them.
2. **Contain:** drain and deregister affected runners, revoke registration tokens, and isolate hosts for forensics.
3. **Eradicate:** destroy and rebuild runners from a known-good image; rotate secrets of every job that ran on affected hosts and the runner's cloud identity.
4. **Recover:** verify artifacts built on affected runners against provenance, rebuild releases on clean ephemeral runners, and restore service.
5. **Lessons learned:** move remaining persistent runners to ephemeral, tighten group assignments and egress rules.

## 10. Implementation checklist

- [ ] Inventory of all self-hosted runners and agents
- [ ] No self-hosted runners attached to public repositories
- [ ] Runners ephemeral, one job per instance
- [ ] Runner groups per trust level with explicit repository lists
- [ ] Runner runs as non-root without Docker socket access
- [ ] Egress allowlist; internal and metadata ranges blocked
- [ ] No standing cloud credentials; jobs use scoped OIDC
- [ ] Registration tokens issued just in time; registrations alerted
- [ ] Runner hosts monitored by EDR or runtime sensor
- [ ] Drain-and-rebuild runbook tested

## 11. References

- GitHub Docs — Security hardening for GitHub Actions (hardening for self-hosted runners)
- GitHub Docs — Actions Runner Controller and ephemeral runners
- GitLab Docs — Security for self-managed runners
- Microsoft Learn — Azure Pipelines agent security
- OWASP Top 10 CI/CD Security Risks — CICD-SEC-5 Insufficient PBAC; CICD-SEC-7 Insecure System Configuration
- Kubernetes documentation — Pod Security Standards and Network Policies
