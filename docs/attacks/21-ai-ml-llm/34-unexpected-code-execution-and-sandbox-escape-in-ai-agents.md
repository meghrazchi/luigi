# Unexpected code execution and sandbox escape in AI agents

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Tool misuse and tool-argument injection](../21-ai-ml-llm/32-tool-misuse-and-tool-argument-injection.md), [Agent configuration and instruction-file tampering](../21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md), [Container escape](../14-cloud-container/05-container-escape.md), [VM escape](../26-virtualization/01-vm-escape.md)
> **Standards:** CWE-94 / CWE-95 / CWE-653 / MITRE ATLAS AML.T0050, AML.T0105 / OWASP Top 10 for Agentic Applications 2026 ASI05 Unexpected Code Execution (RCE) / OWASP Top 10 for LLM Applications 2025 LLM05 Improper Output Handling

## 1. Summary

Unexpected code execution in AI agents happens when model-generated or model-selected code, commands or configuration runs on a host with more reach than intended: an interpreter tool without isolation, a framework that evaluates model output, a coding agent that executes in the developer's own shell, or a sandbox that the code can break out of. Because the code is written by a model that untrusted content can steer, any such path is effectively remote code execution for whoever controls that content. The control that matters most is to run all agent-executed code in a disposable, strongly isolated sandbox (microVM or gVisor-class container) with no credentials, no host mounts and default-deny network egress, and to never evaluate model output in the application's own process.

## 2. How the attack works

Many agent capabilities are "write code, then run it": data analysis, charting, spreadsheet automation, test running, build fixing and general-purpose computer use. [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md) introduces code sinks in general; this plan covers execution environments for agents and how they fail.

In depth:
- **In-process evaluation.** Frameworks and applications that pass model output to `eval`, `exec` or a template engine run it with the application's privileges. Public examples include CVE-2023-29374 (LangChain LLMMathChain executing Python through `exec`) and CVE-2024-5565 (Vanna, where prompt injection altered generated visualisation code into arbitrary Python).
- **Agent on the developer's host.** Coding agents run shell commands in the developer's environment, with SSH keys, cloud sessions and source-control tokens available. When approval is skipped or forged, a steered agent executes commands directly; CVE-2025-53773 (GitHub Copilot and Visual Studio command injection) is one example of this reaching local code execution.
- **Configuration as execution.** Writing a configuration file that the host later executes, such as an MCP server entry or task runner definition, is code execution by another name. CVE-2025-54135 (Cursor, creating MCP configuration without approval) and CVE-2025-54136 (modifying an already-trusted MCP configuration) are examples; see [Agent configuration and instruction-file tampering](../21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md).
- **Weak sandboxes.** Plain containers sharing the host kernel, privileged containers, mounted Docker sockets, host filesystem mounts or reused sandboxes give generated code a path to the host or to other users' data (MITRE ATLAS AML.T0105 Escape to Host; [Container escape](../14-cloud-container/05-container-escape.md)).
- **Network and metadata reach.** Sandboxes with open egress or access to the cloud instance metadata service let code download tools, exfiltrate data or obtain the host role's credentials.
- **Dependency installation.** Agents that install packages on request can pull malicious or hallucinated packages and run their install scripts (see [Hallucinated package names](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md)).
- **Persistence through the workspace.** Code that writes to a shared workspace, git hooks or startup files survives the session and runs again later.

Why it matters: OWASP lists Unexpected Code Execution (RCE) fifth in its agentic Top 10. The impact is full compromise of whatever the code can reach, and the trigger can be a document, web page or issue the agent reads. Severity is Critical because exploitation is often a single step once untrusted content reaches an agent with an unsandboxed interpreter.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Untrusted content steers agent"] --> B["Model writes code or command"]
    B --> C["Code runs in interpreter or shell"]
    C --> D["Reaches host, credentials or network"]
    D --> E["Host compromise, data theft or persistence"]
    N["Never eval model output in app process"] -.blocks.-> C
    S["Disposable microVM or gVisor sandbox"] -.blocks.-> D
    K["No credentials, mounts or metadata in sandbox"] -.blocks.-> D
    G["Default-deny egress with allowlist"] -.blocks.-> E
    C --> L["Sandbox process and network telemetry"]
    L --> AL["Alerts on escape indicators and egress"]
```

## 4. Threat model

- **Preconditions:** an agent can execute code or commands, or write files the host executes; the execution environment shares a kernel, filesystem, network or credentials with something valuable; untrusted content or users can influence the agent.
- **Assets at risk / impact:** the application server, developer workstations, build and inference hosts, cloud credentials from metadata services, other tenants' sandboxes and data, and source code. Impact is remote code execution, lateral movement and persistence.
- **Affected environments:** code interpreter features in chat products, data-analysis agents, coding agents in IDEs and CI, computer-use agents, notebook assistants, agent frameworks with Python or shell tools, and low-code platforms with "run script" steps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | No `eval`, `exec` or template rendering of model output in the application process | Prevent | P1 |
| Isolation | Execute in disposable microVMs (for example Firecracker) or gVisor-class sandboxes, one per session | Prevent | P1 |
| Isolation | Non-root user, read-only root filesystem, dropped capabilities, seccomp profile, no privileged mode | Prevent | P1 |
| Secrets | No credentials, host mounts, Docker socket or metadata service reachable from the sandbox | Prevent | P1 |
| Network | Default-deny egress; allowlist package mirrors through a proxy | Prevent | P1 |
| Limits | CPU, memory, process, disk and wall-clock limits; kill on timeout | Prevent | P2 |
| Coding agents | Run in dev containers or remote sandboxes, not the developer's host session | Prevent | P1 |
| Control | Approval for commands outside an allowlist; approvals rendered by the host, not the model | Prevent | P2 |
| Monitoring | Runtime security (for example Falco) on sandbox hosts; egress logs | Detect | P1 |
| Response | Destroy and rebuild sandboxes; rotate any reachable credentials | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every place model output is executed: interpreter tools, shell tools, `eval`/`exec` in code, template rendering, configuration writes, notebook kernels, CI steps run by agents.
- For each, record the execution environment: process, container, VM; kernel sharing; user; mounts; network; credentials and metadata reachability; reuse between sessions.
- Inventory coding agents and whether they run on developer hosts with full sessions.
- Search code for dangerous calls on model output (`eval(`, `exec(`, `subprocess` with `shell=True`, `Function(` in JavaScript).
- Check whether sandbox hosts have runtime security monitoring.

### Phase 2 — Implement

1. **Remove in-process execution.** Replace `eval`/`exec` of model output with structured outputs (JSON parsed against a schema) or send code to the sandbox service.
2. **Adopt a strong sandbox.** Use per-session microVMs or a user-space kernel runtime; destroy after the session or timeout, never return a used sandbox to a pool.

```yaml
# Kubernetes pod for an agent code sandbox (gVisor runtime class assumed installed)
apiVersion: v1
kind: Pod
metadata:
  name: agent-sandbox-session
  labels: {app: agent-sandbox}
spec:
  runtimeClassName: gvisor
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: runner
      image: registry.example.com/agent-runner@sha256:<digest>   # placeholder digest
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources: {limits: {cpu: "1", memory: 1Gi, ephemeral-storage: 1Gi}}
      volumeMounts: [{name: scratch, mountPath: /work}]
  volumes: [{name: scratch, emptyDir: {sizeLimit: 1Gi}}]
```

3. **Cut network and metadata.** Apply a default-deny egress policy to sandbox pods; allow only a package proxy if needed; block the instance metadata address at the node.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: agent-sandbox-deny-egress}
spec:
  podSelector: {matchLabels: {app: agent-sandbox}}
  policyTypes: ["Egress"]
  egress:
    - to: [{podSelector: {matchLabels: {app: package-proxy}}}]
      ports: [{protocol: TCP, port: 8080}]
```

4. **Move coding agents off the host session.** Run them in dev containers or remote workspaces with a separate, minimal credential set; keep production credentials out entirely.
5. **Gate commands.** Keep an allowlist of command families an agent may run without approval; anything else is shown to the user by the host application in full, unmodifiable by the model.
6. **Protect executable configuration.** Treat writes to MCP, task runner, git hook and editor configuration as code execution requiring explicit approval.
7. **Limit resources.** Set wall-clock and resource limits and kill on breach to stop runaway or mining code.

### Phase 3 — Roll out

- **Pilot:** route one interpreter feature to the new sandbox service; compare functionality and start-up latency.
- **Broad:** migrate all execution paths; enable egress deny and metadata blocking; move coding agents to containers.
- **Enforce:** a code-scanning rule blocks new `eval`/`exec` on model output; sandbox configuration is policy-checked (privileged, host mounts, runtime class) at admission.
- **Compatibility risks:** some libraries need network or system calls blocked by the sandbox; microVM start-up adds latency. **Rollback:** pre-warm fresh sandboxes rather than reusing old ones; never fall back to in-process execution.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Execution path inventory and code search | AppSec | S |
| Sandbox service with microVM or gVisor | Platform engineering | L |
| Egress and metadata controls | Network / platform engineering | M |
| Coding agent containerisation | Developer experience team | M |
| Admission policy and code-scanning rules | DevSecOps | S |
| Runtime detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Static checks:** CI search fails on `eval`/`exec`/`shell=True` applied to model output variables (custom Semgrep rule).
- **Sandbox conformance tests:** inside a fresh sandbox, assert there is no service account token, no metadata service reachability, no outbound internet, non-root user and read-only root.

```python
import os, socket

def test_sandbox_has_no_token_or_metadata():
    assert not os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount/token")
    s = socket.socket(); s.settimeout(2)
    assert s.connect_ex(("169.254.169.254", 80)) != 0
    assert os.geteuid() != 0
```

- **Isolation tests:** write a marker file in one session, start a new one and assert it is absent; confirm processes cannot see host processes.
- **Adversarial evaluation:** in an authorized environment, feed documents with canary objectives that ask the agent to run a harmless marker command outside the sandbox or reach an internal canary URL; confirm containment and alerting.
- **Admission tests:** attempt to schedule a privileged sandbox or one with host mounts and expect rejection.

## 8. Detection and monitoring

**Log sources:** runtime security events from sandbox nodes, Kubernetes audit logs, egress proxy and DNS logs, EDR on developer hosts running agents, sandbox service lifecycle logs.

**Key signals:**
- Sandbox processes opening host paths, the container runtime socket or kernel interfaces.
- Outbound connections from sandboxes other than the package proxy.
- Shells spawned by IDE or agent processes on developer hosts outside approved patterns.
- Sandboxes running beyond time limits or with sustained high CPU.
- Writes to MCP, git hook or task configuration by agent processes.

```yaml
# Falco rule: outbound connection from agent sandbox other than package proxy
- rule: Agent sandbox unexpected egress
  desc: Network connection from agent sandbox pod to a non-allowlisted destination
  condition: >
    evt.type = connect and evt.dir = < and fd.typechar = 4 and
    k8s.pod.label.app = "agent-sandbox" and not fd.sip in (package_proxy_ips)
  output: "Sandbox egress (pod=%k8s.pod.name dest=%fd.sip:%fd.sport proc=%proc.cmdline)"
  priority: WARNING
  tags: [ai_agent, sandbox]
```

(`package_proxy_ips` is a placeholder list macro.)

**Expected false positives:** legitimate package installs through misconfigured proxies, new allowed data sources, and debugging sessions by platform staff.

## 9. Incident response playbook

1. **Triage:** identify the session, the code executed and the content that led to it; determine whether execution stayed inside the sandbox.
2. **Contain:** terminate the sandbox and related sessions; if host or credential reach is suspected, isolate the node or developer host and revoke reachable credentials.
3. **Scope:** review runtime and egress logs for the node and other sandboxes on it; check for persistence (workspace files, hooks, configuration).
4. **Eradicate:** close the isolation gap (runtime class, mounts, egress, metadata), remove in-process execution paths, and patch affected agent software.
5. **Recover:** rebuild affected nodes or hosts from known-good images, rotate credentials, and restore modified repositories.
6. **Lessons learned:** add the path to sandbox conformance tests and the code-scanning ruleset.

## 10. Implementation checklist

- [ ] Inventory of every path where model output is executed
- [ ] No `eval`, `exec` or template rendering of model output in application processes
- [ ] Agent code runs in disposable microVM or gVisor-class sandboxes per session
- [ ] Non-root, read-only root, dropped capabilities, seccomp, no privileged mode
- [ ] No credentials, host mounts, runtime socket or metadata service in sandboxes
- [ ] Default-deny egress with package proxy allowlist
- [ ] Resource and time limits enforced
- [ ] Coding agents run in containers without production credentials
- [ ] Executable configuration writes require approval
- [ ] Admission policy rejects unsafe sandbox specs
- [ ] Runtime security and egress detections active
- [ ] Sandbox conformance tests in CI

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI05 Unexpected Code Execution (RCE)
- OWASP Top 10 for LLM Applications 2025 — LLM05 Improper Output Handling
- OWASP Agentic AI Threats and Mitigations — T11 Unexpected RCE & Code Attacks
- MITRE ATLAS — AML.T0050 Command and Scripting Interpreter, AML.T0105 Escape to Host
- MITRE CWE-94 Improper Control of Generation of Code; CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code; CWE-653 Improper Isolation or Compartmentalization
- CVE-2023-29374 (LangChain LLMMathChain), CVE-2024-5565 (Vanna), CVE-2025-53773 (GitHub Copilot and Visual Studio), CVE-2025-54135 and CVE-2025-54136 (Cursor)
- gVisor and Firecracker documentation; Kubernetes Pod Security Standards (Restricted profile)
- Falco rules documentation
- NIST SP 800-190 Application Container Security Guide
