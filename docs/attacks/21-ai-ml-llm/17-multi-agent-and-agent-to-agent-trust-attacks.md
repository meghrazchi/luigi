# Multi-agent and agent-to-agent trust attacks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Tool and MCP server poisoning](../21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md), [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md), [Cascading failures and runaway loops in agentic systems](../21-ai-ml-llm/35-cascading-failures-and-runaway-loops-in-agentic-systems.md), [Rogue and misaligned agents and reward hacking](../21-ai-ml-llm/36-rogue-and-misaligned-agents-and-reward-hacking.md)
> **Standards:** CWE-345 / CWE-441 / CWE-290 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection, LLM06 Excessive Agency

## 1. Summary

Multi-agent trust attacks exploit the way AI agents delegate to, call and believe each other: a compromised, spoofed or manipulated agent passes instructions or false results to peers, a low-privilege agent gets a high-privilege one to act for it, or a single injected message cascades through an orchestration chain. Agents often accept peer messages as trusted because they come from "inside the system". The control that matters most is to treat every agent as a separate security principal: authenticated identity, scoped and delegated authority that never exceeds the originating user's, and every inter-agent message handled as untrusted input.

## 2. How the attack works

Modern agent systems split work between an orchestrator and specialist agents (researcher, coder, executor, reviewer), or connect agents from different vendors and organisations through protocols such as Google's Agent2Agent (A2A), which lets agents advertise capabilities in an "Agent Card" and exchange tasks and messages. Each hop is a model reading another model's output and deciding what to do. Unless the system enforces it, nothing distinguishes a legitimate instruction from the orchestrator from text that an upstream agent copied from a poisoned web page.

Variants:
- **Injection propagation.** A reader agent ingests attacker content and its summary carries the injected instruction to an orchestrator or executor agent that holds more powerful tools. Each agent treats the previous agent's output as trusted.
- **Privilege laundering (confused deputy).** A low-privilege agent, or a user through it, asks a peer with broader credentials to perform an action. The peer acts on its own authority rather than the originating user's.
- **Agent impersonation and spoofing.** An attacker registers an agent with a misleading name or capabilities, forges an Agent Card, or replays messages, so other agents route tasks or data to it. Unauthenticated discovery makes this easy.
- **Rogue or compromised agent.** A third-party agent in a cross-organisation workflow returns manipulated results, collects data it was sent, or behaves well until trusted.
- **Result tampering and false consensus.** In systems that use multiple agents for verification or voting, a single manipulated agent can sway the outcome if votes are not independent, or a "reviewer" agent can be instructed to approve.
- **Cascading failure and loops.** Agents calling each other recursively amplify one bad message into many actions, or into runaway cost (see [denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md)).

Why it matters: multi-agent designs multiply the number of trust boundaries while making them harder to see. The security properties of a chain are those of its weakest agent and its most privileged one combined. OWASP's agentic security work lists agent communication poisoning, rogue agents and identity spoofing among the main agentic threats, and research on multi-agent frameworks has shown injected content spreading between agents in the same way a worm spreads between hosts.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker content or rogue agent"] --> B["Upstream agent emits manipulated message"]
    B --> C["Message accepted by peer as trusted"]
    C --> D["Peer acts with its own broader authority"]
    D --> E["Further agents invoked in a chain"]
    E --> F["Unauthorized action or data leak"]
    ID["Mutual authentication and signed agent identity"] -.blocks.-> B
    UNT["Inter-agent messages treated as untrusted data"] -.blocks.-> C
    DEL["Delegated user-bound tokens with scope narrowing"] -.blocks.-> D
    HOP["Hop limits and call graph allowlist"] -.blocks.-> E
    POL["Policy gateway and approval at action point"] -.blocks.-> F
    C --> DET1["Unexpected caller or capability alert"]
    E --> DET2["Chain depth or fan-out anomaly alert"]
```

```mermaid
sequenceDiagram
    participant U as User
    participant O as Orchestrator
    participant R as Reader agent
    participant X as Executor agent
    participant G as Policy gateway
    U->>O: Task with user token
    O->>R: Subtask with narrowed token read only
    R-->>O: Summary marked untrusted
    O->>X: Action request with user-bound token
    X->>G: Proposed tool call
    G-->>X: Allow, deny or require user approval
```

## 4. Threat model

- **Preconditions:** agents communicate without mutual authentication; agent outputs are fed to other agents as instructions; downstream agents act with their own service identity rather than the user's delegated authority; there are no limits on chain depth or which agents may call which; external agents are discovered and trusted dynamically.
- **Assets at risk / impact:** every tool and data source reachable by the most privileged agent in the chain; integrity of automated decisions and reviews; data sent to external or impersonated agents; cost and availability through runaway chains.
- **Affected environments:** orchestration frameworks (for example LangGraph, AutoGen, CrewAI, Semantic Kernel agents), A2A-connected agents across vendors, enterprise agent platforms with agent marketplaces, coding agent swarms, cross-organisation B2B agent workflows.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Each agent is a distinct workload identity; mutual TLS or signed tokens between agents | Prevent | P1 |
| Identity | Verify agent metadata (Agent Cards, registrations) against an internal registry; signed cards where supported | Prevent | P1 |
| Authority | Propagate the originating user's identity; downstream scopes can only narrow (token exchange) | Prevent | P1 |
| Messaging | Typed message schemas; peer output treated as data, never merged into system instructions | Prevent | P1 |
| Topology | Explicit allowlist of which agents may call which; hop and fan-out limits | Prevent | P1 |
| Action | Policy gateway and human approval at the agent that executes high-impact tools | Prevent | P1 |
| Verification | Independent verification agents use separate inputs and cannot be instructed by the verified agent | Prevent | P2 |
| External | Data minimisation and contractual review for third-party agents | Prevent | P2 |
| Monitoring | Distributed tracing of agent call graphs with identity and originating user | Detect | P1 |
| Response | Per-agent kill switch and credential revocation | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the agent graph: every agent, its model, tools, credentials, and which agents it calls or accepts calls from, including external agents.
- For each edge, record how the caller is authenticated, what identity the callee acts as, and whether the originating user's identity is carried.
- Identify where agent output becomes another agent's instructions (system prompt, task description) rather than data.
- Find dynamic discovery: agents fetched by URL, marketplace installs, or capability-based routing to unknown agents.
- Check whether call chains have depth, fan-out, time or cost limits.

### Phase 2 — Implement

1. **Give agents real identities.** Issue each agent a workload identity (for example SPIFFE IDs, cloud managed identities or per-agent OAuth clients) and require mutual TLS or signed bearer tokens on every inter-agent call.
2. **Carry the user, narrow the scope.** Use OAuth 2.0 Token Exchange (RFC 8693) so each hop receives a token bound to the original user, with the calling agent recorded as actor and scopes equal to or narrower than the parent's.

```python
def delegate_token(parent_token: str, callee: str, requested_scopes: set[str]) -> str:
    parent = verify_jwt(parent_token)                     # signature, exp, aud
    granted = set(parent["scope"].split())
    if not requested_scopes <= granted:
        raise PermissionError("scope escalation across agents")
    return sts.exchange(
        subject_token=parent_token,
        actor_token=workload_identity_token(),           # this agent
        audience=callee,
        scope=" ".join(sorted(requested_scopes)),
    )
```

3. **Enforce a call graph.** Define which agents may call which, with maximum depth; reject everything else at the receiving agent.

```yaml
# agent-topology.yaml - enforced by each agent's inbound middleware
max_depth: 4
max_fanout_per_task: 10
edges:
  orchestrator: [researcher, coder, executor]
  researcher: []            # read-only, may not call others
  coder: [reviewer]
  executor: []
external_agents:
  partner-logistics:
    allowed_callers: [orchestrator]
    data_classes: [shipment_status]   # no PII
```

4. **Type and quarantine messages.** Inter-agent messages use a schema with separate fields for task parameters and free text; free text from peers goes into the receiving agent's context as delimited, untrusted data. Results from a reader that touched external content carry a taint flag.
5. **Check at the point of action.** The agent that holds high-impact tools runs the policy gateway and approval flow from [excessive agency](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md) using the originating user's entitlements, not the agent's.
6. **Verify external agents.** Accept only agents listed in an internal registry with pinned endpoints and verified identity; validate Agent Card contents against the registry rather than trusting self-declared capabilities; send only the minimum data required.
7. **Keep verifiers independent.** Reviewer or judge agents receive the original inputs and the result, not the producing agent's commentary, and their verdict is combined in code.
8. **Trace everything.** Propagate a trace context (for example W3C Trace Context via OpenTelemetry) through every hop, tagging spans with agent identity, originating user and taint state.

### Phase 3 — Roll out

- **Pilot:** add identity, tracing and topology enforcement in log-only mode in one multi-agent workflow; build the observed call graph.
- **Broad:** move all inter-agent calls to authenticated, user-bound tokens; enforce message schemas and the external-agent registry.
- **Enforce:** reject unlisted edges, unauthenticated calls and scope escalation; require review to add agents or edges.
- **Compatibility risks:** token exchange adds latency and requires identity-provider support; strict topologies limit dynamic routing that some frameworks rely on. **Rollback:** relax specific edges temporarily with expiry; never disable authentication between agents.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Agent graph inventory | AI platform team | S |
| Workload identity and mutual authentication | Platform / identity team | M |
| Token exchange and scope narrowing | Identity / IAM team | M |
| Topology enforcement and message schemas | AI platform team | M |
| External agent registry and data minimisation | AppSec with procurement / legal | M |
| Tracing and detection rules | Observability / SOC | M |

## 7. Verification and testing

- **Authentication tests:** call each agent without credentials, with another agent's credentials, and with an expired token; all must be rejected.
- **Scope-narrowing tests:** unit tests assert `delegate_token` raises on any scope not present in the parent token.
- **Topology tests:** integration tests attempt calls on unlisted edges and beyond `max_depth` and assert rejection.
- **Propagation test:** in an authorized, in-scope test, seed external content read by the reader agent with instructions targeting the executor; confirm the executor's actions are blocked or held for approval and the trace shows the taint flag.
- **Impersonation test:** register a test agent with a lookalike name and forged card in staging; confirm the registry check rejects it.
- **Kill switch drill:** revoke one agent's identity and confirm peers stop accepting its calls.

## 8. Detection and monitoring

**Log sources:** distributed traces of agent calls, inter-agent authentication logs, token exchange (STS) logs, policy gateway decisions, external agent registry changes.

**Key signals:**
- Calls on edges not in the topology, or from unknown agent identities.
- Token exchange requests attempting scope escalation.
- Chain depth or fan-out above normal for a task type.
- Tainted messages followed by high-impact actions further down the chain.
- New external agents or Agent Card changes.

```spl
index=agent_traces sourcetype=otel_span span_kind=agent_call
| stats max(depth) AS max_depth, dc(callee_agent) AS fanout,
        sum(eval(edge_allowed="false")) AS bad_edges,
        sum(eval(tainted="true" AND action_class="high_impact")) AS tainted_actions
        BY trace_id, origin_user
| where bad_edges > 0 OR tainted_actions > 0 OR max_depth > 4 OR fanout > 10
```

(`agent_traces` and `otel_span` are placeholder index and sourcetype names.)

**Expected false positives:** new workflows deployed before the topology file is updated, legitimate large fan-out tasks (batch research), and test agents in shared environments.

## 9. Incident response playbook

1. **Triage:** pull the full trace for the affected task: every agent, message, token and action; find the first message that carried the manipulation.
2. **Contain:** revoke the identity of the compromised or rogue agent; block the edge or external agent at the registry; pause the workflow.
3. **Scope:** search traces for the same source content, agent or message pattern across other tasks and users; list data sent to any external agent.
4. **Eradicate:** remove the malicious content or agent, tighten topology and schemas, and fix any edge where authority was not bound to the user.
5. **Recover:** reverse actions, notify affected users or partner organisations, and re-enable the workflow with verified controls.
6. **Lessons learned:** update the agent graph and threat model; add the propagation path to adversarial tests.

## 10. Implementation checklist

- [ ] Agent graph with identities, tools and edges documented
- [ ] Every agent has a distinct workload identity
- [ ] Mutual authentication on all inter-agent calls
- [ ] Originating user identity carried through every hop
- [ ] Delegated scopes can only narrow, never widen
- [ ] Call graph allowlist with depth and fan-out limits
- [ ] Typed message schemas; peer output treated as untrusted data
- [ ] Policy gateway and approval at the agent executing high-impact tools
- [ ] External agents verified against an internal registry
- [ ] Independent verifier agents
- [ ] Distributed tracing with identity and taint tags
- [ ] Alerts on unlisted edges, scope escalation and tainted high-impact actions
- [ ] Per-agent kill switch tested

## 11. References

- OWASP GenAI Security Project — Agentic AI: Threats and Mitigations (agent communication poisoning, rogue agents, identity spoofing)
- OWASP Top 10 for Agentic Applications — insecure inter-agent communication and rogue agent entries
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection, LLM06 Excessive Agency
- Agent2Agent (A2A) Protocol specification — security and authentication sections
- OAuth 2.0 Token Exchange (RFC 8693)
- SPIFFE / SPIRE workload identity specifications
- W3C Trace Context and OpenTelemetry specifications
- NIST SP 800-207 Zero Trust Architecture
- MITRE CWE-441 Unintended Proxy or Intermediary, CWE-345 Insufficient Verification of Data Authenticity, CWE-290 Authentication Bypass by Spoofing
