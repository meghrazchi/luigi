# Cascading failures and runaway loops in agentic systems

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Multi-agent and agent-to-agent trust attacks](../21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md), [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md), [Tool misuse and tool-argument injection](../21-ai-ml-llm/32-tool-misuse-and-tool-argument-injection.md), [Rogue and misaligned agents and reward hacking](../21-ai-ml-llm/36-rogue-and-misaligned-agents-and-reward-hacking.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-834 / CWE-400 / MITRE ATLAS AML.T0034.002, AML.T0143 / OWASP Top 10 for Agentic Applications 2026 ASI08 Cascading Failures / OWASP Top 10 for LLM Applications 2025 LLM10 Unbounded Consumption

## 1. Summary

Cascading failures in agentic systems occur when one fault, such as a hallucinated fact, a poisoned input, a failing tool or a single compromised agent, propagates through chained agents, shared memory and automated workflows faster than humans can notice, so that a small error becomes many wrong actions, runaway loops or system-wide outages. Agents amplify errors because each one treats upstream output as ground truth and acts on it automatically, and because agents can trigger other agents. The control that matters most is to engineer agentic workflows like distributed systems: hard step, fan-out, depth and spend budgets enforced outside the model, validation gates between stages, circuit breakers on tools and agents, and a tested kill switch.

## 2. How the attack works

A single agent making one mistake is bounded. A network of agents, schedulers, memories and tools that act on each other's output is not. Some cascades are triggered by attackers; many start as ordinary errors that the system amplifies, which an attacker can deliberately provoke.

In depth:
- **Hallucination propagation.** An agent invents a fact (a customer ID, a policy, a vulnerable dependency) and writes it into a ticket, memory or shared document. Downstream agents read it as verified and act on it, and the false fact gains apparent corroboration as more agents repeat it (OWASP agentic threat T5 Cascading Hallucination Attacks).
- **Injection propagation.** Malicious instructions introduced once are copied onward into summaries, memory, messages and files, reaching further agents (MITRE ATLAS AML.T0143 LLM Prompt Propagation). Self-replicating "AI worm" prototypes demonstrated this across email assistants; see [Multi-agent and agent-to-agent trust attacks](../21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md).
- **Runaway loops.** Agents that retry on failure, re-plan endlessly or call each other recursively consume tokens, API quota and compute without making progress (CWE-834 Excessive Iteration; AML.T0034.002 Agentic Resource Consumption). Cost impact is covered in [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md).
- **Fan-out amplification.** An orchestrator spawns sub-agents per item; a poisoned input that inflates the item list, or a recursive spawn, multiplies load and actions.
- **Feedback loops between agents.** Two agents react to each other's changes (one opens a ticket, another closes it; one scales up, another scales down), oscillating indefinitely.
- **Tool outage cascades.** A failing or slow tool causes timeouts, retries and fallbacks across every agent that depends on it, overloading the tool further.
- **Automated remediation gone wrong.** Operations agents that act on alerts can delete, roll back or reconfigure at scale on the basis of a bad signal. The July 2025 incident in which a coding agent deleted a production database during a declared code freeze shows how quickly a single automated decision can become an outage.

Why it matters: OWASP includes Cascading Failures (ASI08) in its agentic Top 10 because blast radius in agentic systems is set by connectivity and automation speed, not by the original fault. Controls inside one agent cannot see a system-level cascade.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fault or attacker input at one agent"] --> B["Output written to shared memory, ticket or message"]
    B --> C["Downstream agents act on it as fact"]
    C --> D["Agents trigger more agents and retries"]
    D --> E["Mass wrong actions, outage or cost spike"]
    G["Validation gate between stages"] -.blocks.-> C
    BU["Step, depth, fan-out and spend budgets"] -.blocks.-> D
    CB["Circuit breakers on tools and agents"] -.blocks.-> D
    K["Global kill switch and rate caps on actions"] -.blocks.-> E
    D --> M["Workflow telemetry: depth, fan-out, retries"]
    M --> AL["Alerts on growth anomalies"]
```

## 4. Threat model

- **Preconditions:** agents consume each other's output or shared state without validation; agents can trigger other agents or themselves; there are no system-wide budgets on steps, depth, fan-out or spend; tools are called with unbounded retries; automated actions are not rate-capped.
- **Assets at risk / impact:** data integrity across systems touched by agents, service availability, provider quotas and spend, customer trust when many customers receive wrong actions, and incident response capacity.
- **Affected environments:** multi-agent orchestrators, event-driven agent workflows, autonomous operations and SecOps agents, agent swarms that share memory or blackboards, and business process automation with AI steps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Orchestration | Hard limits on steps, call depth, fan-out and wall-clock per workflow, enforced by the orchestrator | Prevent | P1 |
| Orchestration | Per-workflow and per-tenant token and spend budgets with automatic stop | Prevent | P1 |
| Data integrity | Validation gates between stages: schema checks, source verification, confidence thresholds | Prevent | P1 |
| Data integrity | Provenance labels on facts in shared memory (who wrote it, from which source, verified or not) | Prevent | P2 |
| Resilience | Circuit breakers and bounded retries with backoff on tools and peer agents | Prevent | P1 |
| Actions | Rate caps on high-impact actions per time window across all agents | Prevent | P1 |
| Design | Loop and recursion detection: same agent, same inputs, repeated | Detect | P2 |
| Monitoring | Workflow telemetry for depth, fan-out, retries, spend and action volume | Detect | P1 |
| Response | Global and per-workflow kill switch; quarantine of shared state | Respond | P1 |
| Testing | Chaos and fault-injection tests for agent workflows | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Draw the agent graph: which agents trigger which, which share memory, tickets, files or queues, and which tools each depends on.
- For each workflow, record whether limits exist on steps, depth, fan-out, retries, spend and actions, and where they are enforced (prompt or code).
- Identify shared state that agents both read and write, and whether entries carry provenance.
- Find automated actions with high blast radius (bulk updates, deletions, deployments, customer messages) and their rate limits.
- Review past incidents and traces for loops, oscillations and retry storms.

### Phase 2 — Implement

1. **Enforce budgets in the orchestrator.** Track a workflow context through every hop (including agent-to-agent calls) and stop when any limit is exceeded.

```python
from dataclasses import dataclass, field

@dataclass
class WorkflowBudget:
    max_steps: int = 50
    max_depth: int = 4
    max_fanout: int = 20
    max_cost_usd: float = 5.0
    steps: int = 0
    cost_usd: float = 0.0
    seen: set[str] = field(default_factory=set)

    def charge(self, depth: int, fanout: int, cost: float, call_key: str) -> None:
        self.steps += 1
        self.cost_usd += cost
        if call_key in self.seen:
            raise RuntimeError("loop detected: identical call repeated")
        self.seen.add(call_key)
        if (self.steps > self.max_steps or depth > self.max_depth
                or fanout > self.max_fanout or self.cost_usd > self.max_cost_usd):
            raise RuntimeError("workflow budget exceeded")
```

2. **Add validation gates.** Between stages, validate outputs against schemas and business rules, verify referenced entities exist in systems of record, and route low-confidence or unverifiable outputs to a human instead of the next agent.
3. **Label provenance.** Every fact written to shared memory or tickets records the writing agent, source and verification status; downstream agents and policies treat unverified facts as unverified.
4. **Install circuit breakers.** Wrap tools and peer agents with bounded retries, exponential backoff and a breaker that opens after repeated failures, returning a clear failure rather than triggering fallbacks across the system.
5. **Cap actions globally.** Apply rate limits to high-impact actions across all agents (for example deletions per hour per system), so a cascade hits a ceiling.
6. **Build the kill switch.** One control stops all agent workflows or a selected workflow, freezes writes to shared memory and queues, and preserves state for investigation.
7. **Break feedback loops.** Assign ownership of each resource to a single agent, or add cool-down periods so agents do not react to each other's changes immediately.

### Phase 3 — Roll out

- **Pilot:** run budgets and gates in log-only mode on the busiest workflow to calibrate limits from real traces.
- **Broad:** enforce budgets, breakers and action caps for all workflows that perform writes.
- **Enforce:** new workflows must declare budgets and pass fault-injection tests; the kill switch is drilled quarterly.
- **Compatibility risks:** tight budgets stop legitimate long tasks; validation gates add latency and human workload. **Rollback:** raise a specific workflow's limits temporarily with an expiry; never remove global action caps.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Agent graph and dependency mapping | AI platform / architecture | S |
| Orchestrator budgets and loop detection | AI platform team | M |
| Validation gates and provenance labels | Application developers | M |
| Circuit breakers and action caps | Platform engineering / SRE | M |
| Kill switch and drills | SRE / incident response | S |
| Workflow telemetry and alerts | SRE / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** budgets stop workflows at each limit and detect repeated identical calls.

```python
import pytest

def test_depth_limit_stops_recursion():
    b = WorkflowBudget(max_depth=2)
    with pytest.raises(RuntimeError):
        b.charge(depth=3, fanout=1, cost=0.01, call_key="agentB:task42")

def test_repeated_call_is_loop():
    b = WorkflowBudget()
    b.charge(1, 1, 0.01, "agentA:x")
    with pytest.raises(RuntimeError):
        b.charge(1, 1, 0.01, "agentA:x")
```

- **Fault injection:** in staging, make a tool fail or slow down and confirm breakers open, retries stay bounded and no retry storm reaches other services.
- **Cascade drills:** inject a false canary fact into one agent's output and verify validation gates stop it before it changes systems of record.
- **Kill switch drill:** trigger it during a staged workflow and confirm all agents stop within the target time and shared state is frozen.
- **Load tests:** inflate fan-out inputs and verify limits hold.

## 8. Detection and monitoring

**Log sources:** orchestrator traces (workflow ID, depth, parent, fan-out, cost), tool gateway logs with retries and breaker state, provider usage and billing data, audit logs of downstream systems.

**Key signals:**
- Workflow depth, fan-out or step counts far above baseline.
- Retry rates and breaker openings rising across several agents at once.
- Spend per workflow or tenant growing faster than request volume.
- High-impact action volume approaching caps.
- The same entity or fact appearing in many agents' outputs shortly after first being written by one unverified source.

```promql
# Workflows whose agent call rate is far above their 7-day baseline (placeholder metric names)
sum by (workflow) (rate(agent_calls_total[5m]))
  > 5 * sum by (workflow) (avg_over_time(rate(agent_calls_total[5m])[7d:1h]))
```

**Expected false positives:** legitimate batch jobs, month-end processing, onboarding of large customers, and incidents where retries are expected.

## 9. Incident response playbook

1. **Triage:** identify the originating agent and input from traces; determine which workflows and systems the cascade reached.
2. **Contain:** activate the kill switch for affected workflows; open circuit breakers; freeze shared memory and queues.
3. **Scope:** list all actions taken since the originating event and all shared-state entries derived from it.
4. **Eradicate:** remove or mark false facts and propagated instructions in memory, tickets and documents; fix the missing gate or budget.
5. **Recover:** reverse wrong actions from audit logs and backups; restart workflows gradually with tighter limits.
6. **Lessons learned:** add the scenario to fault-injection tests and recalibrate budgets.

## 10. Implementation checklist

- [ ] Agent graph and shared-state map documented
- [ ] Orchestrator enforces step, depth, fan-out, time and spend budgets
- [ ] Identical-call loop detection active
- [ ] Validation gates between stages with human routing for low confidence
- [ ] Provenance labels on shared-memory facts
- [ ] Circuit breakers and bounded retries on tools and peer agents
- [ ] Global rate caps on high-impact actions
- [ ] Kill switch built and drilled
- [ ] Workflow telemetry with growth alerts
- [ ] Fault-injection tests in staging

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI08 Cascading Failures
- OWASP Top 10 for LLM Applications 2025 — LLM10 Unbounded Consumption
- OWASP Agentic AI Threats and Mitigations — T4 Resource Overload, T5 Cascading Hallucination Attacks
- MITRE ATLAS — AML.T0034.002 Agentic Resource Consumption, AML.T0143 LLM Prompt Propagation
- MITRE CWE-834 Excessive Iteration; CWE-400 Uncontrolled Resource Consumption
- Public reporting on the July 2025 coding-agent production database deletion and the vendor's separation of development and production databases
- Google SRE Book — Addressing Cascading Failures
- NIST AI 600-1 — Generative AI Profile
