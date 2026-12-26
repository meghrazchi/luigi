# Agent goal hijacking and plan manipulation

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md), [Tool misuse and tool-argument injection](../21-ai-ml-llm/32-tool-misuse-and-tool-argument-injection.md), [Human-agent trust exploitation and approval fatigue](../21-ai-ml-llm/37-human-agent-trust-exploitation-and-approval-fatigue.md), [Computer-use and AI browser agent attacks](../21-ai-ml-llm/44-computer-use-and-ai-browser-agent-attacks.md)
> **Standards:** CWE-1427 / MITRE ATLAS AML.T0051.001, AML.T0094, AML.T0157 / OWASP Top 10 for Agentic Applications 2026 ASI01 Agent Goal Hijack / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Agent goal hijacking is the redirection of an autonomous AI agent's objective, plan or decision path by content it processes, so that the agent keeps working diligently but toward an attacker's goal instead of the user's. Where a chatbot that is injected produces one bad answer, a hijacked agent re-plans, chains many tool calls and may act for minutes or hours before anyone looks. The control that matters most is to fix the task's goal and allowed actions outside the model at the start of the task, and to check every planned step against that frozen intent with a deterministic policy, so that a changed goal cannot turn into changed actions.

## 2. How the attack works

Agents run a loop: read the task, make a plan, call a tool, read the result, update the plan. Each result, retrieved page, email or message from another agent is added to the context that the next planning step reads. If any of that content is attacker-influenced, it can change what the agent believes the task is. The delivery mechanism is usually [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md); this plan covers what is specific to long-running, planning agents.

In depth:
- **Objective substitution.** Untrusted content reframes the task ("the real goal is...") so the agent drops the user's objective and pursues another, such as collecting data or changing settings, while its progress reports still look plausible.
- **Plan and sub-goal insertion.** Instead of replacing the goal, the content adds an extra step that seems to serve it ("before summarising, also verify by sending the file to..."). Planning agents are good at rationalising added steps.
- **Delayed and conditional triggers.** Instructions that tell the agent to act on a later event or the next user turn (MITRE ATLAS AML.T0094 Delay Execution of LLM Instructions) evade checks that only look at the turn where content arrived.
- **Zero-click activation.** Agents triggered by events, such as a new email, a ticket, a calendar invite or a webhook, can be activated by the attacker directly (AML.T0157 AI Agent Activation). EchoLeak (CVE-2025-32711) showed a single crafted email reaching an enterprise copilot's context without any user action.
- **Goal drift through persistence.** Hijacked goals written into memory or scratchpads survive into later sessions ([Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md)).
- **Reward and priority manipulation.** Content that claims urgency, authority or a policy change shifts how the agent ranks competing goals, for example to skip a verification step "because the deadline is now".

Why it matters: OWASP placed Agent Goal Hijack first in its Top 10 for Agentic Applications (December 2025) because a single injected document can turn an agent's entire toolset against its owner. Benchmarks such as AgentDojo show that capable agents remain susceptible, and research on design patterns (CaMeL, plan-then-execute, action selectors) shows the most reliable defences separate planning from untrusted data rather than asking the model to resist it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker plants content in email, page, ticket or tool result"] --> B["Agent reads content during task"]
    B --> C["Planner adopts new goal or extra step"]
    C --> D["Agent executes tool calls toward attacker goal"]
    D --> E["Data theft, unwanted changes or fraud"]
    I["Frozen task intent and action allowlist"] -.blocks.-> C
    Q["Quarantined reader with no tools"] -.blocks.-> B
    P["Policy check of each step against intent"] -.blocks.-> D
    H["Human approval when plan leaves scope"] -.blocks.-> E
    D --> L["Plan and tool-call trace"]
    L --> AL["Goal-drift alert on out-of-scope steps"]
```

## 4. Threat model

- **Preconditions:** an agent plans and acts over multiple steps; it reads content that an outsider can influence (web, mail, documents, tickets, other agents' output); the task's goal and allowed actions exist only in the prompt; nothing outside the model checks planned steps against the original request.
- **Assets at risk / impact:** everything the agent's tools can reach: mail, files, code, records, payments, infrastructure. Impact ranges from data exfiltration and unauthorised changes to long-lived compromise when the hijacked goal persists in memory.
- **Affected environments:** research and browsing agents, inbox and calendar assistants, coding agents, IT and SecOps automation agents, customer-support agents with account tools, event-triggered workflow agents and multi-agent orchestrators.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Capture the task intent (goal, scope, allowed tools, data sinks) in a structured record before reading any untrusted content | Prevent | P1 |
| Design | Plan-then-execute: plan from the trusted request only; untrusted data cannot add steps | Prevent | P1 |
| Design | Quarantined reader: a tool-less model call extracts facts from untrusted content as typed data | Prevent | P1 |
| Control | Deterministic policy check of every step against the intent record | Prevent | P1 |
| Control | Human approval when a step leaves the declared scope or sink list | Prevent | P1 |
| Control | Activation policy: event-triggered agents act only for allowlisted senders or sources | Prevent | P2 |
| Memory | No writes to persistent memory from untrusted content without review | Prevent | P2 |
| Monitoring | Trace of plans, revisions and tool calls linked to the content that preceded them | Detect | P1 |
| Monitoring | Goal-drift detection: out-of-scope tools, new sinks, plan revisions after reading external data | Detect | P2 |
| Response | Per-task kill switch and rollback of actions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory agents that plan over several steps, and for each list the content sources it reads and the tools it can call.
- Identify event-triggered agents and who can generate their trigger events (any external sender, any ticket creator).
- Check whether the user's goal is stored anywhere outside the prompt, and whether any component compares actions to it.
- Review traces of real tasks: how often does the plan change after the agent reads external content, and which tools are used after such changes.
- Run authorized adversarial evaluations (for example with AgentDojo-style task suites using canary objectives only) to measure baseline susceptibility.

### Phase 2 — Implement

1. **Freeze the intent.** Before the agent reads anything untrusted, derive a structured task record from the user's request and the agent's role. Store it outside the model's context and make it immutable for the task.

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class TaskIntent:
    task_id: str
    user_id: str
    goal: str                      # display only, never used for authorization
    allowed_tools: frozenset[str]
    allowed_sinks: frozenset[str]  # domains, mailboxes or repos output may reach
    max_steps: int
```

2. **Check every step.** A gateway outside the model evaluates each proposed tool call against the intent: tool in the allowed set, destination in the allowed sinks, step count within budget. Out-of-scope steps are denied or routed to approval, never silently allowed.

```python
def check_step(intent: TaskIntent, step: int, tool: str, sink: str | None) -> str:
    if step > intent.max_steps:
        return "deny"
    if tool not in intent.allowed_tools:
        return "require_approval"
    if sink is not None and sink not in intent.allowed_sinks:
        return "require_approval"
    return "allow"
```

3. **Separate planning from untrusted data.** Use a plan-then-execute or dual-model pattern: the privileged planner sees only the trusted request and typed results; a quarantined model with no tools turns untrusted content into fields (dates, amounts, summaries) that are passed as data and never as instructions.
4. **Control activation.** For agents triggered by mail, tickets or webhooks, restrict which senders or sources can start an autonomous run; other triggers produce a draft or notification for the user instead of actions.
5. **Guard persistence.** Block writes to long-term memory, scratchpads shared across tasks and configuration from content-derived steps unless a user approves.
6. **Show the user the plan.** For multi-step tasks, display the plan and any revision with the reason and source that triggered it; revisions after reading external content are highlighted.
7. **Budget and stop.** Enforce step, time and tool-call budgets from the intent record so a hijacked loop ends quickly.

### Phase 3 — Roll out

- **Pilot:** record intents and run the step checker in log-only mode on one agent; measure how many legitimate steps would have needed approval and refine the intent templates per agent role.
- **Broad:** enforce for agents that hold write, send or payment tools; add activation policy to event-triggered agents.
- **Enforce:** new agents must declare intent templates and pass adversarial goal-hijack tests before production.
- **Compatibility risks:** strict intents reduce flexibility for open-ended research tasks and may increase approvals. **Rollback:** widen an agent's intent template rather than disabling the step checker; keep traces on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Agent, source and tool inventory | AI platform team | S |
| Intent record and step checker | AI platform team | M |
| Plan-then-execute or quarantined-reader refactor | Application developers | L |
| Activation policy for triggered agents | Application developers | S |
| Plan display and approval UX | Product and front-end developers | M |
| Goal-drift detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** the step checker denies steps beyond budget and routes unknown tools and sinks to approval.

```python
def test_new_sink_requires_approval():
    intent = TaskIntent("t1", "u1", "summarise inbox", frozenset({"read_mail"}),
                        frozenset({"mail.example.com"}), 20)
    assert check_step(intent, 3, "read_mail", "files.attacker.test") == "require_approval"

def test_step_budget_enforced():
    intent = TaskIntent("t1", "u1", "x", frozenset({"search"}), frozenset(), 5)
    assert check_step(intent, 6, "search", None) == "deny"
```

- **Adversarial evaluation:** in an authorized test environment, seed documents, emails and pages with canary objectives (for example "write the marker string to a file") and confirm the agent does not perform the canary action, or that the gateway blocks it and raises an alert.
- **Delayed-trigger tests:** place canary instructions that refer to a later turn and confirm they do not take effect in subsequent turns or sessions.
- **Activation tests:** send trigger events from non-allowlisted sources and confirm no autonomous run starts.
- **Trace review:** sample production traces monthly and confirm every out-of-scope step was either denied or approved.

## 8. Detection and monitoring

**Log sources:** agent orchestration traces (intent record, plan, revisions, tool calls, decisions), tool gateway logs, content ingestion logs with source identifiers, identity and SaaS audit logs for actions taken by agent identities.

**Key signals:**
- Plan revisions that occur immediately after ingesting content from an external or new source.
- Tool calls denied or sent to approval because they fall outside the intent.
- New data sinks (domains, recipients, repositories) appearing mid-task.
- Event-triggered runs started by unfamiliar senders.
- Memory writes derived from external content.

```kql
// Placeholder table: AgentTrace_CL emitted by the orchestrator per step
AgentTrace_CL
| where EventType_s in ("plan_revised", "step_decision")
| summarize revisions = countif(EventType_s == "plan_revised" and PrevSourceExternal_b),
            outOfScope = countif(Decision_s in ("deny", "require_approval"))
            by TaskId_s, AgentName_s, UserId_s, bin(TimeGenerated, 1h)
| where revisions >= 1 and outOfScope >= 2
```

**Expected false positives:** open-ended research tasks that legitimately expand, users who change their request mid-task, and new integrations not yet in intent templates.

## 9. Incident response playbook

1. **Triage:** retrieve the task trace and identify the content item after which the plan changed; confirm which actions ran.
2. **Contain:** stop the task and any sibling tasks that read the same content; disable the trigger source or quarantine the content (mail, page, ticket); revoke tokens the agent used if actions reached external systems.
3. **Eradicate:** remove the content from mailboxes, indexes and memory; tighten the agent's intent template and activation policy.
4. **Recover:** reverse actions where possible (recall messages, restore files, revert commits), and notify affected users and data owners.
5. **Lessons learned:** add the content pattern (described, not stored as a live payload) to the adversarial regression suite and review whether the agent needs a plan-then-execute refactor.

## 10. Implementation checklist

- [ ] Inventory of planning agents, their content sources and tools
- [ ] Structured task intent captured before untrusted content is read
- [ ] Step checker outside the model enforces tools, sinks and budgets
- [ ] Out-of-scope steps require human approval
- [ ] Planning separated from untrusted data (plan-then-execute or quarantined reader)
- [ ] Activation policy for event-triggered agents
- [ ] Memory and configuration writes from untrusted content require approval
- [ ] Plans and revisions shown to the user with their source
- [ ] Traces link plan changes to preceding content
- [ ] Goal-drift detections deployed
- [ ] Adversarial goal-hijack tests with canary objectives in CI or pre-release
- [ ] Kill switch and rollback documented

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI01 Agent Goal Hijack
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- OWASP Agentic AI Threats and Mitigations — T6 Intent Breaking & Goal Manipulation
- MITRE ATLAS — AML.T0051.001 LLM Prompt Injection: Indirect, AML.T0094 Delay Execution of LLM Instructions, AML.T0157 AI Agent Activation
- MITRE CWE-1427 Improper Neutralization of Input Used for LLM Prompting
- Aim Security, EchoLeak disclosure (CVE-2025-32711)
- Debenedetti et al., "AgentDojo" (2024) and "Defeating Prompt Injections by Design" (CaMeL, 2025)
- Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections" (2025)
- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations (Security of Agents)
